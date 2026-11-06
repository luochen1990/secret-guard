//! Secret redaction (请求) 与 restoration (响应) 逻辑, 基于 [`crate::codec::ir`] IR.
//!
//! # 设计哲学
//!
//! redact 是 secret-guard 的核心功能: 在请求里把真 secret 替换为 mock (假 secret),
//! 让 LLM 看不到真值; 响应回来时反向 restore, 让本地 agent 看到真值.
//!
//! 历史上 redact 是字节级 find-and-replace. 现在升级为 **IR 变换** (基于 [`crate::codec::ir`]),
//! 与 codec 模块同层, 两者能自然组合 (跨协议翻译 + redact 在同一层 pipeline).
//!
//! # 形式化契约 (mock 生成 + redact pipeline)
//!
//! mock 生成由 [`crate::mock`] 模块负责 (三维度策略), 本模块负责 IR 扫描 + 替换 + restore.
//! 核心契约:
//!
//! - **C1 非空性**: 每个 mock 非空, 满足其 [`crate::mock::GenSpec`] 的 prefix/charset/length.
//! - **C2 上下文唯一性 (in-context uniqueness)**:
//!   `gen_mock_for_ir(ir, secret, allocated)` 返回的 mock 一定**不在** `ir` 中出现
//!   (traverse IR 检查) 且不在 `allocated` 集合中 (C4 保证).
//! - **C3 前缀缓存友好性**: redact 不应无必要地改变 request body 的字节内容, 避免破坏
//!   LLM Provider 侧的前缀缓存命中. 实现手段: per-request seed (单一标量) 驱动整个
//!   redactMap 的 mock 生成. 同一 policy + 同一 messages 上下文 → 同一 seed → 同一
//!   redactMap → mock 在会话全程稳定 (见 [`redact_ir`] 的 seed 语义).
//!
//!   **例外 (RED-2↔RED-3 张力裁决, #143)**: pre-replace IR 已含该 secret 的旧 mock 时
//!   (客户端经上游 parse 失败 fallback 路径把 mock 回传进历史), probing counter 推进
//!   → mock 实质必然变化 (碰撞概率可忽略). 若复用旧 mock, restore 会把历史中自然出现
//!   的旧 mock 错替成 real, 破坏 C6 round-trip — C2 保护 restore 正确性优先于 C3 缓存
//!   稳定性. 代价是 token 缓存费用 (经济性), 非 secret 泄漏. 详见 contracts.md RED-3
//!   例外场景裁决与 `prop_mock_changes_when_ir_contains_old_mock_exception`.
//!
//!   **权衡**: policy 变动 (添加/删除/编辑任一 secret) 会改变 init_seed → 所有 secret 的
//!   mock 全部变化 → 整个会话的前缀缓存失效. 这是 per-request seed 模型 (vs 旧 per-secret
//!   seed) 的代价, 换取了 lazy redact 重建的极简 (node 只存单标量 seed). secret 编辑是
//!   罕见操作, 不在多轮对话热路径上, 实际影响可忽略.
//! - **C4 单射性**: 在一次 [`redact_ir`] 调用内, 不同 secret 总映射到不同 mock
//!   (因为每次 gen_mock_for_ir 都检查 allocated 集合). 极端弱配置下探测可能耗尽,
//!   此时 [`redact_ir`] **跳过该 secret** (原样发往上游) 而非 panic, 优先保进程存活.
//!   [`RedactionMap::insert`] 的 C4 违反 (defense-in-depth) 同样降级跳过, 永不 panic.
//!   **降级偏安全 (SEC-10)**: 生产路径经 [`redact_ir_checked`] 读
//!   `[redact] on_probe_exhausted` (默认 `FailClosed`, 2026-09 翻转) — probing
//!   耗尽或 insert collision 返回 `Err`, 调用方拒绝转发 (防 secret 泄露); 历史
//!   fail-open 行为由显式 `FailOpen` opt-in 保留 (legacy [`redact_ir`] 恒 fail-open).
//! - **C5 不含 real_secret 子串** (实质确定性契约, 阈值随 L 自适应):
//!   - 阈值 `k(L) = max(4, ⌈L/3⌉)` (见 [`crate::mock::c5_threshold_len`]); Auto 模式由
//!     [`crate::mock::gen_candidate`] 内部重试链保证兑现.
//!   - Fixed 模式 / 用户 prefix 由 [`crate::mock::MockStrategy::validate_against_real`] 在
//!     upsert 时检查 (char-level windows, 正确处理 multibyte UTF-8 secret).
//!   - 前提: `SecretTable::upsert` 通过 `validate_value` 拒绝含 `global_mock_prefix` 的 secret
//!     (见 [`crate::secrets::validate_value`]; prefix 为空时此检查跳过).
//!   - 设计较详 (信息比率 / 业界 scanner 阈值 / 重试链) 与历史 regression 见
//!     [`crate::mock`] 模块头部 "C5" 段落 (SSOT) 与 `proptest-regressions/redact.txt`.
//! - **C6 可逆性 (restorability)**: round-trip identity —
//!   `restore_ir_response(&mut <redacted IrResponse>, &redact_ir(&mut <IrRequest>, secrets).0)`
//!   后 IR 语义等价于原 IR. (`redact_ir` 原地变异 IrRequest, 返回 `(RedactionMap, seed)`,
//!   `.0` 取 RedactionMap.)
//! - **C7 流式可逆性 (streaming restorability)**:
//!   [`StreamingRestorer`] 在任意 chunk 切分下保证 round-trip identity —
//!   `concat(push(c_1), push(c_2), ..., push(c_n), flush().1)` 严格等于
//!   `content.replace(mock, real)`. UTF-8 安全 (多字节字符不在 char boundary 中间切).
//!   范围与非流式叶子扫描面对齐 (2026-10 扩展, RED-7): 除内容字节流 (滑窗) 外,
//!   单事件内完整到达的字符串 — `BlockStart{ToolUse}` 的 id/name /
//!   `MessageDelta.stop_sequence` / `Error` message — 经
//!   [`StreamingRestorerSet`] 的 `restore_inline` (trait
//!   `crate::codec::stream::StreamRestoreHook` 方法) 就地还原 (与非流式同一
//!   matcher, 分派在 codec `StreamTranslate`, 见其 translate_event 时序注记).
//! - **C8 JSON 叶子级兜底 restore (fallback restorability)**: codec 无法 parse 上游
//!   响应时 (reader 拒绝 / 非 JSON body), [`restore_json_leaves_fallback`] 以
//!   "parse 为 JSON Value + 字符串值叶子替换" 兜底还原 mock, 尽力不让 mock 逃逸到
//!   客户端; 未命中/parse 失败返回 `None` 保持原字节透传 (byte-exact 优先).
//!   契约编号: contracts.md **RED-8**.
//! - **C9 placeholder 策略 (明示假值 + 蜜罐检测, #305 批2)**: strategy=placeholder 的
//!   secret 真值替换为确定性假值 `[REDACTED:{secret_id}]` ([`placeholder_for`]),
//!   **不走 probing** (值固定) 且**不参与 restore** — 响应侧原样保留明示假值.
//!   响应 finalize 时对 LLM 视角 message 做蜜罐检测 ([`detect_response_leaks`]):
//!   该请求配置的全部 placeholder secrets 真值出现于响应 → WARN (只含 secret ids)
//!   以及 record `leak_alerts` 打标; 检测不干预转发 (透传 + 报警, best-effort 漏报
//!   面见 contracts.md RED-10). 行为契约: contracts.md **RED-10**.
//! # 扫描覆盖范围
//!
//! [`redact_ir`] 扫描以下字段:
//! - `IrRequest::system` (system prompt blocks, 含 block 级 extra)
//! - `IrRequest::messages[].content[]` (所有 block 递归, 含 ToolUse input JSON 字符串叶子
//!   与 block 级 extra) 及 `IrRequest::messages[].extra` (消息级 extra, #269)
//! - `IrRequest::tools[].{name, description, input_schema}` (工具元数据) 及工具级 extra (#269)
//! - `IrRequest::stop` (stop sequences)
//! - `IrRequest::user` (user id)
//! - `IrRequest.extra` (顶层未建模字段, JSON 字符串叶子)
//!
//! **不扫描**: `IrRequest::model` (模型名不应该是 secret), `IrRequest.tools[].input_schema` 的非字符串叶子
//! (eg JSON Schema 的 type / properties 结构).
//! `IrTool::Raw` 条目与 Function 等覆盖 (整个 JSON 原文的字符串叶子, #321).
//!
//! # 流式 trade-off
//!
//! - **Text block / Text delta**: 必 redact. 流式响应通过 [`StreamingRestorer`] 做 sliding-window
//!   restore (尾部缓冲 N 字节, N = max mock len - 1), 避免跨 chunk mock 丢失 round-trip.
//! - **InputJsonDelta (流式 tool 参数片段)**: 同样走 [`StreamingRestorer`], 与 text 同算法.
//!   per-block 独立状态, 跨 block 互不干扰.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::codec::ir::{IrBlock, IrMessage, IrRequest, IrResponse, IrRole, IrTool};
use crate::config::OnProbeExhausted;
use crate::secrets::SecretEntry;

/// redact pipeline 内部错误. **永不**携带真实 secret 明文, 只记 secret id 与可诊断元数据.
///
/// # 设计动机
///
/// redact 是 secret-guard 的核心安全路径. 弱配置 (eg Auto 模式, charset 仅 digits,
/// length_range=(1,1), 仅 10 个候选值) 加上对抗性 IR 可能耗尽 mock 候选. 历史上以
/// `panic!` 报错, 消息含真实 secret 明文 (`secret.value`), 既能被恶意请求触发 DoS
/// 又把 secret 泄露到 stderr/日志. 改为 `Result` 后, 调用方 ([`redact_ir`]) 在 Err 时
/// 用 `warn!` (只记 secret id) 并**跳过该 secret 的本轮 redact** (该 secret 原样发往
/// 上游), 显著优于崩溃整个进程 (崩溃会让所有在途请求失败).
#[derive(Debug)]
pub struct RedactError {
    /// 触发错误的 secret id (来自 [`SecretEntry::id`]), 不含 value.
    pub secret_id: String,
    /// 可读的失败原因 (不含 secret 值).
    pub reason: RedactReason,
}

/// redact 失败的具体原因 (不含敏感数据).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactReason {
    /// mock probing 耗尽 (eg 配置的 charset/length 仅产生极少候选, 全部已在 IR 或 allocated 中).
    ProbingExhausted,
    /// 内部一致性错误 (C4 单射性违反, 仅在防御性检查触发).
    MockCollision,
    /// per-secret reject 策略命中 (#305, 契约 RED-9): secret 真值出现于请求,
    /// strategy=reject 显式拒绝转发. **与 probing 降级无关** — 是用户声明的策略
    /// 而非资源耗尽的降级, 不受 `on_probe_exhausted` fail_open/closed 模式影响.
    StrategyReject,
}

/// monitor 策略审计行的 mock 字段标记 (放行语义 — 无替换值; usage redacts
/// 视图 / by_secret 聚合直接呈现该标记)。
pub const MONITOR_PASSTHROUGH_MOCK: &str = "(passthrough)";

/// 改写映射: real ↔ mock 双向索引.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedactionMap {
    /// real_secret → mock_secret.
    pub real_to_mock: HashMap<String, String>,
    /// mock_secret → real_secret.
    pub mock_to_real: HashMap<String, String>,
    /// real_secret → 位置分类命中计数 (redact 审计, USAGE-7 治理归因:
    /// "哪个环节把 secret 塞进来"). 键是 real 明文 — 仅内存态, 持久化侧
    /// 由 usage 层翻译为 (secret_id, category) 行, 明文永不落盘.
    /// 形态 [`crate::codec::ir::HitLocations`] (IR 位置语义归 codec 域,
    /// redact 与 usage 均可依赖, 无横向边).
    pub hits: HashMap<String, crate::codec::ir::HitLocations>,
    /// 请求侧被 placeholder 策略替换过的 real 集合 (C9, RED-10): 这些条目的 mock
    /// (明示假值) **不参与 restore 投影** — 响应中原样保留. 含 real 明文,
    /// `#[serde(skip)]` 防意外序列化泄漏 (SEC-3; 消费面全在内存 per-request 管线).
    #[serde(skip)]
    pub placeholder_reals: HashSet<String>,
    /// 蜜罐检测观察名单 (C9, RED-10): 该请求配置的**全部** placeholder 策略
    /// `(secret_id, real)` 对 (非仅请求命中者 — LLM 从未见过真值, 响应中出现
    /// 即为异常), redact pipeline 入口预计算, 响应侧 finalize 时经
    /// [`detect_response_leaks`] 消费. 含 real 明文, `#[serde(skip)]` 同上.
    #[serde(skip)]
    pub leak_watch: Vec<(String, String)>,
    /// strategy=monitor (#410, RED-9) 的审计单元: (secret_id, 位置分布)。
    /// 真值放行 (real_to_mock 无条目), 命中统计独立成通道 — id-keyed,
    /// **不含真值明文**, 无需 #[serde(skip)] (对比 hits/placeholder_reals/leak_watch)。
    /// 消费面: derive_redact_hits (usage 审计投影)。
    pub monitor_hits: Vec<(String, crate::codec::ir::HitLocations)>,
}

impl RedactionMap {
    /// 任意 redact 活动 (替换映射或 monitor 审计) 均非空。**不参与** restore 家族
    /// 的快速路径判据 — restore 的数据面只有替换映射 (monitor 真值放行, 无需
    /// 还原), 那些调用方直接用 `real_to_mock.is_empty()`。
    pub fn is_empty(&self) -> bool {
        self.real_to_mock.is_empty() && self.monitor_hits.is_empty()
    }

    /// 是否存在需要 restore 的条目 (C9, RED-10): placeholder 条目不还原, 不算.
    /// 响应侧路径选择 (restore 家族 vs 字节透传) 的判据 — 仅有 placeholder
    /// 命中时响应走透传 (FWD-1 byte-exact 优先, 无合法修改需求), 蜜罐检测
    /// 经独立的 leak_watch 通道接线.
    pub fn has_restorable(&self) -> bool {
        self.restorable_entries().next().is_some()
    }

    /// 可还原条目迭代器 (mock → real, 排除 placeholder 条目 — C9, RED-10).
    /// restore 投影的统一数据面: `restore_str_inplace` 的替换遍历 /
    /// `StreamingRestorer` 的 hold 计算与 `find_safe_end` 扫描均从此迭代.
    fn restorable_entries(&self) -> impl Iterator<Item = (&String, &String)> + '_ {
        self.mock_to_real
            .iter()
            .filter(|(_, real)| !self.placeholder_reals.contains(*real))
    }

    /// 降级响应体中是否存在任一 restorable mock 的字节出现 — **mock 实存检测**.
    /// 仅作可观测性 gate (`proxy::helpers::warn_mock_not_restored` 的降噪判据,
    /// #395), 不参与数据流. 双形态匹配: mock 在 JSON body 字符串值中出现时,
    /// 含 `"`/`\`/控制字符的 mock 会被 JSON 序列化转义 (dag search 侧 SEC-1
    /// 扫描的同款考量), 故 raw 与转义形态各查一次; 仅字母数字的 mock (绝大多数)
    /// 两形态恒等. 漏检方向 = 少打一条 WARN (观测面损失, 非安全面) — 漏面 = 非
    /// serde_json 标准的转义变体 (如 `\/` / `\u0008` 形态的编码器).
    pub(crate) fn contains_any_restorable_mock(&self, hay: &[u8]) -> bool {
        fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
            !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
        }
        self.restorable_entries().any(|(m, _)| {
            contains_bytes(hay, m.as_bytes())
                || serde_json::to_string(m).is_ok_and(|esc| {
                    // 剥序列化引号得转义形态; 与 raw 恒等时 (字母数字 mock) 跳过.
                    let esc = &esc[1..esc.len() - 1];
                    esc != m && contains_bytes(hay, esc.as_bytes())
                })
        })
    }

    /// 插入映射. 若 mock 已映射到**不同** real (C4 单射性违反), 返回 `RedactError`
    /// (defense-in-depth; C4 保证正常路径不会触发).
    ///
    /// **安全**: `RedactError` 只携带 `secret_id` 与 `reason` (不含 mock 值也不含 real 明文).
    /// 旧实现用 `assert!` 把 `{existing:?}` 与 `{real:?}` (真实 secret 明文) 写入 panic
    /// 消息, 既是 DoS 面又是泄密面. collision 路径的 `secret_id` 由调用方传入, 让
    /// `redact_ir` 的降级 `warn!` 日志能定位到具体 secret (旧实现在 collision 时填空串,
    /// 仅探测耗尽路径有 secret_id, 两者不对称).
    pub fn insert(
        &mut self,
        real: String,
        mock: String,
        secret_id: &str,
    ) -> Result<(), RedactError> {
        if let Some(existing) = self.mock_to_real.get(&mock)
            && existing != &real
        {
            return Err(RedactError {
                secret_id: secret_id.to_string(),
                reason: RedactReason::MockCollision,
            });
        }
        self.mock_to_real.insert(mock.clone(), real.clone());
        self.real_to_mock.insert(real, mock);
        Ok(())
    }

    pub fn mock_for(&self, real: &str) -> Option<&str> {
        self.real_to_mock.get(real).map(|s| s.as_str())
    }

    pub fn real_for(&self, mock: &str) -> Option<&str> {
        self.mock_to_real.get(mock).map(|s| s.as_str())
    }
}

// ─── 内部算法 ──────────────────────────────────────────────────────────────

/// placeholder 策略 (C9, RED-10) 的明示假值形态: `[REDACTED:{secret_id}]`.
///
/// 契约: 确定性 (同 id 恒同值, 不依赖 seed — 与 mock 的 probing 模型正交);
/// 唯一性 (secret id 唯一 ⇒ placeholder 唯一, validate_id 保证 id 非空且
/// 字符集受限, 不同 id 必产生不同形态); 不含真值子串 (id 来自受控字符集,
/// 与 real 无交集保证由 [`crate::secrets::validate_value`] 的最小长度与
/// 用户配置语义承担).
pub fn placeholder_for(id: &str) -> String {
    format!("[REDACTED:{id}]")
}

/// 计算 policy 的 init seed (per-request seed 链的起点).
///
/// 对同一 policy (相同 secrets 集合 + 策略) 总产生同一 init seed →
/// 同一候选序列起点 (C3 前缀缓存友好性的根基).
pub fn init_seed(secrets: &[SecretEntry]) -> u64 {
    // 此处保留直接增量 hasher (未走 crate::util::hash64): 原实现逐元素 hash
    // (value, mock_strategy) 不带长度前缀; 若改用 hash64(&Vec) 会引入 len 字节,
    // 改变历史 seed 值 (违反"保持算法不变"). 语义上仍是 SipHash.
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for s in secrets {
        s.value.hash(&mut h);
        s.mock_strategy.hash(&mut h);
    }
    if h.finish() == 0 {
        // 避免与 passthrough sentinel (0) 冲突.
        1
    } else {
        h.finish()
    }
}

/// 在给定 per-request `seed` 下, 为单个 secret 生成候选 mock (不做唯一性检查).
///
/// counter 是 per-secret 的 probing 计数器: 0 是首选, 冲突时递增.
fn candidate_for(secret: &SecretEntry, seed: u64, counter: u32) -> String {
    crate::mock::gen_candidate(&secret.value, &secret.mock_strategy, seed, counter)
}

/// 生成一个在当前 IR 中**未出现**且**未分配过**的 mock.
///
/// 探测上限: 超过此 counter 即判定 IR 对抗性, 返回 Err (降级跳过).
///
/// 生产用 2^20 (~1M): 对任何合法 charset/length 都有充裕候选空间, 真实命中耗尽
/// 极不可能. 测试用更小的值 (512) 以便 `redact_ir_skips_secret_*` 耗尽测试能在毫秒级
/// 触发 (而非真的循环 1M 次, 覆盖率插桩下会放大数百倍拖垮 CI). 512 对合法多 secret
/// 场景 (如 c4_injectivity 的 100 secret) 仍有充裕探测空间, 不会误触发降级.
#[cfg(not(test))]
const MOCK_PROBE_LIMIT: u32 = 1 << 20;
#[cfg(test)]
const MOCK_PROBE_LIMIT: u32 = 512;

/// per-request seed 模型: 所有 secret 共享同一 seed. counter 是 per-secret 的 probing.
///
/// 返回 `Err(RedactError)` 当探测耗尽 (`MOCK_PROBE_LIMIT` 次仍未找到唯一 mock). 旧实现用 `panic!`,
/// 消息含 `secret.value` (真实 secret 明文) 与 `secret.mock_strategy`, 可被弱配置 +
/// 对抗性 IR 触发, 既 DoS 又泄密. 改为 `Result` 后由 [`redact_ir`] 决策降级策略.
///
/// **性能 (hybrid 延迟缓存)**: counter=0 走零拷贝遍历 ([`ir_request_contains`]); 首次后续
/// probing (counter=1) 时构造叶子缓存 ([`collect_ir_str_leaves`], 一次性收集 IR 字符串
/// 叶子引用, counter≥2 复用同一实例). 这把历史 O(K×P×L×n) (每次 probing 递归 match
/// IrBlock 结构) 在 P≥2 场景降为 O(K×(L+P×n)) —— 结构遍历 L 只发生 1 次. secret 不跨
/// 叶子边界, 缓存按叶子独立 contains 即正确. 详细 benchmark 见 `benches/redact.rs`.
fn gen_mock_for_ir(
    ir: &IrRequest,
    secret: &SecretEntry,
    seed: u64,
    allocated: &HashSet<String>,
) -> Result<String, RedactError> {
    let mut counter: u32 = 0;
    // 延迟预拼接缓存: 首次 probing 冲突 (counter≥1) 时才构造, 避免常见 P=1 场景的开销.
    let mut ir_leaves_cache: Option<Vec<&str>> = None;
    loop {
        let candidate = candidate_for(secret, seed, counter);
        // 空候选必须短路: ir_request_contains 内部对空 needle 返回 false (对齐),
        // 但缓存路径 `leaf.contains("")` 返回 true (Rust std 行为); 弱配置 (eg 空
        // global_mock_prefix + pool.is_empty() 时 gen_candidate 返回空 prefix) 会触发.
        let in_ir = if candidate.is_empty() {
            false
        } else if counter == 0 {
            // 首次 probing: 零拷贝遍历 IR 结构.
            ir_request_contains(ir, &candidate)
        } else {
            // 后续 probing: 复用预拼接缓存 (首次后续构造).
            ir_leaves_cache
                .get_or_insert_with(|| collect_ir_str_leaves(ir))
                .iter()
                .any(|leaf| leaf.contains(&candidate))
        };
        if !in_ir && !allocated.contains(&candidate) {
            return Ok(candidate);
        }
        counter += 1;
        if counter > MOCK_PROBE_LIMIT {
            return Err(RedactError {
                secret_id: secret.id.clone(),
                reason: RedactReason::ProbingExhausted,
            });
        }
    }
}

// ─── 公开 API: IR 级 redact / restore ─────────────────────────────────────

/// 在 [`IrRequest`] 中查找所有 secret 并替换为 mock.
///
/// per-request seed 模型: 所有 secret 共享一个 seed (整个 redactMap 的候选序列起点)。
/// counter 是 per-secret 的 probing 计数器。返回 `(RedactionMap, seed)`:
/// - seed = 0 表示无 secret 命中 (passthrough), DAG node 存 0.
/// - seed ≠ 0 = init_seed(secrets), DAG node 存它用于 lazy 重建.
///
/// C2 (in-context uniqueness): gen_mock_for_ir 检查 pre-replace IR.
/// C4 (injectivity): allocated 集合保证 mock 互不冲突.
///
/// # Probing 耗尽降级 (FailOpen, 历史行为)
///
/// 弱配置 (charset/length 仅产生极少候选) + 对抗性 IR 可能让 mock probing 耗尽,
/// 此函数会 **warn + 跳过该 secret** (原样转发到上游), 优先保进程存活. 这与 secret-guard
/// 核心使命 (防泄露) 相悖; 若需严格拒绝转发, 用 [`redact_ir_checked`] 配合
/// [`OnProbeExhausted::FailClosed`].
///
/// 注: 本函数是不读配置的历史 API (单测在用), 硬编码 FailOpen. 生产路径经
/// [`redact_ir_checked`] 读 `[redact] on_probe_exhausted`, 默认已翻转为
/// FailClosed (SEC-10 降级偏安全); FailOpen 仅在显式配置时生效.
pub fn redact_ir(ir: &mut IrRequest, secrets: &[SecretEntry]) -> (RedactionMap, u64) {
    // 历史行为: FailOpen. 遇 Err 仍降级跳过 (与旧实现语义完全一致, 向后兼容).
    match redact_ir_inner(ir, secrets, OnProbeExhausted::FailOpen) {
        Ok(out) => out,
        // FailOpen 模式下 probing 降级在 inner 内部已 warn+skip, 不会走到这里.
        // 唯一例外是 strategy=reject (#305): 显式策略不受 mode 豁免, inner 无条件
        // 返回 Err. 本历史 API 无 Err 通道 (签名返回 tuple), 只能降级 warn + 空 map;
        // 生产路径全部经 redact_ir_checked (reject 在那里正确拒绝转发), 本 API 仅供单测.
        Err(e) => {
            warn!(
                secret_id = %e.secret_id,
                reason = ?e.reason,
                "redact_ir (fail_open) returned error unexpectedly; skipping this secret"
            );
            let seed = if secrets.is_empty() {
                0
            } else {
                init_seed(secrets)
            };
            (RedactionMap::default(), seed)
        }
    }
}

/// 在 [`IrRequest`] 中 redact, 按 `mode` 决定 probing 耗尽时的策略.
///
/// - [`OnProbeExhausted::FailOpen`]: 与 [`redact_ir`] 行为一致 (warn + skip, 向后兼容).
/// - [`OnProbeExhausted::FailClosed`]: 任一 secret probing 耗尽或 insert collision 时
///   立即返回 `Err(RedactError)`, 调用方应拒绝转发该请求 (eg 返回 503), 防止 secret 泄露.
///
/// **FailClosed 的副作用语义**: 返回 Err 前, IR 可能已被部分 redact (在耗尽前的成功 secret
/// 已被改写). 调用方必须丢弃这个 IR 副本, 不能部分转发. 当前 proxy 层实现是直接返回
/// 错误响应, 不使用部分 redact 的 IR.
pub fn redact_ir_checked(
    ir: &mut IrRequest,
    secrets: &[SecretEntry],
    mode: OnProbeExhausted,
) -> Result<(RedactionMap, u64), RedactError> {
    redact_ir_inner(ir, secrets, mode)
}

/// redact 内部共享实现. `mode` 控制 probing 耗尽时的策略.
///
/// FailOpen 模式下 probing 降级不返回 Err (内部 warn+skip, 与旧 `redact_ir` 语义一致);
/// FailClosed 模式下首次遇到 probing 耗尽或 insert collision 即返回 Err.
/// 例外: strategy=reject (#305) 是显式策略, 两种模式下都返回 Err (见循环内检查).
fn redact_ir_inner(
    ir: &mut IrRequest,
    secrets: &[SecretEntry],
    mode: OnProbeExhausted,
) -> Result<(RedactionMap, u64), RedactError> {
    let mut map = RedactionMap::default();
    if secrets.is_empty() {
        return Ok((map, 0));
    }

    // 蜜罐观察名单 (C9, RED-10): 该请求配置的**全部** placeholder 策略 secrets
    // (非仅请求命中者 — LLM 从未见过真值, 响应中出现即为异常, 覆盖 "模型凭空
    // 说出真值" 的最强蜜罐场景). 响应侧 finalize 时消费 (detect_response_leaks);
    // 请求未命中任何 placeholder secret 时 map.real_to_mock 为空但 leak_watch
    // 仍非空 (检测照常, 与 restore 路径选择解耦).
    map.leak_watch = secrets
        .iter()
        .filter(|s| {
            s.strategy == crate::secrets::SecretStrategy::Placeholder && !s.value.is_empty()
        })
        .map(|s| (s.id.clone(), s.value.clone()))
        .collect();

    let mut sorted: Vec<&SecretEntry> = secrets.iter().filter(|e| !e.value.is_empty()).collect();
    sorted.sort_by_key(|e| std::cmp::Reverse(e.value.len()));
    sorted.dedup_by(|a, b| a.value == b.value);

    let mut allocated: HashSet<String> = HashSet::new();
    let seed = init_seed(secrets);
    let mut hit_any = false;

    for secret in sorted {
        if !ir_request_contains(ir, &secret.value) {
            continue;
        }
        hit_any = true;
        // strategy=reject (#305, RED-9): 真值出现于请求即整请求拒绝, 位于位置统计与
        // mock 生成之前. **无条件 return Err** — reject 是用户显式声明的策略而非降级,
        // 不受 mode (on_probe_exhausted fail_open/closed) 影响: fail_open 只豁免 probing
        // 降级类失败, 不豁免显式拒绝策略.
        if secret.strategy == crate::secrets::SecretStrategy::Reject {
            return Err(RedactError {
                secret_id: secret.id.clone(),
                reason: RedactReason::StrategyReject,
            });
        }
        // 位置统计 (替换前, 只读): 仅对命中的 secret 执行, 与替换遍历同阶
        // (USAGE-7 治理归因 — 哪个环节把 secret 塞进来; monitor 分支消费同一
        // 份统计进审计通道, reject 在上方已提前 return 不需要).
        let locations = count_hit_locations(ir, &secret.value);
        // strategy=monitor (#410, RED-9): 真值命中 → 放行 (IR 零改写, 无 mock 生成,
        // 不入 allocated) + 位置统计进审计通道。真值对上游可见是显式授权 (非降级,
        // on_probe_exhausted 不适用)。遮蔽边界 (同值多 entry 先者胜 / 长 redact 值
        // 嵌套包含 monitor 值时整体替换) 与 RED-9 既有登记同型; 注意第三方向 —
        // **本 monitor 值内嵌更短的 redact/placeholder 值时, 后续 redact 循环仍会
        // 替换该子串** (机密性优先于放行意图): monitor 审计照记, 但 wire 上该子串
        // 是 mock — 审计的 "(passthrough)" 指策略处理而非逐字节原样, 见 RED-9
        // 遍历顺序边界第三条。
        if secret.strategy == crate::secrets::SecretStrategy::Monitor {
            map.monitor_hits.push((secret.id.clone(), locations));
            continue;
        }
        // strategy=placeholder (C9, RED-10, #305 批2): 真值 → 明示假值
        // `[REDACTED:{id}]` (确定性, 不走 probing — mock 生成跳过), 响应侧不还原
        // (placeholder_reals 标记, restore 投影跳过). IR 已含 placeholder
        // (上轮 echo 回传) 是幂等正常态: 命中判定只看真值, 不构成冲突.
        if secret.strategy == crate::secrets::SecretStrategy::Placeholder {
            let ph = placeholder_for(&secret.id);
            match map.insert(secret.value.clone(), ph.clone(), &secret.id) {
                Ok(()) => {
                    ir_request_replace_all(ir, &secret.value, &ph);
                    map.placeholder_reals.insert(secret.value.clone());
                    map.hits.insert(secret.value.clone(), locations);
                }
                Err(e) => {
                    // insert collision (防御性检查触发) 的降级与 redact 分支共用
                    // (SEC-10 语义单一来源).
                    degrade_on_insert_collision(mode, e, "placeholder")?;
                }
            }
            continue;
        }
        match gen_mock_for_ir(ir, secret, seed, &allocated) {
            Ok(mock) => {
                // 先 insert 到 map (防御性 C4 检查); 成功后再改写 IR + allocated,
                // 确保 map 与 IR 状态一致 (避免改写了 IR 但 map 缺失映射, 导致 restore 失败).
                match map.insert(secret.value.clone(), mock.clone(), &secret.id) {
                    Ok(()) => {
                        ir_request_replace_all(ir, &secret.value, &mock);
                        allocated.insert(mock);
                        map.hits.insert(secret.value.clone(), locations);
                    }
                    Err(e) => {
                        // insert 的 collision 在防御性检查中触发时, 同样降级跳过 (不 panic).
                        // 不改写 IR: secret 原样发往上游 (与探测耗尽的降级语义一致).
                        degrade_on_insert_collision(mode, e, "redact")?;
                    }
                }
            }
            Err(e) => {
                // 探测耗尽: 弱配置 (eg charset/length 仅产生极少候选) + 对抗性 IR.
                match mode {
                    OnProbeExhausted::FailOpen => {
                        // 降级: 跳过该 secret (原样发往上游), 不替换. 优于崩溃整个进程.
                        // 仅在显式 fail_open 下到达 (默认已翻转为 fail_closed, SEC-10).
                        // 安全: 只记 secret id 与 reason, 永不记 secret value.
                        warn!(
                            secret_id = %e.secret_id,
                            reason = ?e.reason,
                            "mock probing exhausted; skipping this secret (forwarded unredacted \
                             by explicit fail_open). consider widening charset or length_range \
                             for this secret, or remove [redact] on_probe_exhausted = \"fail_open\" \
                             to restore the fail_closed default"
                        );
                    }
                    OnProbeExhausted::FailClosed => {
                        // FailClosed: 拒绝转发. 不 warn (caller 决定日志策略), 直接返回错误.
                        return Err(e);
                    }
                }
            }
        }
    }

    let final_seed = if hit_any { seed } else { 0 };
    Ok((map, final_seed))
}

/// insert collision (防御性 C4 检查触发) 的降级分发 — redact 与 placeholder
/// (C9) 两分支共用, SEC-10 降级语义的单一来源:
/// - FailOpen: warn (只记 secret id, 不含 value) + 跳过该 secret (原样发往上游);
/// - FailClosed: 返回 `Err` 拒绝转发 (不 warn, caller 决定日志策略).
///
/// `label` 仅插入 warn 文案的归因标签 ("redact" / "placeholder"), 输出形态两
/// 分支逐字一致.
fn degrade_on_insert_collision(
    mode: OnProbeExhausted,
    e: RedactError,
    label: &str,
) -> Result<(), RedactError> {
    match mode {
        OnProbeExhausted::FailOpen => {
            warn!(
                secret_id = %e.secret_id,
                reason = ?e.reason,
                "{label} insert failed; skipping this secret (forwarded unredacted)"
            );
            Ok(())
        }
        OnProbeExhausted::FailClosed => Err(e),
    }
}

/// 在 [`IrResponse`] 中反向替换 mock 为真实 secret.
///
/// 非流式响应的 restore 路径. 遍历结构由 [`StringLeafOps for IrResponse`] 提供,
/// 与 `ir_request_contains` / `ir_request_replace_all` 自动对齐.
pub fn restore_ir_response(ir: &mut IrResponse, map: &RedactionMap) {
    // restore 的数据面只有替换映射 (monitor 真值放行无 mock, placeholder 条目
    // 在 restorable_entries 过滤) — 快速路径按 real_to_mock 判空。
    if map.real_to_mock.is_empty() {
        return;
    }
    ir.for_each_str_leaf_mut(&mut |s| restore_str(s, map));
}

/// 蜜罐泄露检测 (C9, RED-10): 扫描 LLM 视角 (**restore 前**) 的响应 message
/// 文本叶子, 返回真值出现于响应中的 placeholder 策略 secret id 列表 (排序去重).
///
/// 契约:
/// - 检测面 = `leak_watch` 全部条目 (该请求配置的全部 placeholder secrets,
///   非仅请求命中者 — 覆盖 "模型凭空说出真值" 的最强蜜罐场景).
/// - 扫描对象是 message content 的字符串叶子 (与 restore 的投影面差异:
///   restore 额外覆盖 `stop_sequence` 等 IrResponse 元字段, 检测不扫 —
///   终止符是极短 token, 真值出现在其中的概率可忽略); 扫描发生在 unescape
///   后的 IR 叶子上, 无 JSON escape 盲区.
/// - **不干预转发**: 本函数纯检测 (只读), 替换/拦截均不做 — 检测到真值意味着
///   泄露已发生, 客户端看到真值 = 用户立即看到证据; 流式字节已流出, 替换会
///   造成流式/非流式行为不一致.
/// - best-effort (ROB-*): 永不 panic; `leak_watch` 空或 message 无 content 时
///   返回空 vec (调用方对 message 为 None 的场景直接跳过).
/// - real 空串防御性跳过 (`contains("")` 恒 true 会全量误报).
///
/// 返回的 id 列表供调用方 WARN (只含 id, SEC-3) 与 record `leak_alerts` 打标.
pub fn detect_response_leaks(message: &IrMessage, leak_watch: &[(String, String)]) -> Vec<String> {
    if leak_watch.is_empty() {
        return Vec::new();
    }
    let mut hit_ids: HashSet<String> = HashSet::new();
    for block in &message.content {
        block.for_each_str_leaf(&mut |leaf| {
            for (id, real) in leak_watch {
                if !real.is_empty() && leaf.contains(real.as_str()) {
                    hit_ids.insert(id.clone());
                }
            }
        });
    }
    let mut out: Vec<String> = hit_ids.into_iter().collect();
    out.sort();
    out
}

/// 兜底 restore (C8): 把 bytes parse 为单个 JSON Value, 遍历所有字符串**值叶子**,
/// 把 mock 替换回真实 secret. 仅在**至少发生一次替换**时返回 `Some(新字节)`;
/// 未命中任何 mock / parse 失败 / map 空一律返回 `None` — 调用方保持**原字节透传**
/// (FWD-1 byte-exact: 未命中 mock 的响应绝不能被重序列化).
///
/// # 为什么必须走 JSON 树遍历而非字节级 find/replace
///
/// real secret 若含 `"` / 反斜杠 / 控制字符, 其在 JSON wire 上的形态是**转义后的**
/// (`\"` / `\\` / `\uXXXX`); 字节级把 mock 替换为 real 原文会把这些字符以**未转义**
/// 形态插入, 破坏 JSON 结构 (raw `"` 提前终止字符串). JSON 树遍历在 String 值上做
/// 替换, serde_json 重序列化时正确处理转义 — 输出仍是合法 JSON 且叶子 == real 原文
/// (非 ASCII 字符同理: 语义上是同一个 String, 与 wire 形态无关). 此差异化价值由
/// `restore_json_leaves_fallback_escapes_real_secret_correctly` 守卫.
///
/// # 契约 (ROB: best-effort 永不 panic)
///
/// - parse 失败返回 `None` (调用方透传原字节).
/// - body 必须是**单个** JSON Value; SSE-shaped 多帧 body parse 失败 → `None`
///   (留透传, 属已知限制, 见根 AGENTS.md "流式 + Redact" 条目).
/// - 只遍历字符串**值**叶子 (Object 的 value / Array 元素递归), 不碰 Object key
///   (key 极少承载 LLM echo 的 secret 内容, 改 key 会改变协议字段语义).
///
/// 调用方: `proxy::fan_out::fan_out_buffered_ir` / `proxy::cross_proto::cross_proto_forward`
/// 的 parse-失败 fallback 分支 (codec reader 拒绝 / 非 JSON body 时尽力不让 mock 逃逸).
/// 注: 生产调用方持有外层已 parse 的 Value, 实际走 [`restore_json_value_fallback`]
/// (零二次 parse); 本 bytes 包装变体是契约测试面 (contracts.md RED-8) 与未来调用方的入口.
pub fn restore_json_leaves_fallback(bytes: &[u8], map: &RedactionMap) -> Option<Vec<u8>> {
    // 同 restore_ir_response: 按 real_to_mock 判空 (monitor 条目无还原面)。
    if map.real_to_mock.is_empty() {
        return None;
    }
    let mut v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    restore_json_value_fallback(&mut v, map).then(|| serde_json::to_vec(&v).ok())?
}

/// [`restore_json_leaves_fallback`] 的已-parse 变体: 调用方已持有 body 的 JSON
/// Value (codec reader 拒绝分支 — 外层 `from_slice` 刚成功), 复用它避免第二次
/// 完整 parse。原地改写 `v` 的字符串值叶子, 返回是否发生了至少一次替换;
/// `false` 时 `v` 与传入等价 (调用方保持原字节透传, 无需重序列化)。
pub fn restore_json_value_fallback(v: &mut serde_json::Value, map: &RedactionMap) -> bool {
    // 同 restore_ir_response: 按 real_to_mock 判空 (monitor 条目无还原面)。
    if map.real_to_mock.is_empty() {
        return false;
    }
    let mut replaced = false;
    v.for_each_str_leaf_mut(&mut |s| {
        replaced |= restore_str_inplace(s, map);
    });
    replaced
}

/// disabled secret 明文放行检测 (#161): 对每个 decision=Disabled 的 secret, 检查其
/// value 字节是否出现在原始请求 body 中; 命中的逐条 WARN (含 secret id).
///
/// 背景: decision=Disabled 的语义是 "关闭对该 secret 的保护 (明文直通上游)", 但这些
/// secret 不进入 [`redact_ir`] 的输入 (effective_raw 已排除), 转发链此前对此完全
/// 静默. 本函数补上 "命中才告警" 的可观测性 — 与 issue #161 要求一致:
/// - **挂载层级 (dispatch, 覆盖全路径)**: 对 raw 请求字节扫描而非解析后的 IR —
///   这样同协议透传快捷分支 (effective secrets 全部 disabled 时 `secrets_snapshot`
///   为空, 不进 codec) 也能告警. 该分支恰是 #161 最核心的场景 ("唯一的 secret 被
///   disable 后每个请求都明文放行且零日志").
/// - **精确度说明**: 字节包含检查对 JSON 转义 (value 含 `"`/控制字符时 wire 上
///   形如 `\uXXXX`) 会漏检 — 漏检仅少打一条告警, 无安全影响, 可接受.
/// - **安全**: 日志只含 secret id, 永不含 secret value (SEC 纪律, 同其他 redact warn).
/// - **成本**: 仅当存在 disabled secret 时才扫描 (每 disabled secret 一次子串搜索);
///   disabled 是罕见配置, 常态零开销. 搜索用 [`memchr::memmem::find`] (均摊 O(n)),
///   替代朴素 O(n·m) 窗口比较 — 大 body (数 MiB) × 每 disabled secret 数十万次
///   窗口比较在 memmem 下消失. 每 needle 单次搜索, one-shot 自由函数即可 (无需
///   Finder 句柄 — 它为跨多次搜索复用而生); secret 可经 WebUI 动态增删, 不引入
///   跨请求缓存 (失效复杂度不值得, 同 [`redact_ir`] 对 secrets 快照的 per-request
///   语义).
///
/// 返回命中数 (供测试断言; 调用方无需使用返回值).
pub fn warn_disabled_secrets_in_body(body: &[u8], disabled: &[SecretEntry]) -> usize {
    let mut hits = 0;
    for secret in disabled {
        if secret.value.is_empty() {
            continue;
        }
        if memchr::memmem::find(body, secret.value.as_bytes()).is_none() {
            continue;
        }
        hits += 1;
        warn!(
            secret_id = %secret.id,
            "secret forwarded in plaintext (decision=disabled): protection for this \
             secret is turned off, its real value is sent to the upstream provider"
        );
    }
    hits
}

// ─── StreamingRestorer: sliding window restore ──────────────────────────────

// DeltaKind 已上移到 `codec::stream` (StreamRestoreHook 接口倒置的一部分, 见
// #145 偏差 2: codec 不再 import redact, restore 能力由调用方注入). 这里 re-export
// 保持 `redact::DeltaKind` 既有路径兼容 (redact 依赖 codec 是既定向下依赖).
pub use crate::codec::stream::DeltaKind;

/// Sliding-window mock→real restorer for streaming `IrStreamEvent`s.
///
/// # 为什么需要 sliding window
///
/// 流式响应里 mock (如 `MOCKABC123`) 可能跨多个 chunk:
/// ```text
/// event 1 TextDelta: "the secret is MOCKAB"
/// event 2 TextDelta: "C123 end"
/// ```
/// 单 event 不含完整 mock, 直接 `restore_str_inplace` 找不到匹配.
/// [`StreamingRestorer`] 在尾部缓冲一定字节, 凑齐完整 mock 再 emit, 保证 round-trip identity.
///
/// # 算法
///
/// 1. push(content) → 与当前 buffer 拼接.
/// 2. 在 combined 中扫描所有 mock, 取最大 `mock_end_byte_offset`.
/// 3. `safe_end = max(mock_end_max, combined.len().saturating_sub(hold))`,
///    `hold = max_mock_len - 1` (防御 mock 跨 chunk).
/// 4. emit `combined[..safe_end]` (restore 后); 保留 `combined[safe_end..]` 进 buffer.
/// 5. [`Self::flush`] 在流/Block 结束时清空 buffer, 对剩余部分做 best-effort restore.
///
/// # Invariant
///
/// - `buffer.len() ≤ hold + 3` (push 后必然 trim; +3 是 UTF-8 char boundary 回退上限).
/// - `max_mock_len` 在构造时锁定 (proxy/ 保证 redact snapshot 期间 RedactionMap 不变).
/// - 一个 restorer 对应单个 block index, 期间 delta kind 不变 (text 或 input_json 二选一).
///
/// # Scope / Out of scope
///
/// - 处理 [`IrDelta::TextDelta`](crate::codec::ir::IrDelta::TextDelta) /
///   [`IrDelta::InputJsonDelta`](crate::codec::ir::IrDelta::InputJsonDelta) /
///   [`IrDelta::ReasoningDelta`](crate::codec::ir::IrDelta::ReasoningDelta)
///   (内容字节流, per-block 滑窗).
/// - 单事件内完整到达的字符串 (`BlockStart{ToolUse}` 的 id/name /
///   `MessageDelta.stop_sequence` / `IrStreamEvent::Error`) 不经过本类型的滑窗 —
///   由集合层 [`StreamingRestorerSet`] 的 `restore_inline` (trait
///   `crate::codec::stream::StreamRestoreHook` 方法) 直接
///   `restore_str_inplace` (与非流式同一 matcher; 分派在 codec StreamTranslate,
///   时序 = 任何 writer 调用之前, 见 translate_event 注记).
#[derive(Debug)]
pub struct StreamingRestorer {
    /// 预计算的替换对 (mock, real) 按 mock.len() 倒序 — push/flush 的 Text 与
    /// Reasoning 路径 + find_safe_end 的 raw 扫描共用 (#356 子项3: 长度倒序).
    pairs: Vec<(String, String)>,
    /// InputJson 路径的替换对 (json_wire_escaped(mock), json_wire_escaped(real))
    /// 按转义形态长度倒序 — 内嵌 JSON 文本中的 mock 以转义形态出现 (#356 子项9).
    escaped_pairs: Vec<(String, String)>,
    /// 尾部 hold 字节数 = max(mock 长度, 转义形态长度) - 1 (防御跨 chunk mock).
    hold: usize,
    /// 当前未 emit 的尾部 buffer.
    buffer: String,
    /// 最后一次 push 的 delta 类型. flush 时按此类型包装返回.
    /// 默认 Text (一个 block 的第一个 push 之前不会有 flush).
    last_kind: DeltaKind,
}

impl StreamingRestorer {
    /// 构造. `map` 为空 (或仅 placeholder 条目) 时所有 push 直接透传 (zero overhead).
    ///
    /// hold 计算排除 placeholder 条目 (C9, RED-10): 它们不被 restore, 无需为
    /// 其防跨 chunk 而缓冲尾部字节. hold 覆盖 **raw 与 JSON 转义两种形态** 的
    /// 最大长度 — InputJson 路径的 mock 转义形态可能比 raw 长 (`"`/`\`/控制
    /// 字符各 +1/+1/+5 字节), hold 按 raw 算会在转义形态跨 chunk 时提前 emit
    /// (#356 子项9).
    pub fn new(map: RedactionMap) -> Self {
        let pairs = ordered_restore_pairs(&map);
        let escaped_pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(m, r)| (json_wire_escaped(m), json_wire_escaped(r)))
            .collect();
        let max_len = pairs
            .iter()
            .chain(escaped_pairs.iter())
            .map(|(m, _)| m.len())
            .max()
            .unwrap_or(0);
        Self {
            pairs,
            escaped_pairs,
            hold: max_len.saturating_sub(1),
            buffer: String::new(),
            last_kind: DeltaKind::Text,
        }
    }

    /// 喂入一段 content delta (TextDelta / InputJsonDelta 的字符串部分).
    ///
    /// 返回可以安全 emit 的部分 (mock 已替换为 real).
    /// 末尾 hold 字节保留在 buffer 等下一个 chunk 凑齐.
    ///
    /// 替换形态按 [`DeltaKind`] 分流 (#356 子项9): Text/Reasoning 是纯文本叶子,
    /// mock 以 raw 出现; InputJson 是**内嵌 JSON 文本**, mock 以 JSON 转义形态
    /// 出现 (`json_wire_escaped`) — 含 `"`/`\` 的 mock 在两种形态下字节不同,
    /// 按各自形态替换才能双向命中.
    pub fn push(&mut self, content: String) -> String {
        if self.pairs.is_empty() {
            return content;
        }
        let mut combined = std::mem::take(&mut self.buffer);
        combined.push_str(&content);
        let safe_end = self.find_safe_end(&combined);
        // split_off(safe_end) 把 combined 切成 [...safe_end) + [safe_end...).
        // self.buffer 持有 tail, combined 持有 head; 避免 clone + truncate.
        self.buffer = combined.split_off(safe_end);
        replace_pairs_inplace(&mut combined, self.replacement_pairs());
        combined
    }

    /// 设置下次 flush 时使用的 delta kind (text / input_json).
    /// 由 StreamTranslate 在每次 BlockDelta 时同步, 确保 flush 返回正确类型.
    pub fn set_kind(&mut self, kind: DeltaKind) {
        self.last_kind = kind;
    }

    /// 当前 kind 对应的替换对 (raw / JSON 转义形态).
    fn replacement_pairs(&self) -> &[(String, String)] {
        match self.last_kind {
            DeltaKind::InputJson => &self.escaped_pairs,
            DeltaKind::Text | DeltaKind::Reasoning => &self.pairs,
        }
    }

    /// Block 结束 (BlockStop) 时调用. 若上游异常未发 BlockStop,
    /// 由 caller (StreamTranslate) 在 MessageStop / finish() 时主动调用以避免 mock 尾部泄漏.
    /// 返回 (delta_kind, restored_content).
    pub fn flush(&mut self) -> (DeltaKind, String) {
        let kind = self.last_kind;
        if self.buffer.is_empty() {
            return (kind, String::new());
        }
        let mut remaining = std::mem::take(&mut self.buffer);
        // buffer 非空蕴含 pairs 非空 (push 在 pairs 为空时直接返回 content, 从不写 buffer).
        let pairs = self.replacement_pairs();
        replace_pairs_inplace(&mut remaining, pairs);
        (kind, remaining)
    }

    /// 找出 combined 中可以安全 emit 的末尾 offset.
    ///
    /// 规则: max(最后一个 mock 末尾, len - hold).
    /// 保证 mock 不会跨 emit / buffer 边界.
    ///
    /// 特殊: 当 len ≤ hold 时返回 0 (全部 hold), 避免短 chunk 提前 emit mock 前缀.
    ///
    /// UTF-8 安全: 返回值必然落在 char boundary 上 (回退到最近的 boundary).
    /// buffer 不变式从 `≤ hold` 放宽到 `≤ hold + 3` (UTF-8 char 最多 4 字节).
    ///
    /// 扫描面: raw 与 JSON 转义**两种形态**的全部 mock (#356 子项9 — InputJson
    /// 路径按转义形态匹配; 对 Text 形态误扫转义序列的概率≈0, 不构成误伤,
    /// 保守扫描两种).
    fn find_safe_end(&self, combined: &str) -> usize {
        let len = combined.len();
        if self.hold == 0 {
            return len;
        }
        if len <= self.hold {
            return 0;
        }
        let mut max_mock_end = 0usize;
        // 只扫描可还原 mock (placeholder 条目不被 restore, 不构成 hold 依据 — C9).
        for mock in self
            .pairs
            .iter()
            .chain(self.escaped_pairs.iter())
            .map(|(m, _)| m.as_str())
        {
            if mock.len() > len {
                continue;
            }
            let mut start = 0usize;
            while let Some(off) = combined[start..].find(mock) {
                let abs = start + off;
                let end = abs + mock.len();
                if end > max_mock_end {
                    max_mock_end = end;
                }
                start = abs + 1;
            }
        }
        let safe_end_lower_by_hold = len - self.hold;
        let mut safe_end = std::cmp::max(max_mock_end, safe_end_lower_by_hold);
        // 回退到最近的 char boundary (mock 全是 ASCII, mock_end 必然在 boundary 上;
        // len - hold 可能在多字节 char 中间, 回退最多 3 字节).
        while safe_end > 0 && !combined.is_char_boundary(safe_end) {
            safe_end -= 1;
        }
        safe_end
    }
}

// ─── StreamingRestorerSet: per-block restorer 集合 (codec StreamRestoreHook 实现) ──
//
// 接口倒置 (#145 偏差 2) 后, StreamTranslate 通过 `codec::stream::StreamRestoreHook`
// trait 消费 restore 能力, 不再直接依赖本模块的类型. 本类型是 hook 的生产实现:
// 持有 per-block-index 的独立 StreamingRestorer (block 间 mock 边界互不干扰),
// 由 proxy/fan_out.rs 注入到 StreamTranslate::new_same_proto_restore.
//
// 历史: per-index HashMap + 时序编排原在 StreamTranslate 内 (restorers 字段),
// hook 化后状态与编排随实现下沉到本模块, StreamTranslate 只驱动事件流.

/// 按 block index 分片的 [`StreamingRestorer`] 集合, 实现
/// [`crate::codec::stream::StreamRestoreHook`].
///
/// 每个 block index 惰性创建独立 restorer (首次 BlockDelta 时), BlockStop 时移除.
pub struct StreamingRestorerSet {
    map: RedactionMap,
    restorers: HashMap<usize, StreamingRestorer>,
}

impl StreamingRestorerSet {
    /// 构造. `map` 为空时所有 push 直接透传 (StreamingRestorer 空短路, 零开销).
    pub fn new(map: RedactionMap) -> Self {
        Self {
            map,
            restorers: HashMap::new(),
        }
    }
}

impl crate::codec::stream::StreamRestoreHook for StreamingRestorerSet {
    fn restore_delta(&mut self, index: usize, kind: DeltaKind, s: String) -> String {
        let r = self
            .restorers
            .entry(index)
            .or_insert_with(|| StreamingRestorer::new(self.map.clone()));
        r.set_kind(kind);
        r.push(s)
    }

    fn flush_delta(&mut self, index: usize) -> (DeltaKind, String) {
        match self.restorers.remove(&index) {
            Some(mut r) => r.flush(),
            // 未见过该 block (eg BlockStop 无前置 BlockDelta): 无残余, 默认 kind.
            None => (DeltaKind::Text, String::new()),
        }
    }

    fn flush_all(&mut self) -> Vec<(usize, DeltaKind, String)> {
        let mut indices: Vec<usize> = self.restorers.keys().copied().collect();
        // index 升序 emit, 避免违反客户端对 delta 时序的隐含假设
        // (eg OpenAI tool_call arguments partial JSON parser 假设按 index 顺序到达).
        indices.sort_unstable();
        // 空 tail 过滤由消费方 (codec::stream::tail_events) 单点执行.
        indices
            .into_iter()
            .map(|i| {
                let (kind, tail) = self.flush_delta(i);
                (i, kind, tail)
            })
            .collect()
    }

    fn restore_inline(&mut self, s: &mut String) {
        restore_str_inplace(s, &self.map);
    }
}

/// 字符串的 JSON wire 转义形态 (不含首尾引号): `s` 作为 JSON string 值在 wire
/// 上的字节形态 — `"` → `\"`, `\` → `\\`, 控制字符 → `\n` / `\uXXXX` (serde_json
/// 转义规则). 流式 tool arguments (`InputJsonDelta`) 是**内嵌 JSON 文本**, 其中的
/// mock/real 以该形态出现 (而非 raw) — `StreamingRestorer` 的 InputJson 路径按
/// 此形态做 mock→real 替换 (#356 子项9 修复: raw 查找对含 `"`/`\` 的 mock 恒
/// miss, mock 曾逃逸到客户端).
pub(crate) fn json_wire_escaped(s: &str) -> String {
    let lit = serde_json::to_string(s).expect("str 序列化恒成功 (无非法 UTF-8)");
    // to_string 产出带引号的 string 字面量 — 精确去首尾一对引号 (s 本身首尾
    // 可能有引号, 不能用 trim_matches 多去).
    lit[1..lit.len() - 1].to_string()
}

/// [`restore_str`] 的纯函数版本 (in-place), 复用同一段 find-and-replace 逻辑.
/// 返回是否发生了至少一次替换 — 供 [`restore_json_value_fallback`] 判断
/// "未命中则保持原字节" (避免每个叶子 clone 比对).
///
/// placeholder 条目不参与 (C9, RED-10): 经 [`RedactionMap::restorable_entries`]
/// 排除, 响应中 `[REDACTED:{id}]` 原样保留.
///
/// **长度倒序替换** (#356 子项3): 互为子串的 mock (弱配置下真实可达 — 如 charset
/// 退化产周期性 mock, RED-4 单射性不排除子串关系) 必须长者先替换, 与 redact 侧
/// 的 span 消费语义 (`redact_ir` 长度倒序) 对称 — 否则短 mock 先行破坏长 mock
/// 的完整出现, round-trip 结果依赖 HashMap 迭代序 (未定义行为).
pub(crate) fn restore_str_inplace(s: &mut String, map: &RedactionMap) -> bool {
    // 同 restore_ir_response: 按 real_to_mock 判空 (monitor 条目无还原面)。
    if map.real_to_mock.is_empty() || s.is_empty() {
        return false;
    }
    let pairs = ordered_restore_pairs(map);
    replace_pairs_inplace(s, &pairs)
}

/// restore 替换对的稳定序: restorable (mock, real) 按 mock 长度倒序 (同长度按
/// 字典序 — 确定性, 与 HashMap 迭代序解耦).
fn ordered_restore_pairs(map: &RedactionMap) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = map
        .restorable_entries()
        .map(|(m, r)| (m.clone(), r.clone()))
        .collect();
    pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    pairs
}

/// 按序做 find-and-replace (长度倒序对), 返回是否发生至少一次替换.
fn replace_pairs_inplace(s: &mut String, pairs: &[(String, String)]) -> bool {
    let mut replaced = false;
    for (mock, real) in pairs {
        if s.contains(mock.as_str()) {
            *s = s.replace(mock.as_str(), real.as_str());
            replaced = true;
        }
    }
    replaced
}

// ─── IR traverse helpers (StringLeafOps trait) ──────────────────────────────
//
// 三类操作 (contains / replace / restore) 对 IR 的遍历结构完全相同, 仅叶子上的动作不同.
// 历史上用三套平行的 block_* / tool_* / value_* / image_source_* 函数复制, 新增 IrBlock
// variant 需同步改 9+ 处. 这里用 StringLeafOps trait 把遍历结构与叶子动作解耦:
// 新增 variant 只需在 impl StringLeafOps for IrBlock 改一处, 三类操作自动对齐.

/// 把"遍历 IR 所有可含 secret 的字符串叶子"这一结构抽象为 trait,
/// 让 contains / replace / restore 三类操作复用同一份遍历代码.
///
/// 叶子定义 (与原 block_contains / value_contains 扫描范围严格一致):
/// - `IrBlock::Text.text`
/// - `IrBlock::ToolUse.{id, name}` + `input` 的 JSON 字符串叶子
/// - `IrBlock::ToolResult.tool_use_id` + `content[]` 递归
/// - `IrBlock::Image.source` (仅 Url 变体)
/// - `IrTool.{name, description?}` + `input_schema` 的 JSON 字符串叶子
/// - `IrRequest.{stop[], user?, extra 字符串叶子}`
/// - `IrResponse.{stop_sequence?, content[]}`
///
/// 设计: 两方法 (不可变 / 可变), 叶子回调为 `FnMut` 允许捕获外部状态 (found 标志 / map).
/// 字符串叶子遍历/替换 trait (crate 内可见, 供 codec test 复用).
///
/// redact 在 IR 字符串叶子做 real↔mock 替换; 该 trait 抽象"找到所有字符串叶子"的逻辑,
/// 让 IrRequest / IrBlock / Value 等不同容器共享同一套遍历代码.
///
/// **走查责任 (SSOT 并行实现)**: [`collect_ir_str_leaves`] / [`collect_block_leaves`] /
/// [`collect_value_leaves`] (P2-1 性能优化缓存构造器) 因 trait `&str` 生命周期不可外提
/// 而内联了相同遍历逻辑. 新增 IrBlock variant / IrTool 字段时, 本 trait impl 与这三
/// 函数两处都要改; 一致性由 `tests::collect_leaves_matches_for_each_str_leaf` 守卫.
pub(crate) trait StringLeafOps {
    /// 遍历所有字符串叶子 (不可变借用).
    fn for_each_str_leaf(&self, f: &mut impl FnMut(&str));
    /// 遍历所有字符串叶子 (可变借用, 用于 replace / restore).
    fn for_each_str_leaf_mut(&mut self, f: &mut impl FnMut(&mut String));
}

impl StringLeafOps for serde_json::Value {
    fn for_each_str_leaf(&self, f: &mut impl FnMut(&str)) {
        match self {
            serde_json::Value::String(s) => f(s),
            serde_json::Value::Array(arr) => {
                for e in arr {
                    e.for_each_str_leaf(f);
                }
            }
            serde_json::Value::Object(obj) => {
                for e in obj.values() {
                    e.for_each_str_leaf(f);
                }
            }
            _ => {}
        }
    }

    fn for_each_str_leaf_mut(&mut self, f: &mut impl FnMut(&mut String)) {
        match self {
            serde_json::Value::String(s) => f(s),
            serde_json::Value::Array(arr) => {
                for e in arr.iter_mut() {
                    e.for_each_str_leaf_mut(f);
                }
            }
            serde_json::Value::Object(obj) => {
                for e in obj.values_mut() {
                    e.for_each_str_leaf_mut(f);
                }
            }
            _ => {}
        }
    }
}

impl StringLeafOps for IrBlock {
    fn for_each_str_leaf(&self, f: &mut impl FnMut(&str)) {
        match self {
            IrBlock::Text { text, extra } => {
                f(text);
                for v in extra.values() {
                    v.for_each_str_leaf(f);
                }
            }
            IrBlock::ToolUse {
                id,
                name,
                input,
                extra,
            } => {
                f(id);
                f(name);
                input.for_each_str_leaf(f);
                for v in extra.values() {
                    v.for_each_str_leaf(f);
                }
            }
            IrBlock::ToolResult {
                tool_use_id,
                content,
                extra,
                ..
            } => {
                f(tool_use_id);
                for c in content {
                    c.for_each_str_leaf(f);
                }
                for v in extra.values() {
                    v.for_each_str_leaf(f);
                }
            }
            IrBlock::Image { source, extra } => {
                if let crate::codec::ir::IrImageSource::Url(u) = source {
                    f(u);
                }
                for v in extra.values() {
                    v.for_each_str_leaf(f);
                }
            }
            // opaque (signature/encrypted_content) 是签名/密文非明文, 有意不进
            // 叶子扫描 — 其跨协议搬运安全性由 envelope 打包/解包位置保证
            // (writer 侧打包 = post-redact, reader 侧解包 = pre-redact, 见
            // codec/thinking.rs 安全链注记)。extra 里的字符串叶子照扫 (T7 修复轮:
            // 与四臂同型, extra 可携带任意未建模字符串字段)。
            IrBlock::Reasoning { summary, extra, .. } => {
                for s in summary {
                    f(s);
                }
                for v in extra.values() {
                    v.for_each_str_leaf(f);
                }
            }
            IrBlock::ReasoningContent { text, extra, .. } => {
                f(text);
                for v in extra.values() {
                    v.for_each_str_leaf(f);
                }
            }
            // Raw 原文 (#363 红线, 与 IrTool::Raw #321 同型): 整个 JSON 原文的
            // 字符串叶子全部纳入扫描面 — 未知 part (audio/input_file/document 等)
            // 的嵌套字段里藏 secret 时不得成为 redact 洞 (保真透传的前提是
            // 扫描面同覆盖).
            IrBlock::Raw { entry } => entry.for_each_str_leaf(f),
        }
    }

    fn for_each_str_leaf_mut(&mut self, f: &mut impl FnMut(&mut String)) {
        match self {
            IrBlock::Text { text, extra } => {
                f(text);
                for v in extra.values_mut() {
                    v.for_each_str_leaf_mut(f);
                }
            }
            IrBlock::ToolUse {
                id,
                name,
                input,
                extra,
            } => {
                f(id);
                f(name);
                input.for_each_str_leaf_mut(f);
                for v in extra.values_mut() {
                    v.for_each_str_leaf_mut(f);
                }
            }
            IrBlock::ToolResult {
                tool_use_id,
                content,
                extra,
                ..
            } => {
                f(tool_use_id);
                for c in content.iter_mut() {
                    c.for_each_str_leaf_mut(f);
                }
                for v in extra.values_mut() {
                    v.for_each_str_leaf_mut(f);
                }
            }
            IrBlock::Image { source, extra } => {
                if let crate::codec::ir::IrImageSource::Url(u) = source {
                    f(u);
                }
                for v in extra.values_mut() {
                    v.for_each_str_leaf_mut(f);
                }
            }
            IrBlock::Reasoning { summary, extra, .. } => {
                for s in summary {
                    f(s);
                }
                for v in extra.values_mut() {
                    v.for_each_str_leaf_mut(f);
                }
            }
            IrBlock::ReasoningContent { text, extra, .. } => {
                f(text);
                for v in extra.values_mut() {
                    v.for_each_str_leaf_mut(f);
                }
            }
            // Raw 原文 (#363): 与 for_each_str_leaf 同覆盖 (红线: 同扫描面).
            IrBlock::Raw { entry } => entry.for_each_str_leaf_mut(f),
        }
    }
}

impl StringLeafOps for IrTool {
    fn for_each_str_leaf(&self, f: &mut impl FnMut(&str)) {
        match self {
            IrTool::Function {
                name,
                description,
                input_schema,
                extra,
            } => {
                f(name);
                if let Some(d) = description {
                    f(d);
                }
                input_schema.for_each_str_leaf(f);
                for v in extra.values() {
                    v.for_each_str_leaf(f);
                }
            }
            // Raw 条目 (#321 红线): 整个 JSON 原文的字符串叶子全部纳入扫描面 —
            // hosted/custom 工具的 description 等字段里藏 secret 时不得成为
            // redact 洞 (保真透传的前提是扫描面同覆盖).
            IrTool::Raw { entry } => entry.for_each_str_leaf(f),
        }
    }

    fn for_each_str_leaf_mut(&mut self, f: &mut impl FnMut(&mut String)) {
        match self {
            IrTool::Function {
                name,
                description,
                input_schema,
                extra,
            } => {
                f(name);
                if let Some(d) = description {
                    f(d);
                }
                input_schema.for_each_str_leaf_mut(f);
                for v in extra.values_mut() {
                    v.for_each_str_leaf_mut(f);
                }
            }
            IrTool::Raw { entry } => entry.for_each_str_leaf_mut(f),
        }
    }
}

impl StringLeafOps for IrRequest {
    fn for_each_str_leaf(&self, f: &mut impl FnMut(&str)) {
        for block in &self.system {
            block.for_each_str_leaf(f);
        }
        for msg in &self.messages {
            for block in &msg.content {
                block.for_each_str_leaf(f);
            }
            // 消息级 extra (#269, L4): 消息上未建模字段同样可能携带 secret 文本.
            for v in msg.extra.values() {
                v.for_each_str_leaf(f);
            }
        }
        for tool in &self.tools {
            tool.for_each_str_leaf(f);
        }
        for s in &self.stop {
            f(s);
        }
        if let Some(u) = &self.user {
            f(u);
        }
        // extra 是 Map<String, Value>, 遍历所有 Value 的字符串叶子
        // (与原 value_contains(&Value::Object(extra.clone())) 等价, 避免 clone).
        for v in self.extra.values() {
            v.for_each_str_leaf(f);
        }
    }

    fn for_each_str_leaf_mut(&mut self, f: &mut impl FnMut(&mut String)) {
        for block in &mut self.system {
            block.for_each_str_leaf_mut(f);
        }
        for msg in &mut self.messages {
            for block in &mut msg.content {
                block.for_each_str_leaf_mut(f);
            }
            for v in msg.extra.values_mut() {
                v.for_each_str_leaf_mut(f);
            }
        }
        for tool in &mut self.tools {
            tool.for_each_str_leaf_mut(f);
        }
        for s in &mut self.stop {
            f(s);
        }
        if let Some(u) = &mut self.user {
            f(u);
        }
        for v in self.extra.values_mut() {
            v.for_each_str_leaf_mut(f);
        }
    }
}

impl StringLeafOps for IrResponse {
    fn for_each_str_leaf(&self, f: &mut impl FnMut(&str)) {
        if let Some(s) = &self.stop_sequence {
            f(s);
        }
        for block in &self.content {
            block.for_each_str_leaf(f);
        }
        // #402: usage 未建模子字段 + 响应顶层未建模字段的字符串叶子 —
        // 上游回显的 mock 出现在 extra 值中时 restore 覆盖 (对称性),
        // placeholder 蜜罐检测同样扫描此面.
        for v in self.usage.extra.values() {
            v.for_each_str_leaf(f);
        }
        for v in self.extra.values() {
            v.for_each_str_leaf(f);
        }
    }

    fn for_each_str_leaf_mut(&mut self, f: &mut impl FnMut(&mut String)) {
        if let Some(s) = &mut self.stop_sequence {
            f(s);
        }
        for block in &mut self.content {
            block.for_each_str_leaf_mut(f);
        }
        // #402: 同上, 可变臂.
        for v in self.usage.extra.values_mut() {
            v.for_each_str_leaf_mut(f);
        }
        for v in self.extra.values_mut() {
            v.for_each_str_leaf_mut(f);
        }
    }
}

/// 一次性收集 IR 所有字符串叶子为 `Vec<&str>` (零拷贝, 只持有叶子引用).
///
/// **用途 (P2-1)**: [`gen_mock_for_ir`] 在首次 probing 冲突 (P≥2) 时构造此缓存,
/// 后续 probing 复用, 避免每次都递归 match IrBlock 结构.
///
/// **零拷贝**: 返回叶子引用而非拼接 String, 避免 K=1 P=1 场景下大 body 的拷贝退化.
///
/// **为何不复用 `for_each_str_leaf`**: trait 签名 `fn for_each_str_leaf(&self, f: &mut
/// impl FnMut(&str))` 的 `&str` 生命周期省略绑 `&self`, 但把 `&str` 收集到外部 `Vec`
/// 时编译器无法传播该生命周期 (E0521). 故此处内联遍历逻辑.
///
/// **SSOT 警告**: 此函数 + [`collect_block_leaves`] + [`collect_value_leaves`] 与
/// [`StringLeafOps`] (for IrRequest/IrBlock/Value) 是**并行实现**, 叶子集合必须完全
/// 一致 (漏收一个叶子 = secret 泄漏, 多收一个 = 性能退化). 新增 IrBlock variant /
/// IrTool 字段时, `impl StringLeafOps` 与这三个 collect 函数两处都要改. 一致性由
/// `tests::collect_leaves_matches_for_each_str_leaf` 测试机械守卫.
fn collect_ir_str_leaves(ir: &IrRequest) -> Vec<&str> {
    let mut leaves: Vec<&str> = Vec::new();
    for block in &ir.system {
        collect_block_leaves(block, &mut leaves);
    }
    for msg in &ir.messages {
        for block in &msg.content {
            collect_block_leaves(block, &mut leaves);
        }
        // 消息级 extra (#269, L4) — 与 StringLeafOps for IrRequest 保持同覆盖.
        for v in msg.extra.values() {
            collect_value_leaves(v, &mut leaves);
        }
    }
    for tool in &ir.tools {
        match tool {
            IrTool::Function {
                name,
                description,
                input_schema,
                extra,
            } => {
                leaves.push(name);
                if let Some(d) = description {
                    leaves.push(d);
                }
                collect_value_leaves(input_schema, &mut leaves);
                // 工具级 extra (#269) — 同上, 双轨覆盖一致.
                for v in extra.values() {
                    collect_value_leaves(v, &mut leaves);
                }
            }
            // Raw 条目 (#321) — 与 StringLeafOps 双轨覆盖一致 (红线: 同扫描面).
            IrTool::Raw { entry } => collect_value_leaves(entry, &mut leaves),
        }
    }
    for s in &ir.stop {
        leaves.push(s);
    }
    if let Some(u) = &ir.user {
        leaves.push(u);
    }
    for v in ir.extra.values() {
        collect_value_leaves(v, &mut leaves);
    }
    leaves
}

/// [`collect_ir_str_leaves`] 的 IrBlock 递归辅助.
fn collect_block_leaves<'a>(block: &'a IrBlock, leaves: &mut Vec<&'a str>) {
    match block {
        IrBlock::Text { text, extra } => {
            leaves.push(text);
            for v in extra.values() {
                collect_value_leaves(v, leaves);
            }
        }
        IrBlock::ToolUse {
            id,
            name,
            input,
            extra,
        } => {
            leaves.push(id);
            leaves.push(name);
            collect_value_leaves(input, leaves);
            for v in extra.values() {
                collect_value_leaves(v, leaves);
            }
        }
        IrBlock::ToolResult {
            tool_use_id,
            content,
            extra,
            ..
        } => {
            leaves.push(tool_use_id);
            for c in content {
                collect_block_leaves(c, leaves);
            }
            for v in extra.values() {
                collect_value_leaves(v, leaves);
            }
        }
        IrBlock::Image { source, extra } => {
            if let crate::codec::ir::IrImageSource::Url(u) = source {
                leaves.push(u);
            }
            for v in extra.values() {
                collect_value_leaves(v, leaves);
            }
        }
        // opaque (签名/密文) 非明文, 不进叶子收集 — 与 StringLeafOps 的扫描集
        // 保持一致 (C1 安全链: envelope 内文本经 reader 解包后以 text/summary
        // 叶子身份进入本扫描)。extra 的 Value 叶子照收 (T7 修复轮, 双轨一致)。
        IrBlock::Reasoning { summary, extra, .. } => {
            for s in summary {
                leaves.push(s);
            }
            for v in extra.values() {
                collect_value_leaves(v, leaves);
            }
        }
        IrBlock::ReasoningContent { text, extra, .. } => {
            leaves.push(text);
            for v in extra.values() {
                collect_value_leaves(v, leaves);
            }
        }
        // Raw 原文 (#363) — 与 StringLeafOps 双轨覆盖一致 (红线: 同扫描面).
        IrBlock::Raw { entry } => collect_value_leaves(entry, leaves),
    }
}

/// [`collect_ir_str_leaves`] 的 serde_json::Value 递归辅助.
fn collect_value_leaves<'a>(value: &'a serde_json::Value, leaves: &mut Vec<&'a str>) {
    match value {
        serde_json::Value::String(s) => leaves.push(s),
        serde_json::Value::Array(arr) => {
            for e in arr {
                collect_value_leaves(e, leaves);
            }
        }
        serde_json::Value::Object(obj) => {
            for e in obj.values() {
                collect_value_leaves(e, leaves);
            }
        }
        _ => {}
    }
}

/// IR 中是否出现 needle (在字符串字段中).
///
/// 扫描范围: system blocks / messages.blocks / tools (name+description+input_schema) /
/// `IrBlock::ToolUse.{id, name, input}` / `IrBlock::ToolResult.content` (递归) /
/// stop sequences / user / extra (JSON 字符串叶子).
///
/// **性能角色 (P2-1)**: [`redact_ir`] 入口的 secret 命中检查 + `gen_mock_for_ir`
/// 首次 probing (counter=0) 均用此函数 (零拷贝遍历). 仅当首次 probing 冲突 (P≥2) 时,
/// `gen_mock_for_ir` 才切换到 `collect_ir_str_leaves` 缓存路径.
fn ir_request_contains(ir: &IrRequest, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut found = false;
    ir.for_each_str_leaf(&mut |s| {
        if s.contains(needle) {
            found = true;
        }
    });
    found
}

/// IR 中所有字符串字段把 `from` 全部替换为 `to`.
fn ir_request_replace_all(ir: &mut IrRequest, from: &str, to: &str) {
    if from.is_empty() {
        return;
    }
    ir.for_each_str_leaf_mut(&mut |s| replace_in_place(s, from, to));
}

// ─── RedactionMap 重建 (timeline blocks 派生, B1) ───────────────────────────

/// 从 `CallEvent.redactions` 投影 + policy 快照重建 **(real → mock) 有序映射对**.
///
/// # 为什么从投影重建而不是重放 seed 生成
///
/// mock 生成的确定性是 "同 policy + 同 seed + **同 input** → 同 map" (C3): 其中
/// input 是 redact 当时的**完整 IrRequest** — `gen_mock_for_ir` 的 probing 会检查
/// 候选是否出现在 IR 的**全部**字符串叶子 (含 system / tools / extra / model 等),
/// 而 DAG 只持久化 messages (+ 根节点 system), probing 环境不可完整复原; 重放会
/// 在 "counter-0 候选恰好出现在 system/tools-only" 的场景产出不同 counter → 不同
/// mock. 投影 (`redactions` = `(mock, secret_id)`) 是 redact **实际产出**的忠实
/// 记录 (map.insert 与 IR 改写原子成对发生), 从它 + policy 快照 (secret_id →
/// real value) 逆推的映射**按构造精确** — 无 probing 环境依赖.
///
/// FailOpen 降级语义同步保持: probing 耗尽 / insert collision 被 skip 的 secret
/// 不在 map → 不在 redactions → 不在重建结果 → messages 中该 secret 保持 real
/// 原样 — 与旧路径 (req_body_raw 切片, 该 secret 也未被替换) 语义一致.
///
/// # 替换序 (与 redact_ir_inner 逐序等价)
///
/// `redact_ir_inner` 按 "value 长度降序 (稳定排序, 同长保持 snapshot 序) + 相邻
/// 去重" 的顺序逐个替换. 本函数在 policy 快照上重放同一排序, 只保留有映射的
/// 命中项 — 与当时的处理序完全一致, 保证替换的**复合效果** (前一个 mock 内含
/// 后一个 real 子串的边角场景) 也逐字节复现.
///
/// # 返回 `None` = 投影漂移 (SEC-10 降级偏安全)
///
/// `redactions` 中存在 secret_id 在 policy 快照里解析不出的 pair (投影与快照
/// 不一致 — 生产不可达, ROB 防御的理论外状态) 时返回 `None`, 由调用方降级到
/// 安全侧 (不渲染内容), **绝不**静默跳过该 pair — 否则该 secret 以 real 视角
/// 泄入渲染层 (旧路径 raw 是 redact 后字节, 同场景不泄, 会构成等价性破绽).
pub(crate) fn rebuild_real_to_mock_pairs(
    redactions: &[(String, String)],
    secrets: &[SecretEntry],
) -> Option<Vec<(String, String)>> {
    if redactions.is_empty() {
        return Some(Vec::new());
    }
    // redactions 非空而快照为空 = 投影漂移的一种 (有命中记录却无任何可解析
    // 快照) — 落入下方逐条 find, 首条即 ? 返回 None, 不在此特判.
    // (mock, secret_id) → (real, mock): redactions 的 pair 由 derive_redactions 从
    // map.real_to_mock join snapshot 产出 (map 按 real value 去重 ⇒ 每个 distinct
    // real 恰一条), secret_id 必在快照内; find 失败 = 投影漂移 → None (见上).
    let mut mock_of: std::collections::HashMap<&str, &str> =
        std::collections::HashMap::with_capacity(redactions.len());
    for (mock, sid) in redactions {
        let entry = secrets.iter().find(|s| s.id == *sid)?;
        mock_of.insert(entry.value.as_str(), mock.as_str());
    }
    // 重放 redact_ir_inner 的排序: snapshot 序 → 稳定 sort len desc → 相邻去重
    // (同 value 只处理首个 entry) → 只留有映射的 (即当时命中的) secret.
    let mut ordered: Vec<&SecretEntry> = secrets.iter().filter(|e| !e.value.is_empty()).collect();
    ordered.sort_by_key(|e| std::cmp::Reverse(e.value.len()));
    ordered.dedup_by(|a, b| a.value == b.value);
    Some(
        ordered
            .into_iter()
            .filter_map(|e| {
                let mock = *mock_of.get(e.value.as_str())?;
                Some((e.value.to_string(), mock.to_string()))
            })
            .collect(),
    )
}

/// 把 (real → mock) 有序对应用到 messages 的全部字符串叶子 (timeline blocks
/// 派生用, real 视角 → LLM 视角).
///
/// 与 [`rebuild_real_to_mock_pairs`] 配对使用; 替换序 = pairs 序 (即 redact
/// 当时的处理序), 与 `ir_request_replace_all` 的逐叶子 `replace_in_place`
/// 完全同一实现 — 对相同输入产相同字节.
pub(crate) fn apply_real_to_mock_messages(msgs: &mut [IrMessage], pairs: &[(String, String)]) {
    // 委托 blocks 变体: 与 `ir_request_replace_all` 的同一实现按构造成立 (叶子
    // 互不相交, 跨 message 顺序无关), 不再并行维护第二份双层循环.
    for msg in &mut *msgs {
        apply_real_to_mock_blocks(&mut msg.content, pairs);
        // message 级 extra (#269 M1/L4): 叶子集与 `IrRequest::for_each_str_leaf_mut`
        // 逐点对齐 (msg.extra.values_mut 同款遍历) — 旧路径 (req_body_raw 生产侧)
        // 经 ir_request_replace_all 覆盖 msg.extra 的 secret, 新派生路径必须同样
        // 覆盖, 否则 extra 中的 real secret 未经替换进入 timeline (SEC-1).
        for (real, mock) in pairs {
            for v in msg.extra.values_mut() {
                v.for_each_str_leaf_mut(&mut |s| replace_in_place(s, real, mock));
            }
        }
    }
}

/// [`apply_real_to_mock_messages`] 的 blocks 变体 (system blocks 用).
pub(crate) fn apply_real_to_mock_blocks(blocks: &mut [IrBlock], pairs: &[(String, String)]) {
    for (real, mock) in pairs {
        for b in &mut *blocks {
            b.for_each_str_leaf_mut(&mut |s| replace_in_place(s, real, mock));
        }
    }
}

/// [`apply_real_to_mock_messages`] 的单字符串变体 (WebUI 派生视图的独立字符串
/// 字段用 — 如 `dag::search` 的 snippet/preview, #317 SEC-1 出站脱敏) — 与
/// messages/blocks 变体共享 [`replace_in_place`] 同一原语, 对相同输入产相同
/// 替换字节 (不另写一套替换逻辑)。
pub(crate) fn apply_real_to_mock_str(s: &mut String, pairs: &[(String, String)]) {
    for (real, mock) in pairs {
        replace_in_place(s, real, mock);
    }
}

// ─── 位置统计 (redact 审计, USAGE-7 治理归因) ──────────────────────────────

/// 只读统计 needle 在单个字符串叶子的出现次数.
fn str_occurrences(s: &str, needle: &str) -> u64 {
    if needle.is_empty() {
        return 0;
    }
    s.matches(needle).count() as u64
}

/// 只读统计 needle 在 [`StringLeafOps`] 结构的全部字符串叶子出现次数
/// (复用既有只读遍历; 与替换路径 (`for_each_str_leaf_mut`) 覆盖同一叶子集).
fn leaf_hits(x: &impl StringLeafOps, needle: &str) -> u64 {
    let mut n = 0;
    x.for_each_str_leaf(&mut |s| n += str_occurrences(s, needle));
    n
}

/// 统计 needle (real secret) 在 IR 各位置类别的出现次数, redact 替换前调用.
///
/// 调用前提: `ir_request_contains` 已命中 (本函数不再短路, 直接全量遍历).
/// 分类语义见 [`HitLocations`]: system / tools / user (contains_user_text) /
/// history (其余 messages) / other (stop / user 字段 / extra).
fn count_hit_locations(ir: &IrRequest, needle: &str) -> crate::codec::ir::HitLocations {
    let mut h = crate::codec::ir::HitLocations {
        system: ir.system.iter().map(|b| leaf_hits(b, needle)).sum(),
        tools: ir.tools.iter().map(|t| leaf_hits(t, needle)).sum(),
        ..Default::default()
    };
    for msg in &ir.messages {
        let n: u64 = msg.content.iter().map(|b| leaf_hits(b, needle)).sum();
        // 消息级 extra (#269) 命中与该消息内容同桶归因.
        let n: u64 = n + msg
            .extra
            .values()
            .map(|v| leaf_hits(v, needle))
            .sum::<u64>();
        if n > 0 {
            if msg.role == IrRole::System {
                // messages[] 内 role=system 条目 (Anthropic 中途 system 消息) 归 system 桶
                // — 语义上仍是 "系统提示词污染", 与 ir.system 命中同属 (2026-09-23, #269).
                h.system += n;
            } else if msg.contains_user_text {
                h.user += n;
            } else {
                h.history += n;
            }
        }
    }
    // other: 协议边缘位置 (stop / user 字段 / extra), 罕见但替换路径覆盖, 审计同步覆盖.
    let mut other: u64 = ir.stop.iter().map(|s| str_occurrences(s, needle)).sum();
    if let Some(u) = &ir.user {
        other += str_occurrences(u, needle);
    }
    for v in ir.extra.values() {
        other += leaf_hits(v, needle);
    }
    h.other = other;
    h
}

/// 在 s 中替换所有 from 出现为 to.
fn replace_in_place(s: &mut String, from: &str, to: &str) {
    if from.is_empty() || !s.contains(from) {
        return;
    }
    *s = s.replace(from, to);
}

/// 在 s 中把所有 mock 替换为 real (反向 redact).
fn restore_str(s: &mut String, map: &RedactionMap) {
    restore_str_inplace(s, map);
}

// ─── 测试工具 ──────────────────────────────────────────────────────────────

#[cfg(test)]
fn sample_ir_with_text(text: &str) -> IrRequest {
    use crate::codec::ir::{IrMessage, IrRole};
    IrRequest {
        system: vec![],
        messages: vec![IrMessage {
            role: IrRole::User,
            content: vec![IrBlock::Text {
                text: text.to_string(),
                extra: Default::default(),
            }],
            ..Default::default()
        }],
        tools: vec![],
        max_tokens: Some(100),
        model: "test-model".to_string(),
        ..Default::default()
    }
}

#[cfg(test)]
fn sample_ir_response_with_text(text: &str) -> IrResponse {
    IrResponse {
        content: vec![IrBlock::Text {
            text: text.to_string(),
            extra: Default::default(),
        }],
        ..Default::default()
    }
}

#[cfg(test)]
use crate::secrets::SecretCategory;

#[cfg(test)]
fn entry(value: &str) -> SecretEntry {
    let mut e = SecretEntry {
        id: format!("id-{value}"),
        name: None,
        // category = Other: redact 层 property 的 C5 断言 (assert_no_c5_substring)
        // 是无豁免口径, 与 ApiKey 的公开前缀豁免 (RED-5 精确化) 冲突 — 域收窄
        // Plain 保持断言语义; 豁免路径由 src/mock/candidate.rs shape 专项测试覆盖.
        category: SecretCategory::Other,
        value: value.into(),
        value_file: None,
        mock_strategy: crate::mock::MockStrategy::default(),
        strategy: crate::secrets::SecretStrategy::default(),
    };
    // 测试 helper 模拟生产路径: validate_and_resolve 会调用 resolve_against,
    // 让 Auto 模式的 gen spec 被 infer 出来 (否则 gen_candidate 会 panic).
    // 测试默认场景: 空 global_prefix (Auto 模式 mock 无前缀).
    e.mock_strategy
        .resolve_against(&e.value, SecretCategory::Other, "");
    e
}

/// 预测 redact 对给定 real_secret 生成的首个 mock (counter=0).
///
/// 复用 entry() helper (空 global_prefix) + init_seed + gen_candidate,
/// 与生产 [`redact_ir`] 路径的首次候选一致. 集中"如何预测 mock"知识, 供多个测试复用.
#[cfg(test)]
fn predict_mock(real: &str) -> String {
    let e = entry(real);
    let seed = init_seed(std::slice::from_ref(&e));
    crate::mock::gen_candidate(real, &e.mock_strategy, seed, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::ir::{IrMessage, IrResponse, IrRole, IrUsage};
    use pretty_assertions::assert_eq;
    use serde_json::json;

    // ─── rebuild_real_to_mock_pairs (B1: timeline blocks 派生的映射重建) ─────

    /// 端到端等价: redact_ir 改写后的 messages 与 "real 快照 + 重建 pairs 替换"
    /// 的结果逐字节相等 (含嵌套叶子: ToolUse.input / ToolResult.content).
    ///
    /// 这是 timeline blocks 派生等价性的映射层根基: 只要本性质成立,
    /// derive::extract_delta_messages_from_blocks 的 real→mock 步骤就与
    /// 当年 redact_ir 改写 req_body_raw 的效果等价.
    #[test]
    fn rebuild_pairs_replay_matches_redact_ir_replacement() {
        // 3 条 secret (长度互异, 覆盖排序) + 1 条未命中 (不在任何 message 中).
        let secrets = [
            entry("sk-long-secret-aaaaaaaa"),
            entry("sk-mid-bbb"),
            entry("k9"),
        ];
        let mut ir = IrRequest {
            system: vec![IrBlock::Text {
                text: "sys mentions sk-mid-bbb once".into(),
                extra: serde_json::Map::new(),
            }],
            messages: vec![
                IrMessage {
                    role: IrRole::User,
                    content: vec![IrBlock::Text {
                        text: "use k9 and sk-long-secret-aaaaaaaa please".into(),
                        extra: serde_json::Map::new(),
                    }],
                    ..Default::default()
                },
                IrMessage {
                    role: IrRole::Assistant,
                    content: vec![IrBlock::ToolUse {
                        id: "t1".into(),
                        name: "get".into(),
                        input: serde_json::json!({"key": "sk-mid-bbb", "nested": ["k9"]}),
                        extra: serde_json::Map::new(),
                    }],
                    ..Default::default()
                },
                IrMessage {
                    role: IrRole::User,
                    content: vec![IrBlock::ToolResult {
                        tool_use_id: "t1".into(),
                        content: vec![IrBlock::Text {
                            text: "done with sk-mid-bbb".into(),
                            extra: serde_json::Map::new(),
                        }],
                        is_error: Some(false),
                        content_form: None,
                        extra: serde_json::Map::new(),
                    }],
                    ..Default::default()
                },
            ],
            model: "m".into(),
            ..Default::default()
        };
        let real_messages = ir.messages.clone();
        let real_system = ir.system.clone();
        // 生产路径: redact_ir 改写 (FailOpen 单测入口, 行为与 inner 一致).
        let (map, _seed) = redact_ir(&mut ir, &secrets);
        assert_eq!(map.real_to_mock.len(), 3, "3 secrets hit (k9/sk-mid/long)");
        // 生产投影: derive_redactions 是 redactions 字段的唯一派生入口.
        let redactions = crate::proxy::derive_redactions(&map, &secrets);
        assert_eq!(redactions.len(), 3);
        // 重建 + 替换 real 快照.
        let pairs = rebuild_real_to_mock_pairs(&redactions, &secrets)
            .expect("production projection is drift-free");
        assert_eq!(pairs.len(), 3);
        let mut replay_messages = real_messages.clone();
        apply_real_to_mock_messages(&mut replay_messages, &pairs);
        let mut replay_system = real_system.clone();
        apply_real_to_mock_blocks(&mut replay_system, &pairs);
        // 逐字节等价 (messages + system).
        assert_eq!(replay_messages, ir.messages, "messages real→mock replay");
        assert_eq!(replay_system, ir.system, "system real→mock replay");
    }

    /// 替换序重放: 同长 secret 的处理序 = snapshot 序 (稳定排序), 重建 pairs
    /// 保持同一序 (与 redact_ir_inner 的 sorted 顺序一致).
    #[test]
    fn rebuild_pairs_orders_by_len_desc_then_snapshot_order() {
        let secrets = [entry("aaa-1"), entry("bbb-2"), entry("zz-longer-3")];
        // 手工构造投影 (不跑 redact): mock 值任意, 只验证序.
        let redactions = vec![
            ("mock-z".to_string(), "id-zz-longer-3".to_string()),
            ("mock-b".to_string(), "id-bbb-2".to_string()),
            ("mock-a".to_string(), "id-aaa-1".to_string()),
        ];
        let pairs = rebuild_real_to_mock_pairs(&redactions, &secrets)
            .expect("hand-built projection is drift-free");
        let reals: Vec<&str> = pairs.iter().map(|(r, _)| r.as_str()).collect();
        // len desc: zz-longer-3 (11) > aaa-1 == bbb-2 (5, 同长保 snapshot 序: aaa-1 在前).
        assert_eq!(reals, vec!["zz-longer-3", "aaa-1", "bbb-2"]);
    }

    /// 空投影 → Some(空) (无命中, 无需替换). 快照空 + redactions 非空 → 漂移
    /// (有命中记录却无可解析快照).
    #[test]
    fn rebuild_pairs_empty_inputs_yield_some_empty() {
        let secrets = [entry("real-x")];
        assert!(
            rebuild_real_to_mock_pairs(&[], &secrets)
                .expect("empty redactions is not drift")
                .is_empty()
        );
        assert!(rebuild_real_to_mock_pairs(&[("m".into(), "x".into())], &[]).is_none());
    }

    /// 未知 secret_id (理论外漂移) → **None** (SEC-10 降级偏安全信号):
    /// 调用方必须停止渲染内容而非静默跳过该 pair — 否则该 secret 以 real
    /// 视角泄入渲染层 (等价性破绽, M1).
    #[test]
    fn rebuild_pairs_ghost_secret_id_yields_drift_none() {
        let secrets = [entry("real-x")];
        let ghost = vec![("m".to_string(), "no-such-id".to_string())];
        assert!(rebuild_real_to_mock_pairs(&ghost, &secrets).is_none());
        // 混合: 一条可解析 (entry() 的 id 格式是 id-{value}) + 一条漂移 →
        // 整体 None (部分映射不可用即不可用).
        let mixed = vec![
            ("m1".to_string(), "id-real-x".to_string()),
            ("m2".to_string(), "no-such-id".to_string()),
        ];
        assert!(rebuild_real_to_mock_pairs(&mixed, &secrets).is_none());
    }

    /// 构造一个"探测必耗尽"的 SecretEntry: Auto + digits-only + length_range=(1,1)
    /// → 仅 10 个候选 "0".."9". 配合 [`EXHAUSTING_IR_TEXT_TEMPLATE`] (含全部 10 个候选)
    /// 即可稳定触发 gen_mock_for_ir 的耗尽降级路径 (warn, 不 panic).
    ///
    /// 用于两条 SEC-3 测试: 行为回归 (不 panic) + proptest (warn 日志不泄漏 secret).
    fn exhausted_secret_entry(secret: &str) -> SecretEntry {
        use crate::mock::{Charset, GenSpec, InitialValue, MockStrategy};
        let mut e = SecretEntry {
            id: "weak-secret".into(),
            name: None,
            category: SecretCategory::ApiKey,
            value: secret.into(),
            value_file: None,
            mock_strategy: MockStrategy {
                initial: InitialValue::Auto,
                gen_spec: Some(GenSpec {
                    prefix: String::new(),
                    charset: Charset {
                        digits: true,
                        ..Default::default()
                    },
                    length_range: (1, 1), // 仅 10 个可能值
                    shape: crate::mock::SecretShape::Plain,
                }),
                gen_inferred: false,
            },
            strategy: crate::secrets::SecretStrategy::default(),
        };
        e.mock_strategy
            .resolve_against(secret, SecretCategory::Other, "");
        e
    }

    /// 含全部 10 个数字候选 ("0".."9") 的 IR 文本模板. 用 `format!("{secret}")`
    /// 在末尾追加真实 secret, 确保 redact_ir 实际尝试生成 mock (而非因 IR 无命中而跳过).
    const EXHAUSTING_IR_TEXT_TEMPLATE: &str = "0 1 2 3 4 5 6 7 8 9 filler ";

    // ─── 契约单元测试 ──────────────────────────────────────────────────────

    #[test]
    fn c1_non_empty() {
        // Auto 模式 (空 global_prefix) 生成的 mock 非空, 仅含 infer 自 real 的字符集.
        let ir = sample_ir_with_text("ctx");
        let mut ir_mut = ir.clone();
        let _ = redact_ir(&mut ir_mut, &[entry("sk-test-123")]);
        let m = predict_mock("sk-test-123");
        assert!(!m.is_empty());
        // 空 prefix + real "sk-test-123" → mock 与 real 等长 (11 chars), charset 来自 real.
        assert_eq!(m.chars().count(), 11);
    }

    #[test]
    fn c2_in_context_uniqueness() {
        // gen_mock_for_ir 生成的 mock 必须不出现在当前 IR 中.
        // 构造 IR 里含一个占位字符串, gen 出的 mock 应该避开它.
        let ir = sample_ir_with_text("placeholder-string-that-must-be-avoided");
        let allocated = HashSet::new();
        let entry = entry("real-secret");
        let seed = init_seed(std::slice::from_ref(&entry));
        let m = gen_mock_for_ir(&ir, &entry, seed, &allocated).expect("probing must succeed");
        assert!(
            !ir_request_contains(&ir, &m),
            "gen mock must avoid existing IR content; got {m}"
        );
        assert_ne!(m, "placeholder-string-that-must-be-avoided");
    }

    /// #161: disabled secret 明文放行检测 — 命中才告警 (返回命中数), 未命中零输出.
    /// 覆盖: value 出现 → hit; value 不出现 → 0; 空 value → 0 (防御).
    #[test]
    fn warn_disabled_secrets_hits_only_when_value_present() {
        let body = b"hello sk-live-qwerty987654 world";
        let hit = entry("sk-live-qwerty987654");
        let miss = entry("totally-absent-secret");
        let mut empty_val = entry("");
        empty_val.id = "empty".into();
        assert_eq!(
            warn_disabled_secrets_in_body(body, std::slice::from_ref(&hit)),
            1
        );
        assert_eq!(
            warn_disabled_secrets_in_body(body, std::slice::from_ref(&miss)),
            0
        );
        // 同一 body 多个 disabled secret: 各自独立检测.
        assert_eq!(
            warn_disabled_secrets_in_body(body, &[hit, miss, empty_val]),
            1
        );
        assert_eq!(warn_disabled_secrets_in_body(body, &[]), 0);
        // 空 body: 永不命中.
        assert_eq!(
            warn_disabled_secrets_in_body(b"", &[entry("sk-live-qwerty987654")]),
            0
        );
    }

    /// #161 (SEC): 命中告警的日志内容只含 secret id + "forwarded in plaintext",
    /// 永不含 secret value 本身. 复用 SEC-3 的捕获模式 (线程局部 dispatcher).
    /// 注: entry() helper 的 id 是 "id-{value}" (为方便断言), 会携带 value — 测试
    /// 用真实场景的独立 slug id (生产 id 由 validate_id 保证不含 value).
    #[test]
    fn warn_disabled_secrets_log_contains_id_not_value() {
        let secret_value = "sk-live-qwerty987654";
        let mut disabled = entry(secret_value);
        disabled.id = "prod-like-slug".into();

        let sink: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        tracing::dispatcher::with_default(
            &tracing::dispatcher::Dispatch::new(
                tracing_subscriber::fmt()
                    .with_env_filter(tracing_subscriber::EnvFilter::new("warn"))
                    .with_writer(CapturingMakeWriter { sink: sink.clone() })
                    .with_timer(())
                    .with_ansi(false)
                    .finish(),
            ),
            || {
                let _ = warn_disabled_secrets_in_body(
                    format!("ctx contains {secret_value}").as_bytes(),
                    std::slice::from_ref(&disabled),
                );
            },
        );
        let buf = sink.lock().expect("sink poisoned").clone();
        let log = String::from_utf8(buf).expect("captured tracing output must be valid UTF-8");
        assert!(log.contains("forwarded in plaintext"), "log: {log}");
        assert!(
            log.contains("prod-like-slug"),
            "log must carry secret_id: {log}"
        );
        assert!(
            !log.contains(secret_value),
            "log leaked secret value: {log}"
        );
    }

    /// 守卫 collect_ir_str_leaves 与 StringLeafOps::for_each_str_leaf 收集相同叶子集合.
    ///
    /// P2-1 优化引入了 collect_ir_str_leaves (+ collect_block_leaves + collect_value_leaves)
    /// 作为 StringLeafOps 的并行实现 (因 trait &str 生命周期不可外提). 漏收一个叶子会
    /// 导致 secret 泄漏 (redact 跳过该叶子中的 secret), 多收会导致性能退化. 本测试构造
    /// 覆盖全部 IrBlock variant + IrTool + IrRequest 各字段的 IR, 断言两份遍历产出相同
    /// 叶子序列, 把 SSOT 一致性从文档纪律升级为机械保证.
    #[test]
    fn collect_leaves_matches_for_each_str_leaf() {
        use crate::codec::ir::{IrImageSource, IrTool};
        // 新增层级 extra (#269) 填充非空样本: 双轨守卫必须真正覆盖 block/message/tool
        // 级 extra 的字符串叶子 — fixture 恒空的话, 任一侧遍历遗漏新层级时测试仍绿
        // (守卫恰好在其新增的最需要守护的叶子上失效).
        let block_extra = {
            let mut m = serde_json::Map::new();
            m.insert(
                "cache_control".to_string(),
                serde_json::json!({"type": "ephemeral", "note": "block-extra-leaf"}),
            );
            m
        };
        let msg_extra = {
            let mut m = serde_json::Map::new();
            m.insert(
                "output_config".to_string(),
                serde_json::json!({"effort": "msg-extra-leaf"}),
            );
            m
        };
        let tool_extra = {
            let mut m = serde_json::Map::new();
            m.insert(
                "cache_control".to_string(),
                serde_json::json!({"type": "ephemeral", "note": "tool-extra-leaf"}),
            );
            m
        };
        let ir = IrRequest {
            system: vec![IrBlock::Text {
                text: "system-prompt".to_string(),
                extra: block_extra.clone(),
            }],
            messages: vec![IrMessage {
                role: IrRole::User,
                content: vec![
                    IrBlock::Text {
                        text: "msg-text".to_string(),
                        extra: block_extra.clone(),
                    },
                    IrBlock::ToolUse {
                        id: "tu-id".to_string(),
                        name: "tu-name".to_string(),
                        input: serde_json::json!({"key": "tu-input-val", "n": 42}),
                        extra: Default::default(),
                    },
                    IrBlock::ToolResult {
                        tool_use_id: "tr-id".to_string(),
                        content: vec![IrBlock::Text {
                            text: "tr-content".to_string(),
                            extra: block_extra.clone(),
                        }],
                        is_error: None,
                        content_form: None,
                        extra: block_extra.clone(),
                    },
                    IrBlock::Image {
                        source: IrImageSource::Url("img-url".to_string()),
                        extra: Default::default(),
                    },
                    IrBlock::Reasoning {
                        summary: vec!["reasoning-summary".to_string()],
                        opaque: None,
                        extra: Default::default(),
                    },
                    IrBlock::ReasoningContent {
                        text: "reasoning-content".to_string(),
                        opaque: None,
                        extra: Default::default(),
                    },
                ],
                extra: msg_extra,
                ..Default::default()
            }],
            tools: vec![
                IrTool::Function {
                    name: "tool-name".to_string(),
                    description: Some("tool-desc".to_string()),
                    input_schema: serde_json::json!({"type": "object", "title": "schema-title"}),
                    extra: tool_extra,
                },
                // Raw 条目 (#321): 双轨覆盖一致性 fixture 必须包含 —
                // collect_ir_str_leaves 与 for_each_str_leaf 的 Raw 扫描面等价.
                IrTool::Raw {
                    entry: serde_json::json!({
                        "type": "tool_search",
                        "defer_loading": true,
                        "description": "raw-tool-desc",
                    }),
                },
            ],
            stop: vec!["stop1".to_string()],
            user: Some("user-id".to_string()),
            extra: {
                let mut m = serde_json::Map::new();
                m.insert(
                    "extra-key".to_string(),
                    serde_json::Value::String("extra-val".to_string()),
                );
                m
            },
            ..Default::default()
        };
        // for_each_str_leaf 收集 (用 String 避免 &str 生命周期外提问题, E0521).
        let mut for_each_leaves: Vec<String> = Vec::new();
        ir.for_each_str_leaf(&mut |s| for_each_leaves.push(s.to_string()));
        // collect_ir_str_leaves 收集.
        let collect_leaves: Vec<String> = collect_ir_str_leaves(&ir)
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(
            for_each_leaves, collect_leaves,
            "collect_ir_str_leaves must gather exactly the same leaves as for_each_str_leaf; \
             divergence means a secret in the missed leaf would leak unredacted"
        );
    }

    #[test]
    fn c3_determinism() {
        // gen_candidate 在同一 (real, strategy, seed, counter) 下确定.
        for secret in ["short", "sk-test-123", "a-much-longer-secret-value-XYZ"] {
            let m1 = predict_mock(secret);
            let m2 = predict_mock(secret);
            assert_eq!(m1, m2, "same input must produce same mock for '{secret}'");
        }
    }

    // C3 端到端幂等性.
    //
    // 现有 c3_determinism 只覆盖纯函数层 (predict_mock = init_seed + gen_candidate),
    // 未覆盖生产入口 redact_ir. C3 的本质是 "同一 policy + 同一 IR 上下文 → 同一
    // RedactionMap" (前缀缓存友好性的根基, 见模块头部 C3 契约). redact_ir 内部走
    // candidate_for → mock::gen_candidate (生产路径, 非 legacy), 还涉及 sorted 排序 +
    // allocated probing, 这些环节任一引入非确定性都会破坏 C3. 本测试用端到端双调用 +
    // 全 map 比对锁死该不变量.
    //
    // 场景: 2 个 secret, 分别命中 system prompt 与 user text block (覆盖多条扫描路径),
    // 断言两次 redact_ir 的 (RedactionMap, seed) 完全相等.
    #[test]
    fn c3_redact_ir_end_to_end_idempotent() {
        use crate::codec::ir::IrRequest;
        // 构造一个含 system + user text 的 IR, 让两个 secret 各命中一条扫描路径.
        let build_ir = || IrRequest {
            system: vec![IrBlock::Text {
                text: "system context mentions sk-sys-secret here".to_string(),
                extra: Default::default(),
            }],
            messages: vec![IrMessage {
                role: IrRole::User,
                content: vec![IrBlock::Text {
                    text: "user msg embeds sk-user-secret-xyz".to_string(),
                    extra: Default::default(),
                }],
                ..Default::default()
            }],
            ..sample_ir_with_text("")
        };
        let secrets = vec![entry("sk-sys-secret"), entry("sk-user-secret-xyz")];

        let (map1, seed1) = redact_ir(&mut build_ir(), &secrets);
        let (map2, seed2) = redact_ir(&mut build_ir(), &secrets);

        // seed 必须相等 (per-request seed 链起点稳定, C3 根基).
        assert_eq!(seed1, seed2, "init_seed must be stable for same policy");
        // 整个 RedactionMap 必须相等: real→mock 与 mock→real 双向索引逐条一致.
        // 这要求 sorted 顺序 + probing counter 序列 + gen_candidate 全部可复现.
        assert_eq!(
            map1, map2,
            "redact_ir must produce identical RedactionMap for identical (ir, secrets)"
        );
        // 确保测试确实命中了两个 secret (否则 map 为空会让等式平凡成立).
        assert_eq!(
            map1.real_to_mock.len(),
            2,
            "test setup must hit both secrets; got map {:?}",
            map1.real_to_mock
        );
    }

    #[test]
    fn c4_injectivity_within_redact() {
        // 100 个不同 secret, 在同一 redact_ir 内应映射到 100 个不同 mock.
        let secrets: Vec<SecretEntry> = (0..100)
            .map(|i| entry(&format!("secret-value-{i:03}")))
            .collect();
        let body_text = secrets
            .iter()
            .map(|e| e.value.clone())
            .collect::<Vec<_>>()
            .join(" ");
        let mut ir = sample_ir_with_text(&body_text);
        let (map, _) = redact_ir(&mut ir, &secrets);
        let mocks: HashSet<_> = map.real_to_mock.values().cloned().collect();
        assert_eq!(mocks.len(), 100, "all 100 mocks must be distinct");
    }

    #[test]
    fn c5_no_substring_of_real_secret() {
        // C5: mock 不应含 real_secret 的任何 ≥k(L) 字符连续子串 (阈值随 L 自适应).
        // 空 global_prefix 下, mock 由 hash 驱动 + gen_candidate 内部重试链保证兑现.
        for real in ["sk-test-123", "super-secret-xyz", "ABCDEFGH", "abcdefgh"] {
            let m = predict_mock(real);
            crate::mock::assert_no_c5_substring(&m, real);
        }
    }

    #[test]
    fn c6_round_trip_identity() {
        let text = "auth=sk-test-123; user=alice; token=ABCDEF-1234567890";
        let secrets = vec![entry("sk-test-123"), entry("ABCDEF-1234567890")];
        let mut ir = sample_ir_with_text(text);
        let (map, _) = redact_ir(&mut ir, &secrets);
        // 验证 redact 确实替换了.
        let redacted_text = match &ir.messages[0].content[0] {
            IrBlock::Text { text, .. } => text.clone(),
            _ => panic!("expected Text"),
        };
        assert!(!redacted_text.contains("sk-test-123"));
        assert!(!redacted_text.contains("ABCDEF-1234567890"));
        // restore_ir_response 端到端验证.
        let mut restored_ir = sample_ir_response_with_text(&redacted_text);
        restore_ir_response(&mut restored_ir, &map);
        let restored_text = match &restored_ir.content[0] {
            IrBlock::Text { text, .. } => text.clone(),
            _ => panic!("expected Text"),
        };
        assert_eq!(restored_text, text, "round-trip must restore original text");
    }

    /// 结构性回归守卫: 每种 IrBlock variant 的字符串叶子都必须被 StringLeafOps 覆盖.
    ///
    /// 这是 StringLeafOps trait 重构的配套测试: 新增 IrBlock variant 时, 若忘记在
    /// `for_each_str_leaf` / `for_each_str_leaf_mut` 的 match 中处理, 此测试会失败.
    /// 每种 variant 构造一个含 marker 的实例, 验证 contains 能找到, replace 能改掉.
    #[test]
    fn string_leaf_ops_covers_all_ir_block_variants() {
        use crate::codec::ir::{IrBlock, IrImageSource};
        use serde_json::json;

        // marker 作为 "secret", 注入到每种 variant 的至少一个字符串叶子.
        let marker = "LEAFMARKER";
        let blocks: Vec<IrBlock> = vec![
            IrBlock::Text {
                text: format!("prefix-{marker}-suffix"),
                extra: Default::default(),
            },
            IrBlock::ToolUse {
                id: format!("call-{marker}"),
                name: "tool".into(),
                input: json!({"key": format!("val-{marker}")}),
                extra: Default::default(),
            },
            IrBlock::ToolResult {
                tool_use_id: format!("call-{marker}"),
                content: vec![IrBlock::Text {
                    text: format!("nested-{marker}"),
                    extra: Default::default(),
                }],
                is_error: None,
                content_form: None,
                extra: Default::default(),
            },
            IrBlock::Image {
                source: IrImageSource::Url(format!("https://example.com/{marker}.png")),
                extra: Default::default(),
            },
            // Base64 image source: 不含 secret (与非 Url 变体的扫描语义一致), 跳过 marker 注入.
            IrBlock::Image {
                source: IrImageSource::Base64 {
                    media_type: "image/png".into(),
                    data: "iVBOR".into(),
                },
                extra: Default::default(),
            },
            // Raw 原文 (#363): 未知 content part 的字符串叶子必须在扫描面内.
            IrBlock::Raw {
                entry: serde_json::json!({
                    "type": "audio",
                    "input_audio": {"data": format!("b64-{marker}-payload"), "format": "wav"}
                }),
            },
        ];

        // marker 检查面: 前 4 个 block + Raw (Base64 image 不含 marker, 跳过).
        let check: Vec<&IrBlock> = blocks
            .iter()
            .enumerate()
            .filter(|(i, b)| *i < 4 || matches!(b, IrBlock::Raw { .. }))
            .map(|(_, b)| b)
            .collect();
        assert_eq!(check.len(), 5, "marker 注入面: 前 4 block + Raw");

        for (i, block) in check.iter().enumerate() {
            // 不可变遍历: marker 必须被发现.
            let mut found = false;
            block.for_each_str_leaf(&mut |s| {
                if s.contains(marker) {
                    found = true;
                }
            });
            assert!(found, "block #{i} leaf not visited by for_each_str_leaf");

            // 可变遍历: replace marker → REPLACED.
            let mut b = (*block).clone();
            b.for_each_str_leaf_mut(&mut |s| {
                if s.contains(marker) {
                    *s = s.replace(marker, "REPLACED");
                }
            });
            let mut still_has = false;
            b.for_each_str_leaf(&mut |s| {
                if s.contains(marker) {
                    still_has = true;
                }
            });
            assert!(!still_has, "block #{i} still contains marker after replace");
        }
    }

    // ─── 行为测试 ──────────────────────────────────────────────────────────

    #[test]
    fn mock_length_matches_real_when_no_prefix() {
        // 空 global_prefix 下, infer 的 mock 长度 == real 长度 (见 GenSpec::infer_default_for).
        for real in ["abcd", "sk-test", "-leading-dash", "longer-secret-value"] {
            let m = predict_mock(real);
            assert_eq!(
                m.chars().count(),
                real.chars().count(),
                "mock '{m}' length must equal real '{real}' (no global prefix)"
            );
        }
    }

    #[test]
    fn redact_ir_skips_secret_when_probing_exhausted_instead_of_panicking() {
        // 弱配置回归: Auto 模式 + charset.digits + length_range=(1,1) 仅产生 10 个候选 ("0".."9").
        // 旧实现在 IR 已含全部 10 个候选时会 panic, 消息含真实 secret 明文 (DoS + 泄密).
        // 现在应降级跳过该 secret (原样保留 real), 不 panic.
        let real_secret = "super-secret-value-DO-NOT-LEAK";
        let weak_entry = exhausted_secret_entry(real_secret);

        // IR 含全部 10 个数字候选 → gen_mock_for_ir 必然耗尽.
        let ir_text = format!("{EXHAUSTING_IR_TEXT_TEMPLATE}also contains {real_secret}");
        let mut ir = sample_ir_with_text(&ir_text);
        let (map, _) = redact_ir(&mut ir, std::slice::from_ref(&weak_entry));

        // 不 panic 即通过. 进一步断言: 该 secret 被跳过 (map 为空, real 原样保留).
        assert!(
            map.is_empty(),
            "exhausted secret should be skipped, not mapped; got map with {} entries",
            map.real_to_mock.len()
        );
        let redacted_text = match &ir.messages[0].content[0] {
            IrBlock::Text { text, .. } => text.as_str(),
            _ => panic!("expected Text block"),
        };
        assert!(
            redacted_text.contains(real_secret),
            "real secret must be preserved verbatim when probing exhausts (skip, not crash)"
        );
    }

    #[test]
    fn redaction_map_insert_collision_returns_err_without_leaking_secret() {
        // C4 违反 (defense-in-depth) 应返回 Err 而非 panic, 且 Err 不含 real secret 明文.
        let mut map = RedactionMap::default();
        let real_a = "secret-AAAAAAA";
        let real_b = "secret-BBBBBBB";
        let same_mock = "MOCK-COLLISION";
        map.insert(real_a.to_string(), same_mock.to_string(), "id-a")
            .unwrap();
        let err = map
            .insert(real_b.to_string(), same_mock.to_string(), "id-b")
            .expect_err("collision must return Err");
        // Err 的 Debug / Display 不得含任一 real secret 明文.
        let err_dbg = format!("{err:?}");
        assert!(!err_dbg.contains(real_a), "Err leaks real_a: {err_dbg}");
        assert!(!err_dbg.contains(real_b), "Err leaks real_b: {err_dbg}");
        assert_eq!(err.reason, RedactReason::MockCollision);
        // collision 路径的 secret_id 由调用方传入 (旧实现填空串).
        assert_eq!(err.secret_id, "id-b");
    }

    // ─── redact_ir_checked: fail_open / fail_closed 模式 ──────────────────

    #[test]
    fn redact_ir_checked_fail_open_skips_exhausted_secret() {
        // FailOpen 模式: 与历史 redact_ir 行为一致 (warn + skip, 不 panic, 不 Err).
        // 弱配置 (digits-only + length=1) + IR 含全部 10 个候选 → probing 必耗尽.
        let real_secret = "super-secret-value-DO-NOT-LEAK";
        let weak_entry = exhausted_secret_entry(real_secret);
        let ir_text = format!("{EXHAUSTING_IR_TEXT_TEMPLATE}also contains {real_secret}");
        let mut ir = sample_ir_with_text(&ir_text);

        let result = redact_ir_checked(
            &mut ir,
            std::slice::from_ref(&weak_entry),
            crate::config::OnProbeExhausted::FailOpen,
        );
        // FailOpen 永不 Err (与旧 redact_ir 语义一致).
        let (map, _) = result.expect("FailOpen must not return Err on exhaustion");
        assert!(map.is_empty(), "exhausted secret should be skipped");

        // IR 仍保留 real secret (未替换, 原样转发 — 这是 fail_open 的语义代价).
        let text = match &ir.messages[0].content[0] {
            IrBlock::Text { text, .. } => text.as_str(),
            _ => panic!("expected Text block"),
        };
        assert!(
            text.contains(real_secret),
            "FailOpen: real secret preserved (forwarded unredacted); this is the documented trade-off"
        );
    }

    #[test]
    fn redact_ir_checked_fail_closed_returns_err_on_exhaustion() {
        // FailClosed 模式: probing 耗尽时返回 Err, 让调用方拒绝转发 (防 secret 泄露).
        let real_secret = "super-secret-value-DO-NOT-LEAK";
        let weak_entry = exhausted_secret_entry(real_secret);
        let ir_text = format!("{EXHAUSTING_IR_TEXT_TEMPLATE}also contains {real_secret}");
        let mut ir = sample_ir_with_text(&ir_text);

        let err = redact_ir_checked(
            &mut ir,
            std::slice::from_ref(&weak_entry),
            crate::config::OnProbeExhausted::FailClosed,
        )
        .expect_err("FailClosed must return Err on probing exhaustion");
        assert_eq!(err.reason, RedactReason::ProbingExhausted);
        assert_eq!(err.secret_id, "weak-secret");
        // SEC-2: Err 不得含 real secret 明文.
        let err_dbg = format!("{err:?}");
        assert!(
            !err_dbg.contains(real_secret),
            "FailClosed Err must not leak real secret: {err_dbg}"
        );
    }

    #[test]
    fn redact_ir_checked_fail_closed_returns_err_on_insert_collision() {
        // FailClosed 模式: insert collision (C4 defense-in-depth) 也应返回 Err.
        // 构造一个必然 collision 的场景: 两个 secret 映射到同一个 mock.
        // 实际生产中 C4 由 allocated 集合保证, collision 路径只在防御性检查触发.
        // 这里用 RedactionMap::insert 直接验证 reason 分类正确.
        let mut map = RedactionMap::default();
        map.insert("real-a".to_string(), "same-mock".to_string(), "id-a")
            .unwrap();
        let err = map
            .insert("real-b".to_string(), "same-mock".to_string(), "id-b")
            .expect_err("collision must return Err");
        assert_eq!(err.reason, RedactReason::MockCollision);
        // FailClosed 路径在 redact_ir_inner 内会把这个 Err 直接传播 (不 warn+skip).
    }

    #[test]
    fn redact_ir_checked_fail_closed_succeeds_when_probing_succeeds() {
        // 正常路径: FailClosed 模式下, probing 成功时与 FailOpen 行为一致 (返回 Ok + map).
        let mut ir = sample_ir_with_text("my key is sk-test-123 ok");
        let secrets = vec![entry("sk-test-123")];
        let (map, seed) = redact_ir_checked(
            &mut ir,
            &secrets,
            crate::config::OnProbeExhausted::FailClosed,
        )
        .expect("FailClosed must succeed when probing succeeds");
        assert_eq!(map.real_to_mock.len(), 1);
        assert_ne!(seed, 0, "seed must be non-zero when a secret was hit");
        // IR 中 real secret 已被替换为 mock.
        let text = match &ir.messages[0].content[0] {
            IrBlock::Text { text, .. } => text.as_str(),
            _ => panic!("expected Text block"),
        };
        assert!(!text.contains("sk-test-123"));
        assert!(text.contains(map.mock_for("sk-test-123").unwrap()));
    }

    #[test]
    fn redact_ir_checked_fail_closed_no_secrets_returns_empty_map() {
        // 边界: 无 secret 时, 两种模式都返回 Ok + 空 map (passthrough).
        let mut ir = sample_ir_with_text("hello");
        let (map, seed) =
            redact_ir_checked(&mut ir, &[], crate::config::OnProbeExhausted::FailClosed)
                .expect("no secrets → Ok with empty map");
        assert!(map.is_empty());
        assert_eq!(seed, 0);
    }

    // ─── strategy=reject (#305 批1, RED-9): 显式拒绝, 与 mode 正交 ──────────

    #[test]
    fn prop_reject_strategy_hits_refuse_regardless_of_mode() {
        // reject 是显式策略: 真值命中即整请求拒绝, FailOpen 下同样 Err —
        // on_probe_exhausted 只管 probing 降级类失败, 不豁免显式拒绝.
        // 注: id 用固定串 (不用 entry() 的 id-{value} 派生), 否则 Debug 输出的
        // secret_id 天然含真值子串, SEC-2 断言会假阳性 (与既有 weak-secret 同型).
        let real_secret = "reject-me-secret-value";
        let mut reject_entry = entry(real_secret);
        reject_entry.id = "reject-entry".into();
        reject_entry.strategy = crate::secrets::SecretStrategy::Reject;
        for mode in [
            crate::config::OnProbeExhausted::FailOpen,
            crate::config::OnProbeExhausted::FailClosed,
        ] {
            let mut ir = sample_ir_with_text(&format!("uses {real_secret} here"));
            let err = redact_ir_checked(&mut ir, std::slice::from_ref(&reject_entry), mode)
                .expect_err("strategy=reject must refuse regardless of mode");
            assert_eq!(err.reason, RedactReason::StrategyReject);
            assert_eq!(err.secret_id, "reject-entry");
            // SEC-2: Err 不得含 real secret 明文.
            let err_dbg = format!("{err:?}");
            assert!(
                !err_dbg.contains(real_secret),
                "reject Err must not leak real secret: {err_dbg}"
            );
        }
    }

    #[test]
    fn prop_reject_strategy_miss_passes_through() {
        // reject secret 存在但请求未含其真值 → 不触发, passthrough 语义不变 (回归).
        let mut reject_entry = entry("reject-unhit-secret-value");
        reject_entry.strategy = crate::secrets::SecretStrategy::Reject;
        let mut ir = sample_ir_with_text("plain message without any secret");
        let (map, seed) = redact_ir_checked(
            &mut ir,
            std::slice::from_ref(&reject_entry),
            crate::config::OnProbeExhausted::FailClosed,
        )
        .expect("unhit reject secret must not affect the request");
        assert!(map.is_empty());
        assert_eq!(seed, 0, "seed must be 0 when nothing was hit");
    }

    #[test]
    fn prop_reject_strategy_miss_preserves_other_secrets_redact() {
        // 混合策略: reject secret 未命中 + 另一个 redact secret 命中 → 正常 redact.
        let mut reject_entry = entry("reject-unhit-secret-value");
        reject_entry.strategy = crate::secrets::SecretStrategy::Reject;
        let redact_entry = entry("sk-normal-redact-123");
        let secrets = vec![reject_entry, redact_entry];
        let mut ir = sample_ir_with_text("please use sk-normal-redact-123 now");
        let (map, seed) = redact_ir_checked(
            &mut ir,
            &secrets,
            crate::config::OnProbeExhausted::FailClosed,
        )
        .expect("redact-strategy hit must redact normally");
        assert_eq!(map.real_to_mock.len(), 1);
        assert!(map.mock_for("sk-normal-redact-123").is_some());
        assert_ne!(seed, 0, "seed must be non-zero when the redact secret hit");
    }

    // ─── strategy=placeholder (#305 批2, RED-10): 明示假值 + 蜜罐检测 ────────

    /// 构造 placeholder 策略 entry (id 用固定串, 避免 entry() 的 id-{value} 派生
    /// 让 SEC 断言对 id 与真值子串假阳性 — 与 reject 测试同型).
    fn placeholder_entry(id: &str, value: &str) -> SecretEntry {
        let mut e = entry(value);
        e.id = id.into();
        e.strategy = crate::secrets::SecretStrategy::Placeholder;
        e
    }

    #[test]
    fn prop_placeholder_for_deterministic_unique_no_real_substring() {
        // C9 形态契约: 确定性 (同 id 恒同值) / 唯一性 (id 唯一 ⇒ 假值唯一) /
        // 形态 = `[REDACTED:{id}]` / 不含真值子串 (示例真值).
        assert_eq!(placeholder_for("api-key"), "[REDACTED:api-key]");
        assert_eq!(placeholder_for("api-key"), placeholder_for("api-key"));
        assert_ne!(placeholder_for("api-key"), placeholder_for("api-key-2"));
        let real = "super-secret-value-DO-NOT-LEAK";
        assert!(
            !placeholder_for("api-key").contains(real),
            "placeholder must not contain the real secret substring"
        );
    }

    #[test]
    fn prop_placeholder_strategy_replaces_real_with_marker() {
        let real = "placeholder-secret-value-xyz";
        let ph_entry = placeholder_entry("ph-one", real);
        let mut ir = sample_ir_with_text(&format!("please use {real} now"));
        let (map, seed) = redact_ir_checked(
            &mut ir,
            std::slice::from_ref(&ph_entry),
            crate::config::OnProbeExhausted::FailClosed,
        )
        .expect("placeholder strategy must not refuse");
        // map: real → [REDACTED:id], placeholder_reals 标记, leak_watch 预计算.
        assert_eq!(map.mock_for(real), Some(placeholder_for("ph-one").as_str()));
        assert!(map.placeholder_reals.contains(real));
        assert_eq!(
            map.leak_watch,
            vec![("ph-one".to_string(), real.to_string())]
        );
        // 命中算 hit_any (final_seed 语义不变).
        assert_ne!(seed, 0, "placeholder hit counts toward final_seed");
        // IR 文本: 真值消失, 假值在场.
        let text = match &ir.messages[0].content[0] {
            IrBlock::Text { text, .. } => text.clone(),
            _ => panic!("expected Text block"),
        };
        assert!(
            !text.contains(real),
            "real secret must be replaced; got: {text}"
        );
        assert!(text.contains(&placeholder_for("ph-one")));
        // has_restorable: placeholder 条目不算 → 响应走透传路径 (dispatch 判据).
        assert!(!map.has_restorable());
        assert!(!map.is_empty(), "map carries the placeholder mapping");
    }

    // ─── strategy=monitor (#410, RED-9 族): 放行 + 审计 ─────────────────────

    /// 构造 monitor 策略 entry (id 用固定串, 避免 entry() 的 id-{value} 派生让
    /// SEC 断言对 id 与真值子串假阳性 — 与 reject/placeholder 测试同型).
    fn monitor_entry(id: &str, value: &str) -> SecretEntry {
        let mut e = entry(value);
        e.id = id.into();
        e.strategy = crate::secrets::SecretStrategy::Monitor;
        e
    }

    #[test]
    fn monitor_strategy_hits_pass_through_and_audits() {
        // monitor 核心 property (#410): 真值命中 → IR 逐字节不变 (零替换零 mock
        // 生成) + 位置统计进 monitor_hits 审计通道 (id-keyed, 不含真值明文)。
        let real = "monitor-secret-value-xyz";
        let m_entry = monitor_entry("mon-one", real);
        let mut ir = sample_ir_with_text(&format!("uses {real} twice: {real}"));
        let before = ir.clone();
        let (map, seed) = redact_ir_checked(
            &mut ir,
            std::slice::from_ref(&m_entry),
            crate::config::OnProbeExhausted::FailClosed,
        )
        .expect("monitor strategy must not refuse");
        // 放行 = IR 零改写 (对比 redact 前 clone 逐字节相等)。
        assert_eq!(ir, before, "monitor must leave the IR byte-identical");
        // 替换通道空; 审计通道恰含本 entry 的位置统计 (sample_ir_with_text 的
        // fixture 未设 contains_user_text → history 桶, 与 count_hit_locations
        // 既有 fixture 测试同口径)。
        assert!(map.real_to_mock.is_empty());
        assert!(!map.is_empty(), "monitor_hits counts toward is_empty");
        let expected = crate::codec::ir::HitLocations {
            history: 2,
            ..Default::default()
        };
        assert_eq!(map.monitor_hits, vec![("mon-one".to_string(), expected)]);
        // 命中算 hit_any (final_seed 语义 — 与 placeholder 命中同型)。
        assert_ne!(seed, 0, "monitor hit counts toward final_seed");
        // SEC 同型纪律: 审计通道只携带 id + 计数, 永不含真值明文。
        let dbg = format!("{map:?}");
        assert!(
            !dbg.contains(real),
            "monitor_hits must not carry real: {dbg}"
        );
    }

    #[test]
    fn monitor_and_redact_mixed_round_trip() {
        // 混合策略: monitor 放行 + redact 照常替换, 互不干扰 — RED-6 round-trip
        // 对 redact 条目保持, monitor 真值原样 (响应 restore 不碰它)。
        let mon_real = "monitor-mixed-real-value";
        let red_real = "sk-mixed-redact-456";
        let secrets = vec![monitor_entry("mon-mixed", mon_real), entry(red_real)];
        let mut ir = sample_ir_with_text(&format!("use {red_real} and {mon_real} now"));
        let (map, _) = redact_ir_checked(
            &mut ir,
            &secrets,
            crate::config::OnProbeExhausted::FailClosed,
        )
        .expect("mixed strategies must not refuse");
        // redact 条目: 正常替换 + round-trip 还原 (RED-6)。
        let mock = map.mock_for(red_real).expect("redact entry must be mapped");
        let text = match &ir.messages[0].content[0] {
            IrBlock::Text { text, .. } => text.clone(),
            _ => panic!("expected Text block"),
        };
        assert!(text.contains(mock), "redact mock in place: {text}");
        assert!(
            text.contains(mon_real),
            "monitor real passes through: {text}"
        );
        let mut resp = sample_ir_response_with_text(&text);
        restore_ir_response(&mut resp, &map);
        let resp_text = match &resp.content[0] {
            IrBlock::Text { text, .. } => text.clone(),
            _ => panic!("expected Text block"),
        };
        assert!(
            resp_text.contains(red_real),
            "redact mock restored: {resp_text}"
        );
        assert!(
            resp_text.contains(mon_real),
            "monitor real untouched by restore: {resp_text}"
        );
        // monitor_hits 只含 monitor 条目 (redact 命中不混入; 反之亦然)。
        assert_eq!(map.monitor_hits.len(), 1);
        assert_eq!(map.monitor_hits[0].0, "mon-mixed");
        assert!(map.hits.contains_key(red_real), "redact hit stats intact");
        assert!(
            !map.hits.contains_key(mon_real),
            "monitor real not in replacement hit stats"
        );
    }

    #[test]
    fn monitor_strategy_unhit_no_audit() {
        // monitor secret 未命中 (请求不含真值) → 零审计条目, 请求正常放行
        // (与 reject 未命中 passthrough 同型语义)。
        let m_entry = monitor_entry("mon-unhit", "monitor-unhit-secret-value");
        let mut ir = sample_ir_with_text("plain message without any secret");
        let (map, seed) = redact_ir_checked(
            &mut ir,
            std::slice::from_ref(&m_entry),
            crate::config::OnProbeExhausted::FailClosed,
        )
        .expect("unhit monitor secret must not affect the request");
        assert!(map.monitor_hits.is_empty(), "unhit → no audit entry");
        assert!(map.is_empty());
        assert_eq!(seed, 0, "seed must be 0 when nothing was hit");
    }

    // ─── contains_any_restorable_mock (#395: WARN 降噪的 mock 实存 gate) ─────

    #[test]
    fn contains_mock_raw_and_escaped_and_miss_forms() {
        let map = map_with("sk-live-aa11112222", "sk-MockAA99887x");
        // raw 形态命中 (mock 原样出现在 body 字节中).
        assert!(map.contains_any_restorable_mock(
            br#"{"error":{"code":"1305","message":"model busy, saw sk-MockAA99887x end"}}"#
        ));
        // 零命中: 429 error envelope 不回显请求内容 — 降噪目标场景.
        assert!(
            !map.contains_any_restorable_mock(
                r#"{"error":{"code":"1305","message":"该模型当前访问量过大，请您稍后再试"}}"#
                    .as_bytes()
            )
        );
        assert!(!map.contains_any_restorable_mock(b""));
        // 转义形态: 含 `"` 的 mock 经 JSON 序列化后的形态也要命中 (漏检方向
        // = 少打 WARN, 但双形态把观测面补齐).
        let mut esc_map = RedactionMap::default();
        esc_map
            .insert(
                "real\"back\\slash".into(),
                "mock\"quote\\b".into(),
                "api-key",
            )
            .unwrap();
        let body = br#"{"echo":"mock\"quote\\b"}"#; // 序列化后的字符串值叶子
        assert!(esc_map.contains_any_restorable_mock(body));
        // 空 map 恒 false (has_restorable 前置的对称面).
        assert!(!RedactionMap::default().contains_any_restorable_mock(b"sk-MockAA99887x"));
        // placeholder-only map: marker 不在 restorable 投影中, 恒 false (C9).
        let mut ph_map = RedactionMap::default();
        ph_map
            .insert("ph-real".into(), "[REDACTED:ph]".into(), "ph-one")
            .unwrap();
        ph_map.placeholder_reals.insert("ph-real".to_string());
        assert!(!ph_map.contains_any_restorable_mock(b"[REDACTED:ph]"));
    }

    #[test]
    fn prop_placeholder_idempotent_when_marker_echoed_back() {
        // 上轮 LLM echo 回传 [REDACTED:id] 进历史 → 本轮 redact 是幂等正常态:
        // 假值不含真值 → 不命中 → 不替换不冲突; leak_watch 照常在场.
        let real = "placeholder-echo-secret-value";
        let ph_entry = placeholder_entry("ph-echo", real);
        let mut ir = sample_ir_with_text(&format!(
            "echo was {} and nothing else",
            placeholder_for("ph-echo")
        ));
        let (map, seed) = redact_ir_checked(
            &mut ir,
            std::slice::from_ref(&ph_entry),
            crate::config::OnProbeExhausted::FailClosed,
        )
        .expect("echoed placeholder must not conflict");
        assert!(map.is_empty(), "no real hit → no replacement this round");
        assert_eq!(seed, 0, "no hit → passthrough seed");
        assert_eq!(
            map.leak_watch,
            vec![("ph-echo".to_string(), real.to_string())],
            "leak_watch covers unhit placeholder secrets too (detection scope)"
        );
    }

    #[test]
    fn prop_placeholder_not_restored_in_response() {
        // restore 投影跳过 placeholder 条件: 响应中的 [REDACTED:id] 原样保留
        // (不被还原成真值 — 明示假值语义), redact 条目照常 round-trip.
        let real = "placeholder-restore-secret-value";
        let ph_entry = placeholder_entry("ph-restore", real);
        let mut ir = sample_ir_with_text(&format!("use {real} here"));
        let (map, _) = redact_ir_checked(
            &mut ir,
            std::slice::from_ref(&ph_entry),
            crate::config::OnProbeExhausted::FailClosed,
        )
        .expect("placeholder redact must succeed");
        let marker = placeholder_for("ph-restore");
        let mut resp = sample_ir_response_with_text(&format!("the marker is {marker} indeed"));
        restore_ir_response(&mut resp, &map);
        let text = match &resp.content[0] {
            IrBlock::Text { text, .. } => text.clone(),
            _ => panic!("expected Text block"),
        };
        assert_eq!(
            text,
            format!("the marker is {marker} indeed"),
            "placeholder must survive restore untouched"
        );
    }

    #[test]
    fn prop_placeholder_and_redact_mixed_round_trip() {
        // 混合策略: redact 条目照常 C6 round-trip, placeholder 条目不还原.
        let ph_real = "mixed-placeholder-secret-value";
        let rd_real = "sk-mixed-redact-456";
        let secrets = vec![placeholder_entry("ph-mixed", ph_real), entry(rd_real)];
        let mut ir = sample_ir_with_text(&format!("keys: {ph_real} and {rd_real}"));
        let (map, _) = redact_ir(&mut ir, &secrets);
        assert_eq!(map.real_to_mock.len(), 2, "both strategies replace");
        assert!(
            map.has_restorable(),
            "redact entry keeps the map restorable"
        );
        // 响应 echo 两者 (LLM 视角): redact mock → real; placeholder 原样.
        let rd_mock = map.mock_for(rd_real).unwrap().to_string();
        let marker = placeholder_for("ph-mixed");
        let mut resp = sample_ir_response_with_text(&format!("echo {rd_mock} and {marker}"));
        restore_ir_response(&mut resp, &map);
        let text = match &resp.content[0] {
            IrBlock::Text { text, .. } => text.clone(),
            _ => panic!("expected Text block"),
        };
        assert!(text.contains(rd_real), "redact mock must restore to real");
        assert!(text.contains(&marker), "placeholder marker must stay as-is");
        assert!(!text.contains(rd_mock.as_str()));
    }

    #[test]
    fn prop_streaming_restorer_excludes_placeholder_from_hold() {
        // hold 计算排除 placeholder 条目: placeholder-only map → hold = 0 →
        // push 直接全量 emit (无尾部缓冲), 且内容原样透传 (无替换).
        let real = "placeholder-hold-secret-value";
        let ph_entry = placeholder_entry("ph-hold", real);
        let mut ir = sample_ir_with_text(&format!("use {real} now"));
        let (map, _) = redact_ir(&mut ir, std::slice::from_ref(&ph_entry));
        let mut restorer = StreamingRestorer::new(map);
        let marker = placeholder_for("ph-hold");
        // chunk 切在 marker 中间: hold=0 时也无损 (placeholder 不需要跨 chunk 防御).
        let out1 = restorer.push(format!("the value is {marker}"));
        assert_eq!(out1, format!("the value is {marker}"));
        let (kind, tail) = restorer.flush();
        assert!(tail.is_empty(), "no hold → no residual tail");
        assert_eq!(kind, DeltaKind::Text);
    }

    #[test]
    fn prop_detect_response_leaks_hit_miss_partial() {
        // 检测命中 / 未命中 / 部分命中 + 排序去重 + 空 real 防御.
        let msg = |text: &str| IrMessage {
            role: IrRole::Assistant,
            content: vec![IrBlock::Text {
                text: text.to_string(),
                extra: Default::default(),
            }],
            ..Default::default()
        };
        let watch = vec![
            ("secret-a".to_string(), "alpha-real-value".to_string()),
            ("secret-b".to_string(), "beta-real-value".to_string()),
        ];
        // 命中单个.
        assert_eq!(
            detect_response_leaks(&msg("leaked alpha-real-value here"), &watch),
            vec!["secret-a".to_string()]
        );
        // 命中两个 (乱序输入, 输出排序).
        assert_eq!(
            detect_response_leaks(&msg("beta-real-value and alpha-real-value"), &watch),
            vec!["secret-a".to_string(), "secret-b".to_string()]
        );
        // 未命中.
        assert!(detect_response_leaks(&msg("clean response"), &watch).is_empty());
        // 部分子串不算命中 (contains 是完整子串语义, 前缀片段不触发).
        assert!(detect_response_leaks(&msg("alpha-real-val fragment"), &watch).is_empty());
        // 空 watch 短路.
        assert!(detect_response_leaks(&msg("alpha-real-value"), &[]).is_empty());
        // 空 real 防御性跳过 (contains("") 恒 true 会全量误报).
        let bad_watch = vec![("secret-empty".to_string(), String::new())];
        assert!(detect_response_leaks(&msg("anything"), &bad_watch).is_empty());
        // 同一 real 多次出现 → 去重单条.
        assert_eq!(
            detect_response_leaks(&msg("alpha-real-value twice alpha-real-value"), &watch),
            vec!["secret-a".to_string()]
        );
    }

    #[test]
    fn prop_redaction_map_serde_skips_plaintext_watch_fields() {
        // SEC-3: leak_watch / placeholder_reals 含 real 明文, serde skip 防
        // 意外序列化泄漏. 断言面用**未命中**的 placeholder secret — 其 real 只会
        // 进入 leak_watch (不进 real_to_mock; 后者的 key 本就是 real 明文,
        // 属既有行为非本批契约), 从而 skip 是否生效可被精确观测.
        let real = "serde-skip-secret-value";
        let ph_entry = placeholder_entry("ph-serde", real);
        // 请求不含 real → 未命中: map 仅 leak_watch 携带明文.
        let mut ir = sample_ir_with_text("no secret in this request body");
        let (map, _) = redact_ir(&mut ir, std::slice::from_ref(&ph_entry));
        assert!(map.real_to_mock.is_empty());
        assert_eq!(
            map.leak_watch,
            vec![("ph-serde".to_string(), real.to_string())]
        );
        let json = serde_json::to_string(&map).expect("RedactionMap serializes");
        assert!(
            !json.contains(real),
            "serialized map must not carry leak_watch real secret: {json}"
        );
        assert!(
            !json.contains("leak_watch") && !json.contains("placeholder_reals"),
            "skip fields must be absent from serialization: {json}"
        );
        // 反序列化 round-trip: skip 字段丢弃 (补默认空), 既有三字段保持等价.
        let back: RedactionMap = serde_json::from_str(&json).expect("RedactionMap deserializes");
        let mut expected = map.clone();
        expected.leak_watch = Vec::new();
        expected.placeholder_reals = HashSet::new();
        assert_eq!(back, expected);
        assert!(back.leak_watch.is_empty() && back.placeholder_reals.is_empty());
    }

    #[test]
    fn prop_leak_watch_covers_all_placeholder_secrets() {
        // 检测面 = 全部 placeholder 策略 secrets (非仅请求命中者): 配置了
        // placeholder + redact 各一条, 请求只命中 redact → leak_watch 仍含
        // placeholder 条目 ("模型凭空说出真值" 的最强蜜罐场景).
        let ph_real = "unhit-placeholder-secret-value";
        let secrets = vec![
            placeholder_entry("ph-unhit", ph_real),
            entry("sk-hit-redact-789"),
        ];
        let mut ir = sample_ir_with_text("only uses sk-hit-redact-789 here");
        let (map, _) = redact_ir(&mut ir, &secrets);
        assert_eq!(
            map.leak_watch,
            vec![("ph-unhit".to_string(), ph_real.to_string())],
            "leak_watch must list every configured placeholder secret"
        );
        assert!(map.has_restorable(), "redact hit keeps restore path");
    }

    #[test]
    fn redact_ir_legacy_remains_fail_open_after_refactor() {
        // 回归守卫: 旧 redact_ir 公开 API 必须保持 FailOpen 行为 (向后兼容).
        // 重构后 redact_ir 内部调 redact_ir_inner(FailOpen), 此测试守卫这层不变性.
        let real_secret = "legacy-fail-open-secret";
        let weak_entry = exhausted_secret_entry(real_secret);
        let ir_text = format!("{EXHAUSTING_IR_TEXT_TEMPLATE}also contains {real_secret}");
        let mut ir = sample_ir_with_text(&ir_text);

        // 旧 API: 返回 (map, seed) 而非 Result; 耗尽时 skip (不 panic).
        let (map, _seed) = redact_ir(&mut ir, std::slice::from_ref(&weak_entry));
        assert!(map.is_empty(), "legacy redact_ir must remain fail_open");
    }

    #[test]
    fn redact_ir_replaces_secret_in_text_block() {
        let mut ir = sample_ir_with_text("my key is sk-test-123 ok");
        let secrets = vec![entry("sk-test-123")];
        let (map, _) = redact_ir(&mut ir, &secrets);
        assert_eq!(map.real_to_mock.len(), 1);
        let mock = map.mock_for("sk-test-123").unwrap();
        let redacted_text = match &ir.messages[0].content[0] {
            IrBlock::Text { text, .. } => text.clone(),
            _ => panic!("expected Text block"),
        };
        assert!(redacted_text.contains(mock));
        assert!(!redacted_text.contains("sk-test-123"));
    }

    #[test]
    fn redaction_map_lookup_misses_return_none() {
        // mock_for / real_for 的 miss 路径 (key 不存在 → None). 现有测试都用 .unwrap(),
        // 未覆盖 None 分支. 这两个是 pub 查询接口, miss 必须返回 None 而非 panic.
        let mut ir = sample_ir_with_text("my key is sk-test-123 ok");
        let secrets = vec![entry("sk-test-123")];
        let (map, _) = redact_ir(&mut ir, &secrets);
        // 命中.
        assert!(map.mock_for("sk-test-123").is_some());
        // miss: 未 redact 过的 real.
        assert!(map.mock_for("never-redacted").is_none());
        // miss: 空字符串.
        assert!(map.mock_for("").is_none());
        // real_for miss: 任意非 mock 字符串.
        let real_mock = map.mock_for("sk-test-123").unwrap();
        assert!(map.real_for(real_mock).is_some());
        assert!(map.real_for("not-a-mock-value").is_none());
        assert!(map.real_for("").is_none());
    }

    #[test]
    fn redact_ir_replaces_secret_in_tool_use_input() {
        use serde_json::json;
        let mut ir = IrRequest {
            messages: vec![IrMessage {
                role: IrRole::User,
                content: vec![IrBlock::ToolUse {
                    id: "call_1".to_string(),
                    name: "search".to_string(),
                    input: json!({"api_key": "sk-secret-value", "other": "text"}),
                    extra: Default::default(),
                }],
                ..Default::default()
            }],
            ..sample_ir_with_text("")
        };
        let (map, _) = redact_ir(&mut ir, &[entry("sk-secret-value")]);
        assert_eq!(map.real_to_mock.len(), 1);
        // input 里的 secret 应被替换.
        match &ir.messages[0].content[0] {
            IrBlock::ToolUse { input, .. } => {
                let s = serde_json::to_string(input).unwrap();
                assert!(!s.contains("sk-secret-value"));
                assert!(s.contains(map.mock_for("sk-secret-value").unwrap()));
            }
            _ => panic!("expected ToolUse"),
        }
    }

    #[test]
    fn redact_ir_replaces_secret_in_tool_result_recursively() {
        let mut ir = IrRequest {
            messages: vec![IrMessage {
                role: IrRole::User,
                content: vec![IrBlock::ToolResult {
                    tool_use_id: "call_1".to_string(),
                    content: vec![IrBlock::Text {
                        text: "result with sk-secret".to_string(),
                        extra: Default::default(),
                    }],
                    is_error: None,
                    content_form: None,
                    extra: Default::default(),
                }],
                ..Default::default()
            }],
            ..sample_ir_with_text("")
        };
        let (map, _) = redact_ir(&mut ir, &[entry("sk-secret")]);
        assert_eq!(map.real_to_mock.len(), 1);
        match &ir.messages[0].content[0] {
            IrBlock::ToolResult { content, .. } => match &content[0] {
                IrBlock::Text { text, .. } => assert!(!text.contains("sk-secret")),
                _ => panic!("expected Text"),
            },
            _ => panic!("expected ToolResult"),
        }
    }

    #[test]
    fn redact_ir_replaces_secret_in_system_prompt() {
        use crate::codec::ir::IrRequest;
        let mut ir = IrRequest {
            system: vec![IrBlock::Text {
                text: "system with sk-secret".to_string(),
                extra: Default::default(),
            }],
            ..sample_ir_with_text("")
        };
        let _ = redact_ir(&mut ir, &[entry("sk-secret")]);
        match &ir.system[0] {
            IrBlock::Text { text, .. } => assert!(!text.contains("sk-secret")),
            _ => panic!("expected Text"),
        }
    }

    #[test]
    fn redact_ir_longer_secret_wins_overlapping() {
        // 长度倒序: 先替换 AAAAA, 替换后 IR 中无 AAAAA 残留,
        // AAA 在剩余 IR 中找不到, 不进 map.
        let mut ir = sample_ir_with_text("found AAAAA in body");
        let secrets = vec![entry("AAA"), entry("AAAAA")];
        let (map, _) = redact_ir(&mut ir, &secrets);
        assert!(
            !map.real_to_mock.contains_key("AAA"),
            "AAA should not be in map; map = {:?}",
            map.real_to_mock
        );
        assert!(map.real_to_mock.contains_key("AAAAA"));
    }

    #[test]
    fn redact_ir_skips_secret_not_in_ir() {
        let mut ir = sample_ir_with_text("hello world");
        let secrets = vec![entry("not-present")];
        let (map, _) = redact_ir(&mut ir, &secrets);
        assert!(map.is_empty());
    }

    #[test]
    fn redact_ir_dedupes_identical_values() {
        let mut ir = sample_ir_with_text("token: XYZ123");
        // 两个 entry 共享同一 value "XYZ123" 但 id 不同. redact_ir 按 value 去重,
        // 只生成一个 mock (与 map.real_to_mock 的 key 去重语义一致).
        let mut e1 = entry("XYZ123");
        e1.id = "id-1".into();
        let mut e2 = entry("XYZ123");
        e2.id = "id-2".into();
        let secrets = vec![e1, e2];
        let (map, _) = redact_ir(&mut ir, &secrets);
        assert_eq!(map.real_to_mock.len(), 1);
    }

    #[test]
    fn redact_ir_no_secrets_returns_empty_map() {
        let mut ir = sample_ir_with_text("hello");
        let (map, _) = redact_ir(&mut ir, &[]);
        assert!(map.is_empty());
    }

    // ─── restore_ir_response / restore_ir_stream_event ───────────────────

    #[test]
    fn restore_ir_response_swaps_mock_back_to_real() {
        let mut ir = IrResponse {
            content: vec![IrBlock::Text {
                text: "result MOCKABCDEF12345 end".to_string(),
                extra: Default::default(),
            }],
            ..Default::default()
        };
        let mut map = RedactionMap::default();
        map.insert(
            "sk-real-secret".to_string(),
            "MOCKABCDEF12345".to_string(),
            "id-test",
        )
        .unwrap();
        restore_ir_response(&mut ir, &map);
        match &ir.content[0] {
            IrBlock::Text { text, .. } => {
                assert!(text.contains("sk-real-secret"));
                assert!(!text.contains("MOCKABCDEF12345"));
            }
            _ => panic!("expected Text"),
        }
    }

    /// #402: restore 的叶子扫描面覆盖 usage.extra 与响应顶层 extra 的嵌套字符串
    /// 叶子 — 上游在未建模字段值中回显 mock 时, restore 必须还原 (与 content
    /// 叶子同面, StringLeafOps for IrResponse 的扩展锁定).
    #[test]
    fn restore_ir_response_swaps_mock_in_extra_leaves() {
        let mut ir = IrResponse {
            content: vec![],
            stop_reason: None,
            stop_sequence: None,
            usage: IrUsage {
                input_tokens: 1,
                output_tokens: 2,
                cache_creation_input_tokens: None,
                cache_read_input_tokens: None,
                extra: serde_json::Map::from_iter([
                    (
                        "cache_creation".to_string(),
                        json!({"note": "eph MOCKABCDEF12345"}),
                    ),
                    ("service_tier".to_string(), json!("standard")),
                ]),
            },
            usage_present: true,
            model: None,
            id: None,
            created: None,
            extra: serde_json::Map::from_iter([(
                "diagnostics".to_string(),
                json!({"trace": "via MOCKABCDEF12345"}),
            )]),
        };
        let mut map = RedactionMap::default();
        map.insert(
            "sk-real-secret".to_string(),
            "MOCKABCDEF12345".to_string(),
            "id-test",
        )
        .unwrap();
        restore_ir_response(&mut ir, &map);
        assert_eq!(
            ir.usage.extra.get("cache_creation"),
            Some(&json!({"note": "eph sk-real-secret"})),
            "mock inside usage.extra nested leaf must be restored"
        );
        assert_eq!(
            ir.usage.extra.get("service_tier"),
            Some(&json!("standard")),
            "unhit extra leaf must stay untouched"
        );
        assert_eq!(
            ir.extra.get("diagnostics"),
            Some(&json!({"trace": "via sk-real-secret"})),
            "mock inside top-level extra leaf must be restored"
        );
    }

    // ─── C8: restore_json_leaves_fallback (parse-失败 fallback 的 JSON 叶子级兜底) ──

    /// 嵌套 JSON (数组/对象/字符串值叶子) 命中 mock → Some 且所有命中叶子被还原,
    /// 未命中叶子保持原值.
    #[test]
    fn restore_json_leaves_fallback_restores_nested_leaves() {
        let map = map_with("real-secret", "MOCKXYZLEAF1");
        let body = br#"{"choices":[{"message":{"content":"a MOCKXYZLEAF1 b"}}],"arr":[1,"x MOCKXYZLEAF1 y",true],"untouched":"clean"}"#;
        let out = restore_json_leaves_fallback(body, &map).expect("must restore");
        let v: serde_json::Value = serde_json::from_slice(&out).expect("valid JSON out");
        assert_eq!(v["choices"][0]["message"]["content"], "a real-secret b");
        assert_eq!(v["arr"][1], "x real-secret y");
        assert_eq!(v["untouched"], "clean");
    }

    /// 合法 JSON 但无 mock 命中 → None (byte-exact: 未命中的 body 绝不被重序列化).
    #[test]
    fn restore_json_leaves_fallback_no_mock_returns_none() {
        let map = map_with("real-secret", "MOCKXYZLEAF1");
        assert!(restore_json_leaves_fallback(br#"{"a":"no mock here","b":[1,2]}"#, &map).is_none());
        // 非 JSON / SSE-shaped 多帧 body: parse 失败 → None (留透传, 已知限制).
        assert!(
            restore_json_leaves_fallback(
                b"data: {\"x\":\"MOCKXYZLEAF1\"}\n\ndata: [DONE]\n\n",
                &map
            )
            .is_none()
        );
        assert!(restore_json_leaves_fallback(b"not json at all", &map).is_none());
    }

    /// map 空 → None (无 redaction 在途, 兜底无从谈起).
    #[test]
    fn restore_json_leaves_fallback_empty_map_returns_none() {
        let body = br#"{"a":"MOCKXYZLEAF1"}"#;
        assert!(restore_json_leaves_fallback(body, &RedactionMap::default()).is_none());
    }

    /// 本 helper 的差异化价值: real secret 含 `"` / 反斜杠 / 中文时, 树遍历替换 +
    /// serde 重序列化保证输出仍是合法 JSON 且叶子 == real 原文. (字节级 mock→real
    /// 替换会把未转义的 `"` 插进 JSON 字符串, 提前终止字符串破坏结构.)
    #[test]
    fn restore_json_leaves_fallback_escapes_real_secret_correctly() {
        let real = "他说\"hi\"\\路径"; // 含 `"` / 反斜杠 / 中文
        let map = map_with(real, "MOCKXYZLEAF1");
        let body = br#"{"echo":"prefix MOCKXYZLEAF1 suffix"}"#;
        let out = restore_json_leaves_fallback(body, &map).expect("must restore");
        let v: serde_json::Value =
            serde_json::from_slice(&out).expect("escaped real must keep JSON valid");
        assert_eq!(v["echo"], format!("prefix {real} suffix"));
        // wire 上 real 的 `"` 必然以转义形态出现 (合法 JSON 的前提).
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.contains("\\\""),
            "raw quote must be escaped on wire: {text}"
        );
    }

    /// Object key 不被 restore (契约: 只遍历字符串**值**叶子) — mock 出现在 key 时
    /// key 保持原样, 同一 JSON 里的 value 叶子照常还原.
    #[test]
    fn restore_json_leaves_fallback_leaves_object_keys_untouched() {
        let map = map_with("real-secret", "MOCKXYZLEAF1");
        let body = br#"{"MOCKXYZLEAF1":"MOCKXYZLEAF1"}"#;
        let out = restore_json_leaves_fallback(body, &map).expect("value leaf must restore");
        let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert!(v.get("MOCKXYZLEAF1").is_some(), "key must stay untouched");
        assert_eq!(v["MOCKXYZLEAF1"], "real-secret");
    }

    // ─── StreamingRestorer ───────────────────────────────────────────────

    use super::StreamingRestorer;

    fn map_with(real: &str, mock: &str) -> RedactionMap {
        let mut m = RedactionMap::default();
        m.insert(real.to_string(), mock.to_string(), "id-test")
            .unwrap();
        m
    }

    #[test]
    fn restorer_round_trip_on_single_chunk_with_full_mock() {
        let mut r = StreamingRestorer::new(map_with("real-secret", "MOCKABCDEFGHIJK"));
        let content = "the secret is MOCKABCDEFGHIJK padding-padding-padding".to_string();
        let mut emitted = r.push(content.clone());
        emitted.push_str(&r.flush().1);
        assert_eq!(emitted, "the secret is real-secret padding-padding-padding");
    }

    #[test]
    fn restorer_round_trip_on_mock_split_across_chunks() {
        // 核心 contract 的具体落地 (chunk 边界落在 mock 中间).
        // 详细 byte-offset 推理由 prop_streaming_restorer_round_trip 覆盖所有 chunk_size.
        let mut r = StreamingRestorer::new(map_with("real-secret", "MOCKABCDEFGHIJK"));
        let out1 = r.push("the secret is MOCKAB".to_string());
        let out2 = r.push("CDEFGHIJK done".to_string());
        let (_, tail) = r.flush();
        assert_eq!(out1 + &out2 + &tail, "the secret is real-secret done");
    }

    #[test]
    fn restorer_empty_map_is_passthrough() {
        let mut r = StreamingRestorer::new(RedactionMap::default());
        let out = r.push("anything".to_string());
        assert_eq!(out, "anything");
        let (_, tail) = r.flush();
        assert_eq!(tail, "");
    }

    #[test]
    fn restorer_preserves_delta_kind_on_flush() {
        // input_json delta 也应正确 restore, flush 时保留 InputJson kind.
        use super::DeltaKind;
        let mut r = StreamingRestorer::new(map_with("real-token", "MOCKABCDEFGHIJK"));
        r.set_kind(DeltaKind::InputJson);
        // 喂一段长度 ≤ hold 的不完整 mock, 全部进 buffer, push 返回空.
        let out = r.push("MOCKA".to_string()); // 5 字节 < hold=14
        assert!(
            out.is_empty(),
            "push should return empty when all held: {out}"
        );
        let (kind, tail) = r.flush();
        // kind 正确包装为 InputJsonDelta.
        let delta = kind.to_ir_delta(tail.clone());
        assert!(
            matches!(delta, crate::codec::ir::IrDelta::InputJsonDelta(_)),
            "flush should wrap tail as InputJsonDelta"
        );
        // flush 时 best-effort restore, 因 mock 不完整, tail 仍含原始 mock 残段.
        assert!(
            tail.contains("MOCKA"),
            "tail should contain raw mock remnant, got: {tail}"
        );
    }

    #[test]
    fn restorer_round_trip_on_multiple_mocks_in_one_chunk() {
        let mut map = RedactionMap::default();
        map.insert("r1".to_string(), "MOCK11111111111".to_string(), "id-r1")
            .unwrap();
        map.insert("r2".to_string(), "MOCK22222222222".to_string(), "id-r2")
            .unwrap();
        let mut r = StreamingRestorer::new(map);
        let out = r.push("a MOCK11111111111 b MOCK22222222222 c".to_string());
        let (_, tail) = r.flush();
        assert_eq!(out + &tail, "a r1 b r2 c");
    }

    /// PrivateKey PEM entry (category-aware 形状推断的生产同型构造, 供
    /// 流式/非流式两个 PEM round-trip 测试共用).
    fn pem_entry(pem: &str) -> SecretEntry {
        let mut e = entry(pem);
        e.category = crate::secrets::SecretCategory::PrivateKey;
        e.mock_strategy = crate::mock::MockStrategy::default();
        e.mock_strategy.resolve_against(&e.value, e.category, "");
        e
    }

    #[test]
    fn restorer_round_trip_multiline_pem_mock() {
        // 多行 mock (category-aware 结构化假 PEM, 含 '\n'): StreamingRestorer 的
        // find_safe_end / replace 是内容无关的字符串匹配, 但换行跨 chunk 切分
        // 是新形态 — 显式锁定 round-trip identity (RED-7).
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";
        let e = pem_entry(pem);
        let seed = init_seed(std::slice::from_ref(&e));
        let mock = crate::mock::gen_candidate(pem, &e.mock_strategy, seed, 0);
        assert!(mock.contains('\n'), "structured PEM mock is multiline");
        let mut map = RedactionMap::default();
        map.insert(pem.to_string(), mock.clone(), &e.id).unwrap();
        // 逐字节 chunk 切分 (最苛刻切分) 下还原.
        let content = format!("key: {mock} done");
        let mut r = StreamingRestorer::new(map);
        let mut out = String::new();
        for c in content.chars() {
            out.push_str(&r.push(c.to_string()));
        }
        let (_, tail) = r.flush();
        assert_eq!(out + &tail, format!("key: {pem} done"));
    }

    #[test]
    fn restorer_caps_buffer_at_hold_when_no_mock_in_chunk() {
        // 无 mock 时尾部仍 hold (防下个 chunk 携带 mock 前缀).
        // buffer ≤ hold + 3 (UTF-8 char boundary 回退最多 3 字节, 见 find_safe_end).
        let mut r = StreamingRestorer::new(map_with("r", "MOCKABCDEFGHIJK")); // hold = 14
        let chunk = "hello world, this is a long chunk";
        let out = r.push(chunk.to_string());
        let (_, tail) = r.flush();
        assert_eq!(out + &tail, chunk);
        assert!(tail.len() <= 14 + 3, "buffer ≤ hold+3: got {}", tail.len());
    }

    // ─── property-based 测试 (proptest) ─────────────────────────────────────
    use proptest::prelude::*;

    // ─── RED-6/7 响应侧测试辅助 (response-side redact/restore fixtures) ─────
    //
    // 背景: `redact_ir` 只接受 `IrRequest` (请求侧 redact), 响应侧只有 `restore_ir_response`.
    // 因此响应侧 round-trip 的测试模型是:
    //   1. 在一个含 real secret 文本的 IrRequest 上 `redact_ir` → 得到 RedactionMap.
    //   2. 构造一个"含 mock 文本的 IrResponse" (模拟上游 LLM 回响 redacted request).
    //   3. `restore_ir_response(&mut resp, &map)` → 还原为含 real 的 response.
    //   4. 断言 restore 后的 response 字符串叶子 == 含 real 的预期 response.
    //
    // 这里集中"把一组 secrets 变成 (map, real↔mock 对)"的知识, 供多个 response 侧 property 复用.
    // 复用 [`sample_ir_with_text`] (含 real secret 文本) 触发 `redact_ir` 命中, 保证 map 非空.

    /// 对给定的 secrets 列表, 跑一次 `redact_ir` (在含 real secret 文本的 IrRequest 上),
    /// 返回 `(RedactionMap, real↔mock 对列表)`. pairs 仅含成功映射到 mock 的 secret (跳过降级的).
    ///
    /// # 假设
    /// - `secrets` 中任两个互不为子串 (否则 redact 时先替换较长者可能让较短者的文本消失,
    ///   导致 `pairs.len() < secrets.len()`). 调用方需保证 (测试用 `SECRET_{:03}` /
    ///   `[A-Z]{4,12}` 等模板均满足).
    fn redact_secrets_for_response(
        secrets: &[SecretEntry],
    ) -> (RedactionMap, Vec<(String, String)>) {
        // 构造含 real secret 的请求文本 (用空格分隔的 filler, 确保 ir_request_contains 命中每个 secret).
        let body = secrets
            .iter()
            .map(|s| s.value.as_str())
            .collect::<Vec<_>>()
            .join(" prefix ");
        let mut ir = sample_ir_with_text(&body);
        let (map, _) = redact_ir(&mut ir, secrets);
        let pairs: Vec<(String, String)> = secrets
            .iter()
            .filter_map(|s| {
                map.mock_for(&s.value)
                    .map(|m| (s.value.clone(), m.to_string()))
            })
            .collect();
        (map, pairs)
    }

    /// 构造一个含 mock 文本的 IrResponse (Text block), 模拟上游对 redacted request 的回响.
    fn mock_response_with_text(text: &str) -> IrResponse {
        IrResponse {
            content: vec![IrBlock::Text {
                text: text.to_string(),
                extra: Default::default(),
            }],
            ..Default::default()
        }
    }

    /// 构造一个含 ToolUse 的 IrResponse, 其 input JSON 含 mock 文本.
    /// 模拟上游 LLM 决定调用工具, 把 redacted request 中的 mock 原样回传到 tool input.
    fn mock_response_with_tool_use(id: &str, name: &str, input_mock: &str) -> IrResponse {
        IrResponse {
            content: vec![IrBlock::ToolUse {
                id: id.to_string(),
                name: name.to_string(),
                input: serde_json::json!({ "token": input_mock }),
                extra: Default::default(),
            }],
            ..Default::default()
        }
    }

    /// 收集 IrResponse 所有字符串叶子 (用于断言 "restore 后无 real 子串" 等).
    fn collect_response_str_leaves(resp: &IrResponse) -> Vec<String> {
        let mut leaves = Vec::new();
        resp.for_each_str_leaf(&mut |s: &str| leaves.push(s.to_string()));
        leaves
    }

    /// needle 在 full 中的全部出现区间 (含重叠出现, 与 `find_safe_end` 同口径).
    fn all_occurrences(full: &str, needle: &str) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut start = 0usize;
        while let Some(off) = full[start..].find(needle) {
            let abs = start + off;
            out.push((abs, abs + needle.len()));
            start = abs + 1;
        }
        out
    }

    /// 两个 mock 的出现区间是否存在交叠 (含嵌套).
    fn mock_occurrences_overlap(full: &str, a: &str, b: &str) -> bool {
        let ra = all_occurrences(full, a);
        let rb = all_occurrences(full, b);
        ra.iter()
            .any(|(s1, e1)| rb.iter().any(|(s2, e2)| s1 < e2 && s2 < e1))
    }

    /// mock 自身在 full 中是否存在**重叠出现** (同 mock 的两个不同出现共享字节,
    /// eg 周期性 mock 在同字符 run 内 — 6a mock 在 8a run 里出现 3 次).
    fn mock_self_overlaps(full: &str, m: &str) -> bool {
        let r = all_occurrences(full, m);
        r.iter().enumerate().any(|(i, (s1, e1))| {
            r.iter()
                .enumerate()
                .any(|(j, (s2, e2))| i != j && s1 < e2 && s2 < e1)
        })
    }

    /// mock 重叠形态生成器 (#356 子项3): 常态基线 + 高概率互为子串 / 周期性
    /// 形态 — 后者在弱配置下真实可达 (charset 退化产周期性 mock; RED-4
    /// 单射性只保证 mock 两两不同, 不排除子串关系).
    fn arb_overlapping_mock() -> BoxedStrategy<String> {
        prop_oneof![
            "[a-z]{6,18}", // 常态: 互不为子串的基线
            "[ab]{3,10}",  // 2 字符池: 周期串, 高概率互为子串
            "a{3,9}",      // 单字符周期: self-overlap 极端形态
            "(ab){2,6}",   // 双字符周期串
        ]
        .boxed()
    }

    /// 把 full 切成 chunk_size 字节片喂给 r, 返回 emit + flush 拼接结果.
    /// boundary_align=true 时把 chunk 末尾对齐到 char boundary (UTF-8 测试用).
    fn push_chunked(
        r: &mut StreamingRestorer,
        full: &str,
        chunk_size: usize,
        boundary_align: bool,
    ) -> String {
        let bytes = full.as_bytes();
        let mut emitted = String::new();
        let mut i = 0;
        while i < bytes.len() {
            let mut end = (i + chunk_size).min(bytes.len());
            if boundary_align {
                while end < bytes.len() && !full.is_char_boundary(end) {
                    end += 1;
                }
            }
            let piece = std::str::from_utf8(&bytes[i..end]).unwrap().to_string();
            emitted.push_str(&r.push(piece));
            i = end;
        }
        emitted.push_str(&r.flush().1);
        emitted
    }

    // ─── C5 wide secret generator (PR-D) ────────────────────────────────────
    //
    // 背景: prop_c5_redact_mock_no_real_substring_end_to_end 历史用
    // `"[A-Za-z0-9]{4,32}"` 单一 ASCII 字符集. AGENTS.md "Property 设计原则"
    // 明确要求 "proptest 生成器覆盖度也作为契约要求" (历史 bug 多次出现 property 存在
    // 但生成器太窄致漏测). 这里把 secret 与 filler 维度同时扩宽, 守卫 redact_ir 在
    // 多字节 / 含 ASCII 转义字符 / 长 secret 等真实场景下的 C5 行为.

    /// C5 property 用的宽字符 secret 生成器.
    ///
    /// 4 个分支权重均衡, 每个分支确保: (a) charset 基数足够高避免 trivially 成立,
    /// (b) 含 mock generator 会在 charset 内取样的字符 (Charset::infer_from 把 real
    /// 中出现的字符收集到 mock pool 的 other[], 从而有概率偶发命中 real 子串).
    ///
    /// 覆盖维度:
    ///   1. ASCII alphanumeric (baseline, 含历史 regression "AaaaaAaA" 低基数边界).
    ///   2. ASCII 转义字符 (`"` / `\` / `\n` / `\t`): 拓宽 mock pool 字符集到含
    ///      控制字符, 守卫 byte-level substring scan 与 c5_threshold_len 在
    ///      非 alphanumeric 字符下的正确性.
    ///   3. CJK / emoji / 混合 unicode: 多字节 UTF-8, 考验 char-level windows 的
    ///      C5 检查 (byte-level 会跨 char boundary 漏检).
    ///   4. 长 secret (60-200 chars): 模拟长 API key / cookie. 长 secret 下
    ///      k(L)=⌈L/3⌉ 变大 (L=200 → k=67), 高基数 charset 下 C5 子串匹配概率
    ///      仍极低 ((1/62)^67 ≈ 10^-120, retry chain 永远 retry=0 成功), 但 k(L)
    ///      阈值本身随 L 上升是独立的覆盖维度 (短 secret k=4 与长 secret k=67 的
    ///      windows 数与子串分布形态完全不同).
    ///
    /// 边界约束:
    ///   - 长 secret 上限 200 chars: 已覆盖 k(L)=67 阈值场景 (k(L) at L=500 仅升至
    ///     167, 不增加 C5 行为覆盖维度, 徒增 proptest case 预算). reviewer 数学验证:
    ///     62^67 ≈ 10^-120, L=200 时 retry chain 实际永远 retry=0, 无 noise 风险.
    ///   - 不生成与 global_mock_prefix 直接重叠的 secret: 生产路径必经
    ///     `validate_against_real` 拦截, 该路径由 src/mock/mod.rs 单元测试覆盖, 不在端到端
    ///     redact_ir property 范围内. unicode 混合已能覆盖 mock-charset 内含 real
    ///     字符的相似性场景.
    fn arb_secret_for_c5() -> BoxedStrategy<String> {
        prop_oneof![
            // 1. ASCII alphanumeric baseline (与历史生成器兼容, 但扩宽长度上界到 64).
            "[A-Za-z0-9]{4,64}",
            // 2. ASCII 转义字符 + alphanumeric: `"` / `\` / `\n` / `\t`.
            //    拓宽 mock pool (Charset::infer_from 把这些纳入 other[]),
            //    长度 4-32, 避免过长 secret 拖慢 proptest.
            "[A-Za-z0-9\"\\\\\\n\\t]{4,32}",
            // 3. CJK + emoji + ASCII 混合: 多字节 UTF-8 考验 char-level C5 检查.
            //    CJK 区 [\x{4e00}-\x{9fff}] + emoji [\x{1f300}-\x{1f6ff}] + ASCII.
            "[A-Za-z0-9\\x{4e00}-\\x{9fff}\\x{1f300}-\\x{1f6ff}]{4,32}",
            // 4. 长 secret: 高基数 ASCII alphanumeric, 长度 60-200.
            //    触发 k(L) = ⌈L/3⌉ 大阈值场景 (L=200 → k=67).
            "[A-Za-z0-9]{60,200}",
        ]
        .boxed()
    }

    /// C5 property 用的宽字符 filler 生成器.
    ///
    /// 与 secret 维度相近的字符集 (ASCII + CJK), 让 filler 可能在 IR 中引入额外
    /// 相似子串, 考验 ir_request_contains 的 byte-level scan 在多字节上下文中的正确性.
    fn arb_filler_for_c5() -> BoxedStrategy<String> {
        prop_oneof!["[a-z0-9 ]{0,40}", "[A-Za-z0-9 \\x{4e00}-\\x{9fff}]{0,40}",].boxed()
    }

    /// RED-4 单射性测试的 secret 对生成器: 50% 宽池 / 50% 窄池.
    ///
    /// 窄池 `[ab]{6,10}` = **相似对压力测试**: 2 字符池下 s1/s2 高度相似 (子串对
    /// 如 "ababab" ⊂ "abababab"、共享长前缀对的生成率显著升高), 考验长度倒序替换
    /// 的 span 消费语义与 C2 (mock 不在 pre-replace IR 中, IR 是高重复 ab 模式).
    /// 注意 charset 推断是**字符类**级 (`Charset::infer_from`: real ∈ [ab] →
    /// lowercase=true → enabled_chars 展开为全 26 小写), mock 候选空间是 26^L 而非
    /// 2^L — probing 耗尽无忧 (counter 只在 C2/C4 冲突时递进, C5 由 gen_candidate
    /// 内部重试链消化不消耗 counter; test 档 MOCK_PROBE_LIMIT 512 内全撞概率可忽略).
    /// 子串对 **不排除**: IR 形态 "{s1} {s2}" 下短者的出现 span [0, len(s1)) 与长者
    /// 的替换 span [len(s1)+1, ..) 恒不相交 (secret 不含空格, 无法跨界), 两者恒各有
    /// 一次幸存的独立出现 → 恒双双进 map. 长度倒序替换的覆盖语义
    /// (redact_ir_longer_secret_wins_overlapping) 要求短者出现完全包含在长者内部,
    /// 本 IR 形态不可能满足.
    fn arb_secret_pair_for_injectivity() -> impl Strategy<Value = (String, String)> {
        prop_oneof![
            // 宽池基线 (历史生成器): 26 字符池, 碰撞罕见.
            ("[a-z]{4,12}", "[a-z]{4,12}"),
            // 窄池: 2 字符池, 高碰撞压力.
            ("[ab]{6,10}", "[ab]{6,10}"),
        ]
    }

    proptest! {
        /// 守卫 RED-4: 不同 secret → 不同 mock (单射性, contracts.md §2).
        #[test]
        fn prop_distinct_secrets_distinct_mocks(
            (s1, s2) in arb_secret_pair_for_injectivity()
        ) {
            prop_assume!(s1 != s2);
            // 在同一个空 IR 上, 两个 secret 应映射到不同 mock.
            let mut ir = sample_ir_with_text(&format!("{s1} {s2}"));
            let (map, _) = redact_ir(&mut ir, &[entry(&s1), entry(&s2)]);
            let m1 = map.mock_for(&s1).unwrap();
            let m2 = map.mock_for(&s2).unwrap();
            prop_assert!(m1 != m2, "mocks for distinct secrets collided: {} == {}", m1, m2);
        }

        /// 守卫 RED-2: gen 出的 mock 不在 pre-replace IR 中 (上下文唯一性, contracts.md §2).
        /// 真正的 C2: gen_mock_for_ir 生成的 mock 在生成那一刻不在 IR 中.
        #[test]
        fn prop_mock_not_in_pre_redact_ir(
            secret in "[a-z0-9]{4,16}",
            filler in "[a-z0-9 ]{0,100}"
        ) {
            let body = format!("{filler} {secret} {filler}");
            let ir = sample_ir_with_text(&body);
            // gen_mock_for_ir 内部: 候选 mock 不在 ir 中.
            let allocated = HashSet::new();
            let entry = entry(&secret);
            let seed = init_seed(std::slice::from_ref(&entry));
            let m = gen_mock_for_ir(&ir, &entry, seed, &allocated).expect("probing must succeed");
            prop_assert!(!ir_request_contains(&ir, &m),
                "mock must not appear in pre-redact IR: mock={}", m);
        }

        /// 守卫 RED-6: text block 中 secret 的 redact+restore round-trip identity (可逆双射, contracts.md §2).
        #[test]
        fn prop_round_trip_identity(
            body_prefix in "[a-z0-9 ,.!?'\"\n]{0,100}",
            secret in "[A-Z]{4,12}",
            body_suffix in "[a-z0-9 ,.!?'\"\n]{0,100}"
        ) {
            let body = format!("{body_prefix}{secret}{body_suffix}");
            let mut ir = sample_ir_with_text(&body);
            let original_text = body.clone();
            let (map, _) = redact_ir(&mut ir, &[entry(&secret)]);
            // 取 redact 后的 text.
            let redacted_text = match &ir.messages[0].content[0] {
                IrBlock::Text { text, .. } => text.clone(),
                _ => panic!("expected Text"),
            };
            // restore.
            let mut restored = redacted_text;
            for (mock, real) in &map.mock_to_real {
                if restored.contains(mock) {
                    restored = restored.replace(mock, real);
                }
            }
            prop_assert_eq!(restored, original_text);
        }

        /// 守卫 RED-6: secret 分布在 system prompt / user text / tool_result 嵌套
        /// text (两层 ToolResult 嵌套) 的**全位置** round-trip identity
        /// (可逆双射, contracts.md §2; 转正 tool_result + system 两个位置维度).
        ///
        /// 区别于 `prop_round_trip_identity` (单 text block + 手写字符串 replace):
        /// 本 property 用固定骨架 IR 把 secret 同时注入多个结构位置 (system text /
        /// user text / tool_use_id / tool_result 两层嵌套 text), secret 内容与前后缀
        /// 随机化. restore 侧复用生产 `restore_str` (per-leaf 替换) + `StringLeafOps`
        /// 的 IrRequest 叶子遍历 — 若 **restore 侧** (IrBlock 遍历或替换) 对任一位置
        /// 遗漏, redact 改写过的 mock 会残留在该位置, 整 IR 相等断言即失败.
        /// (redact 侧 `ir_request_replace_all` 与本遍历共享 StringLeafOps for IrBlock,
        /// 两者**同时**遗漏的对称故障不被本断言捕获 — 那是 StringLeafOps 自身单点
        /// 的责任, 由 `collect_leaves_matches_for_each_str_leaf` 等守卫.)
        #[test]
        fn prop_round_trip_identity_all_positions(
            body_prefix in "[a-z0-9 ,.!?'\"\n]{0,60}",
            secret in "[A-Z]{4,12}",
            body_suffix in "[a-z0-9 ,.!?'\"\n]{0,60}"
        ) {
            let mut ir = IrRequest {
                system: vec![IrBlock::Text {
                    text: format!("sys-pre {secret} {body_suffix}"),
                    extra: Default::default(),
                }],
                messages: vec![
                    IrMessage {
                        role: IrRole::User,
                        content: vec![IrBlock::Text {
                            text: format!("{body_prefix} {secret} {body_suffix}"),
                            extra: Default::default(),
                        }],
                        ..Default::default()
                    },
                    IrMessage {
                        role: IrRole::User,
                        content: vec![IrBlock::ToolResult {
                            // tool_use_id 也是字符串叶子 (secret 可经工具调用 id 泄漏).
                            tool_use_id: format!("call-{secret}"),
                            content: vec![
                                IrBlock::Text {
                                    text: format!("outer-result {secret} {body_suffix}"),
                                    extra: Default::default(),
                                },
                                IrBlock::ToolResult {
                                    tool_use_id: "call-nested".to_string(),
                                    content: vec![IrBlock::Text {
                                        text: format!("nested-result {body_prefix} {secret}"),
                                        extra: Default::default(),
                                    }],
                                    is_error: None,
                                    content_form: None,
                                    extra: Default::default(),
                                },
                            ],
                            is_error: None,
                            content_form: None,
                            extra: Default::default(),
                        }],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            };
            let original = ir.clone();
            let (map, _) = redact_ir(&mut ir, &[entry(&secret)]);
            // restore: 与生产 restore_ir_response 相同的叶子遍历 + 替换.
            ir.for_each_str_leaf_mut(&mut |s| restore_str(s, &map));
            prop_assert_eq!(ir, original);
        }

        /// 守卫 RED-6: extra 字段 (未建模 JSON) 中字符串叶子的 secret round-trip
        /// identity (contracts.md §2). 主体消息**不含** secret — extra 是唯一命中
        /// 位置, 确保 redact 侧 (`StringLeafOps for IrRequest` 对 extra 的叶子遍历,
        /// `ir_request_contains` / `ir_request_replace_all` 均经此 trait) 确实覆盖
        /// extra; secret 注入多层嵌套的字符串**值**叶子 (顶层 / 嵌套 object / array
        /// 元素), 键与非字符串叶子不在改写范围 (StringLeafOps 只遍历值叶子).
        /// 预断言 (redact 后 mock 落进 IR) 排除 "redact 未命中 extra → round-trip
        /// 空转" 的假绿.
        #[test]
        fn prop_round_trip_identity_extra(
            body_prefix in "[a-z0-9 ,.!?'\"\n]{0,40}",
            secret in "[A-Z]{4,12}",
            body_suffix in "[a-z0-9 ,.!?'\"\n]{0,40}"
        ) {
            let extra_value = serde_json::json!({
                "custom_top": format!("{body_prefix} {secret} {body_suffix}"),
                "nested": {
                    "inner_str": format!("inner {secret}"),
                    "deeper": {
                        "leaf": format!("{secret} deep"),
                        "num": 42,
                        "flag": true,
                    },
                    "arr": [format!("elem {secret}"), 7, null, false],
                },
                "plain_num": 2.5,
                "null_leaf": null,
            });
            let mut ir = sample_ir_with_text("unrelated message body");
            ir.extra = extra_value.as_object().expect("static json! object").clone();
            let original = ir.clone();
            let (map, _) = redact_ir(&mut ir, &[entry(&secret)]);
            // 预断言: secret 被处理且 mock 落进 IR (extra 被改写, 非 round-trip 空转).
            let mock = map.mock_for(&secret).expect("secret in extra must be redacted");
            prop_assert!(
                ir_request_contains(&ir, mock),
                "mock must appear in redacted IR (extra string leaves rewritten)"
            );
            // restore: 与生产 restore_ir_response 相同的叶子遍历 + 替换.
            ir.for_each_str_leaf_mut(&mut |s| restore_str(s, &map));
            prop_assert_eq!(ir, original);
        }

        /// (#269 评审补充) secret 藏在 message/block/tool 级 extra 的 redact→restore
        /// round-trip: 三级 extra 的字符串叶子必须被扫描与还原 — 任一级遗漏即泄漏.
        #[test]
        fn prop_round_trip_identity_nested_extras(
            secret in "[A-Z]{4,12}"
        ) {
            let block_extra = serde_json::json!({
                "cache_control": {"type": "ephemeral", "note": format!("blk {secret}")},
            });
            let msg_extra = serde_json::json!({
                "output_config": {"effort": format!("xhigh {secret}")},
            });
            let tool_extra = serde_json::json!({
                "cache_control": {"type": "ephemeral", "note": format!("tool {secret}")},
            });
            let mut ir = sample_ir_with_text("unrelated message body");
            ir.messages[0].extra = msg_extra.as_object().unwrap().clone();
            ir.messages[0].content[0] = IrBlock::Text {
                text: "payload".to_string(),
                extra: block_extra.as_object().unwrap().clone(),
            };
            ir.tools.push(IrTool::Function {
                name: "tool-x".to_string(),
                description: None,
                input_schema: serde_json::json!({"type": "object"}),
                extra: tool_extra.as_object().unwrap().clone(),
            });
            let original = ir.clone();
            let (map, _) = redact_ir(&mut ir, &[entry(&secret)]);
            let mock = map
                .mock_for(&secret)
                .expect("secret in nested extras must be redacted");
            prop_assert!(
                ir_request_contains(&ir, mock),
                "mock must appear in redacted IR (block/message/tool extra leaves rewritten)"
            );
            ir.for_each_str_leaf_mut(&mut |s| restore_str(s, &map));
            prop_assert_eq!(ir, original);
        }

        /// 守卫 RED-1: mock 非空 (mock 非空性, contracts.md §2).
        #[test]
        fn prop_mock_non_empty(
            secret in "[A-Za-z0-9-]{4,20}"
        ) {
            let m = predict_mock(&secret);
            prop_assert!(!m.is_empty());
        }

        /// 守卫 RED-5: mock 不含 real_secret 的 ≥k(L) 字符子串 (实质确定性, contracts.md §2).
        /// C5 契约与重试链的设计论据见
        /// `src/mock/mod.rs` 模块头部 "C5" 段落 (SSOT).
        #[test]
        fn prop_no_real_substring(
            secret in "[A-Za-z0-9]{4,32}"
        ) {
            let m = predict_mock(&secret);
            crate::mock::assert_no_c5_substring(&m, &secret);
        }

        /// 守卫 RED-5: multibyte secret (中文/emoji) 同 C5 约束, char-level windows.
        /// 与 `prop_no_real_substring` 同语义, 补 multibyte 输入覆盖 (helper 内统一处理).
        #[test]
        fn prop_no_real_substring_multibyte(
            secret in "[\\x{4e00}-\\x{9fff}\\x{1f300}-\\x{1f6ff}a-zA-Z0-9]{4,32}"
        ) {
            let m = predict_mock(&secret);
            crate::mock::assert_no_c5_substring(&m, &secret);
        }

        /// 守卫 RED-6: 多 secret (1..10) 同时出现的 round-trip identity (可逆双射).
        #[test]
        fn prop_multi_secret_round_trip(
            n in 1usize..10,
            prefix in "[a-z]{0,30}",
            suffix in "[a-z]{0,30}"
        ) {
            let secrets: Vec<SecretEntry> = (0..n)
                .map(|i| entry(&format!("SECRET_{:03}", i)))
                .collect();
            let body = format!(
                "{prefix}{}{suffix}",
                secrets.iter().map(|s| s.value.as_str()).collect::<Vec<_>>().join(" /// ")
            );
            let mut ir = sample_ir_with_text(&body);
            let original = body.clone();
            let (map, _) = redact_ir(&mut ir, &secrets);
            let mut redacted_text = match &ir.messages[0].content[0] {
                IrBlock::Text { text, .. } => text.clone(),
                _ => panic!("expected Text"),
            };
            for (mock, real) in &map.mock_to_real {
                if redacted_text.contains(mock) {
                    redacted_text = redacted_text.replace(mock, real);
                }
            }
            prop_assert_eq!(redacted_text, original);
        }

        /// 守卫 RED-6: 同一 secret 多次出现, round-trip 仍为 identity.
        #[test]
        fn prop_repeated_secret_round_trip(
            secret in "[A-Z]{4,8}",
            repeat in 1usize..5,
            filler in "[a-z ]{0,30}"
        ) {
            let body = std::iter::repeat_n(secret.clone(), repeat)
                .collect::<Vec<_>>()
                .join(&filler);
            let mut ir = sample_ir_with_text(&body);
            let original = body.clone();
            let (map, _) = redact_ir(&mut ir, &[entry(&secret)]);
            let mut redacted_text = match &ir.messages[0].content[0] {
                IrBlock::Text { text, .. } => text.clone(),
                _ => panic!("expected Text"),
            };
            for (mock, real) in &map.mock_to_real {
                if redacted_text.contains(mock) {
                    redacted_text = redacted_text.replace(mock, real);
                }
            }
            prop_assert_eq!(redacted_text, original);
        }

        /// 守卫 RED-4: N 个不同 secret → N 个不同 mock (单射性加强版).
        #[test]
        fn prop_redact_produces_distinct_mocks(
            n in 2usize..20
        ) {
            let secrets: Vec<SecretEntry> = (0..n)
                .map(|i| entry(&format!("secret-{:03}", i)))
                .collect();
            let body = secrets.iter().map(|e| e.value.clone()).collect::<Vec<_>>().join(" ");
            let mut ir = sample_ir_with_text(&body);
            let (map, _) = redact_ir(&mut ir, &secrets);
            let mocks: HashSet<_> = map.real_to_mock.values().collect();
            prop_assert_eq!(mocks.len(), n);
        }

        /// 守卫 RED-7: StreamingRestorer 任意 chunk_size 切分下 round-trip identity (流式可逆性, contracts.md §2).
        /// 把含 mock 的文本切成任意 chunk_size, 拼接 emit + flush 必须严格等于
        /// (prefix + real + suffix).
        #[test]
        fn prop_streaming_restorer_round_trip(
            prefix in "[a-z ]{0,50}",
            suffix in "[a-z ]{0,50}",
            chunk_size in 1usize..30,
        ) {
            let real = "SECRETVALUE";
            let mock = "MOCKABCDEFGHIJK"; // 15 字节, 与 real 等价映射
            let map = map_with(real, mock);

            let full = format!("{prefix}{mock}{suffix}");
            let mut r = StreamingRestorer::new(map);
            let emitted = push_chunked(&mut r, &full, chunk_size, false);

            let expected = format!("{prefix}{real}{suffix}");
            prop_assert_eq!(emitted, expected);
        }

        /// 守卫 RED-7: 多字节 UTF-8 字符不在 char boundary 中间切 (流式可逆性 round-trip).
        /// mock 仍是 ASCII, 但 prefix/suffix 含多字节 UTF-8.
        #[test]
        fn prop_streaming_restorer_round_trip_utf8(
            prefix in "[\\x{4e00}-\\x{9fff}]{0,30}",  // 中文
            suffix in "[\\x{4e00}-\\x{9fff}]{0,30}",
            chunk_size in 1usize..=50,
        ) {
            let real = "SECRETVALUE";
            let mock = "MOCKABCDEFGHIJK";
            let map = map_with(real, mock);

            let full = format!("{prefix}{mock}{suffix}");
            let mut r = StreamingRestorer::new(map);
            let emitted = push_chunked(&mut r, &full, chunk_size, true);

            let expected = format!("{prefix}{real}{suffix}");
            prop_assert_eq!(emitted, expected);
        }

        /// 守卫 RED-7: 多 mock 同段文本的 round-trip identity (per-block isolated).
        /// 固定常量形态 (互不为子串) 的确定性锚 — mock 重叠 / 互为子串 / 周期性
        /// 形态由 [`prop_streaming_restorer_round_trip_overlapping_mocks`] 覆盖
        /// (#356 子项3: 本测试的生成域 [a-z ] filler + 固定 mock 结构上无法生成
        /// 重叠形态, 旧注释自称 "覆盖 self-overlap / nested mock" 超出实际域, 已修正).
        #[test]
        fn prop_streaming_restorer_round_trip_multi_mock(
            filler in "[a-z ]{0,30}",
            chunk_size in 1usize..=50,
        ) {
            let real1 = "R1";
            let real2 = "R2";
            let mock1 = "MOCK11111111111"; // 15 字节
            let mock2 = "MOCK22222222222";
            let mut map = RedactionMap::default();
            map.insert(real1.to_string(), mock1.to_string(), "id-r1")
                .unwrap();
            map.insert(real2.to_string(), mock2.to_string(), "id-r2")
                .unwrap();

            // full 含两个 mock + filler (可能相邻 / 嵌套 / 被 filler 分隔).
            let full = format!("{filler}{mock1}{filler}{mock2}{filler}");
            let mut r = StreamingRestorer::new(map);
            let emitted = push_chunked(&mut r, &full, chunk_size, false);

            let expected = format!("{filler}{real1}{filler}{real2}{filler}");
            prop_assert_eq!(emitted, expected);
        }

        /// 守卫 RED-7 (#356 子项3): **mock 重叠可达域**的 round-trip 等价 —
        /// 互为子串 / 周期性 / self-overlap 形态 (弱配置下真实可达: charset 退化
        /// 产周期性 mock; RED-4 单射性只保证 mock 两两不同, 不排除子串关系) 且
        /// 两 mock 在文本中的出现**不交叠**时:
        ///
        ///   streaming 分块 restore 输出 == 长度倒序逐 mock 非重叠 replace 参考
        ///
        /// (参考独立手写; 修复前替换序随 HashMap 迭代序未定义, 互为子串的 mock
        /// 输出不确定.) 修复后长度倒序预排序对使序唯一 — 参考与实现共享该良
        /// 定义序, 断言钉住它.
        ///
        /// **交叠/自重叠出现域排除** (prop_assume): 两 mock 出现区间交叠 (含嵌套)
        /// 或某 mock 自身重叠出现 (周期 mock 在同字符 run 内) 时,
        /// `find_safe_end` 的 max(出现末尾, len-hold) 可把 safe_end 推过另一 mock
        /// 的跨 chunk 前缀起点, 劈开的前缀流走后该 mock 永久 miss — 此类输入
        /// **不可能由 redact 产生** (real 无此形态, 无 "redact 的逆" 语义可依),
        /// streaming 的分段替换语义属实现定义行为, 不伪造等式 (诚实呈现 —
        /// 该输入亦不可能由 redact 产生). 互不为子串域的既有 property
        /// (`prop_streaming_restorer_round_trip_multi_mock`) 与本 property 的
        /// 非交叠子域共同覆盖可良定义的全域.
        #[test]
        fn prop_streaming_restorer_round_trip_overlapping_mocks(
            mock1 in arb_overlapping_mock(),
            mock2 in arb_overlapping_mock(),
            filler in prop_oneof!["[a-z ]{0,30}", "[a]{0,12}"],
            chunk_size in 1usize..=50,
        ) {
            prop_assume!(mock1 != mock2);
            let full = format!("{filler}{mock1}{filler}{mock2}{filler}");
            prop_assume!(
                !mock_occurrences_overlap(&full, &mock1, &mock2)
                    && !mock_self_overlaps(&full, &mock1)
                    && !mock_self_overlaps(&full, &mock2),
                "交叠/自重叠出现域: 分段替换语义实现定义, 不在本 property 断言面"
            );
            let (real1, real2) = ("REALONE", "REALTWO");
            let mut map = RedactionMap::default();
            map.insert(real1.to_string(), mock1.clone(), "id-r1")
                .unwrap();
            map.insert(real2.to_string(), mock2.clone(), "id-r2")
                .unwrap();

            let mut r = StreamingRestorer::new(map);
            let emitted = push_chunked(&mut r, &full, chunk_size, false);

            // 参考语义 (独立手写, 非复用生产 replace_pairs_inplace): 按 mock
            // 长度倒序, 同长度按字典序 (与生产 ordered_restore_pairs 的稳定序
            // 对齐), 逐 mock 非重叠 replace.
            let mut pairs = vec![(&mock1, real1), (&mock2, real2)];
            pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(b.0)));
            let mut expected = full.clone();
            for (mock, real) in &pairs {
                if expected.contains(mock.as_str()) {
                    expected = expected.replace(mock.as_str(), real);
                }
            }
            prop_assert_eq!(
                emitted, expected,
                "overlapping-mock round-trip 违反 (mock1={:?} mock2={:?} chunk={})",
                mock1, mock2, chunk_size,
            );
        }
        /// 守卫 RED-3: redact_ir 幂等 (同一 IR+policy → 同一 RedactionMap, 确定性, contracts.md §2).
        /// property 版: 对任意 (prefix, suffix, secret) 组合,
        /// 同一 IR + 同一 policy 的两次 redact_ir 调用必须产出逐字段相等的
        /// RedactionMap 与相等的 seed. 现有 c3_determinism 只覆盖纯函数层
        /// (predict_mock), prop_distinct_secrets_distinct_mocks 只比对 mock 是否两两
        /// 不同, 两者都未锁死 "整张 map 可复现" 这一 C3 核心不变量.
        #[test]
        fn prop_c3_redact_ir_idempotent(
            secret in "[A-Za-z0-9]{4,16}",
            filler in "[a-z0-9 ]{0,60}",
        ) {
            let body = format!("{filler} {secret} {filler}");
            let secrets = vec![entry(&secret)];
            // 两次独立 redact_ir: 重建 IR 以避免前一次原地变异影响.
            let (map1, seed1) = redact_ir(&mut sample_ir_with_text(&body), &secrets);
            let (map2, seed2) = redact_ir(&mut sample_ir_with_text(&body), &secrets);
            prop_assert_eq!(seed1, seed2, "init_seed must be stable");
            // 防平凡: secret 必须命中进 map (在全 map 比对前检查, 避免 prop_assert_eq! 消费 map1).
            prop_assert!(map1.mock_for(&secret).is_some(), "secret must be redacted");
            prop_assert_eq!(
                map1, map2,
                "redact_ir must produce identical RedactionMap for identical (ir, secrets)"
            );
        }

        /// 守卫 RED-3: 跨轮次 mock 稳定性 (前缀缓存友好性的核心声明, contracts.md §2, #143).
        ///
        /// 场景: 同一 policy 下客户端会话推进 — round2 IR = round1 历史 messages (原样
        /// 保留 real 原文, 客户端本地历史不回传 mock) + 新增 assistant/user 轮.
        /// 断言 secret 的 mock 跨轮字节不变: 上游看到的历史轮 (已含 round1 mock) 字节
        /// 稳定, LLM Provider 侧 byte-exact 前缀缓存才能跨轮命中.
        ///
        /// 现有 `prop_c3_redact_ir_idempotent` 只测同一 IR 重复调用的确定性, 未覆盖
        /// "IR 内容增长" 这一真实多轮形态 — 本 property 补齐 (与契约 property 同名).
        ///
        /// 生成器 charset 论证 (counter=0 候选必命中, 断言才精确):
        /// secret `[A-Z]{6,20}` → mock charset 推断为纯大写且等长 (见
        /// `mock_length_matches_real_when_no_prefix`), filler 全小写; C5 (RED-5) 保证
        /// mock ≠ secret, 故 mock (全大写) 不可能出现在 IR 文本 (小写 + secret) 中.
        #[test]
        fn prop_same_policy_same_messages_same_mock(
            secret in "[A-Z]{6,20}",
            r1_filler in "[a-z ]{0,40}",
            r2_reply in "[a-z ]{0,40}",
        ) {
            // round1: 单条 user 消息含 real secret.
            let body1 = format!("{r1_filler} key={secret} end");
            let secrets = vec![entry(&secret)];
            let (map1, seed1) = redact_ir(&mut sample_ir_with_text(&body1), &secrets);
            let mock1 = map1
                .mock_for(&secret)
                .expect("round1: secret 在 IR 中, 必须命中")
                .to_string();

            // round2: 历史前缀保留 (real 原文) + 追加 assistant 回复 + 新 user 轮.
            // messages 严格增长, 全部文本不含任何旧 mock (正常路径: 客户端不回传 mock).
            let mut ir2 = sample_ir_with_text(&body1);
            ir2.messages.push(IrMessage {
                role: IrRole::Assistant,
                content: vec![IrBlock::Text {
                    text: format!("ok {r2_reply}"),
                    extra: Default::default(),
                }],
                ..Default::default()
            });
            ir2.messages.push(IrMessage {
                role: IrRole::User,
                content: vec![IrBlock::Text {
                    text: format!("again {secret} please"),
                    extra: Default::default(),
                }],
                ..Default::default()
            });
            let (map2, seed2) = redact_ir(&mut ir2, &secrets);
            let mock2 = map2
                .mock_for(&secret)
                .expect("round2: secret 仍在 IR 中, 必须命中")
                .to_string();

            prop_assert_eq!(seed1, seed2, "init_seed 只依赖 policy, 不依赖 IR");
            prop_assert_eq!(
                mock2,
                mock1,
                "RED-3: 同一 policy + 历史不含旧 mock 时, IR 前缀增长不得改变 secret 的 mock \
                 (上游前缀缓存从该 message 起的命中依赖此稳定性)"
            );
        }

        /// 守卫 RED-3 (多 secret 变体): 跨轮 mock 稳定性在多 secret 交互下仍成立
        /// (contracts.md §2, #143). 单 secret 版 (上方) 覆盖核心声明, 本变体补真实
        /// 配置形态 — 多 secret 同轮出现时, probing 的 allocated 集合 + 长度倒序
        /// 处理顺序交互下, 全部 mock 跨轮仍字节稳定.
        ///
        /// 稳定性论证 (归纳, 不依赖 counter=0 命中, 故 s1/s2 无需等长): mock 候选均为
        /// 大写字符串, "候选是否在 IR 中" 仅取决于叶子上大写 run 的内容; 历史叶子的大写
        /// run = {s1, s2} (real), 新增轮只引入小写 + 已有 real (不产生新大写 run);
        /// 逐 secret 归纳: 每一步 probing 看到的 IR 大写内容与 round1 完全一致 →
        /// counter 路径一致 → 全部 mock 稳定. (probing 本身会拒绝撞上 IR 的候选,
        /// 包括 mock 恰为另一 secret 的情形, 两侧同轮同拒.)
        #[test]
        fn prop_same_policy_same_messages_same_mock_multi_secret(
            s1 in "[A-Z]{6,20}",
            s2 in "[A-Z]{6,20}",
            r1_filler in "[a-z ]{0,40}",
            r2_reply in "[a-z ]{0,40}",
        ) {
            prop_assume!(s1 != s2, "需要两个不同 secret");
            let secrets = vec![entry(&s1), entry(&s2)];
            let body1 = format!("{r1_filler} {s1} mid {s2} end");
            let (map1, _) = redact_ir(&mut sample_ir_with_text(&body1), &secrets);
            let mock1_s1 = map1
                .mock_for(&s1)
                .expect("round1: s1 在 IR 中, 必须命中")
                .to_string();
            let mock1_s2 = map1
                .mock_for(&s2)
                .expect("round1: s2 在 IR 中, 必须命中")
                .to_string();
            // sanity (RED-4): 两 mock 互异.
            prop_assert_ne!(&mock1_s1, &mock1_s2);

            // round2: 历史保留 + assistant 回复 (纯小写) + 新 user 轮 (real + 小写).
            let mut ir2 = sample_ir_with_text(&body1);
            ir2.messages.push(IrMessage {
                role: IrRole::Assistant,
                content: vec![IrBlock::Text {
                    text: format!("ok {r2_reply}"),
                    extra: Default::default(),
                }],
                ..Default::default()
            });
            ir2.messages.push(IrMessage {
                role: IrRole::User,
                content: vec![IrBlock::Text {
                    text: format!("use {s1} and {s2} again"),
                    extra: Default::default(),
                }],
                ..Default::default()
            });
            let (map2, _) = redact_ir(&mut ir2, &secrets);
            let mock2_s1 = map2
                .mock_for(&s1)
                .expect("round2: s1 仍在 IR 中, 必须命中")
                .to_string();
            let mock2_s2 = map2
                .mock_for(&s2)
                .expect("round2: s2 仍在 IR 中, 必须命中")
                .to_string();

            prop_assert_eq!(
                mock2_s1, mock1_s1,
                "RED-3 多 secret: s1 的 mock 跨轮必须字节稳定"
            );
            prop_assert_eq!(
                mock2_s2, mock1_s2,
                "RED-3 多 secret: s2 的 mock 跨轮必须字节稳定"
            );
        }

        /// 守卫 RED-3: policy 变动使 init_seed 与全部 mock 失效 (per-request seed 模型的
        /// 已知代价, contracts.md §2, #143). 与契约 property 同名.
        ///
        /// 场景: 向 policy 添加一个不在 IR 中的新 secret — 该 secret 不产生任何替换,
        /// 但 init_seed 是整个 policy 集合的 hash → 已有 secret 的 mock 也随之全部变化
        /// (历史轮字节改变, 前缀缓存整体失效). 这不是 bug 而是模型代价, 本 property 锁定.
        #[test]
        fn prop_policy_change_invalidates_all_mocks(
            s1 in "[A-Z]{6,20}",
            s2 in "[A-Z]{6,20}",
            filler in "[a-z ]{0,40}",
        ) {
            prop_assume!(s1 != s2, "需要两个不同 secret 构成 policy 变动");
            let body = format!("{filler} key={s1} end");
            let (map_a, seed_a) = redact_ir(&mut sample_ir_with_text(&body), &[entry(&s1)]);
            let mock_a = map_a
                .mock_for(&s1)
                .expect("s1 在 IR 中, 必须命中")
                .to_string();
            // policy 变动: 追加 s2 (不在 IR 中, 不产生替换, 只改变 seed).
            let (map_b, seed_b) =
                redact_ir(&mut sample_ir_with_text(&body), &[entry(&s1), entry(&s2)]);

            prop_assert_ne!(
                seed_a, seed_b,
                "policy 集合变化必须改变 init_seed (per-request seed 模型)"
            );
            let mock_b = map_b
                .mock_for(&s1)
                .expect("s1 仍在 IR 中, 必须命中 (未被 redact = secret 泄漏, 须显式失败)")
                .to_string();
            prop_assert_ne!(
                mock_b,
                mock_a,
                "policy 变动后既有 secret 的 mock 必然变化 (前缀缓存整体失效是已知代价)"
            );
        }

        /// 守卫 RED-3 例外裁决 (#143, contracts.md §2 RED-3 "例外场景"):
        /// pre-replace IR 已含该 secret 的旧 mock 时, mock **允许且必然**变化.
        ///
        /// 触发路径 (现实可达): 流式/非流式上游响应 parse 失败 → fallback 透传含 mock 的
        /// 字节 (根 AGENTS.md "已知限制") → 客户端把 mock 回传进历史 → 下一轮 IR 含旧 mock.
        ///
        /// 裁决理由: 若复用旧 mock, restore 会把历史中自然出现的旧 mock 错替成 real,
        /// 破坏 RED-6 round-trip — RED-2 (in-context uniqueness) 保护 restore 正确性
        /// 优先于 RED-3 缓存稳定性. 代价是 token 缓存费用 (经济性), 非 secret 泄漏.
        ///
        /// 不变量 (例外下仍须成立):
        /// 1. mock 必然变化 (旧 mock 在 IR 中 → probing counter 推进; charset 论证同上,
        ///    round1 的 mock1 即 counter=0 候选, round2 该候选撞车 → 必为 counter≥1 候选);
        /// 2. RED-2: 新 mock 不在 pre-replace IR 中;
        /// 3. RED-6: redact→restore round-trip 恒等, 且历史中的旧 mock 不被触碰 (不在本轮 map);
        /// 4. 例外路径本身确定 (同输入同输出, counter 推进是确定性的, 非随机).
        #[test]
        fn prop_mock_changes_when_ir_contains_old_mock_exception(
            secret in "[A-Z]{6,20}",
            extra in "[a-z ]{0,40}",
        ) {
            // round1: 正常路径拿首选 mock (counter=0 候选, charset 论证保证).
            let secrets = vec![entry(&secret)];
            let body1 = format!("key={secret} end");
            let (map1, _) = redact_ir(&mut sample_ir_with_text(&body1), &secrets);
            let mock1 = map1
                .mock_for(&secret)
                .expect("round1: secret 在 IR 中, 必须命中")
                .to_string();

            // round2 (例外场景): 历史文本被污染 (含旧 mock1), 新一轮 user 消息仍含 real.
            let body2 = format!("hist echo {mock1} {extra} new key={secret} end");
            let mut ir2 = sample_ir_with_text(&body2);
            let (map2, _) = redact_ir(&mut ir2, &secrets);
            let mock2 = map2
                .mock_for(&secret)
                .expect("round2: real 仍命中, 必须被 redact")
                .to_string();

            // 不变量 1: mock 必然变化 (例外核心).
            prop_assert_ne!(
                &mock1, &mock2,
                "RED-3 例外: IR 含旧 mock 时, counter 推进使 mock 必然变化"
            );
            // 不变量 2 (RED-2): 新 mock 不在 pre-replace IR 中 (body2 即 redact 前文本).
            prop_assert!(
                !body2.contains(mock2.as_str()),
                "RED-2 仍成立: 新 mock 不得出现在 pre-replace IR"
            );
            // 不变量 3 (RED-6): redact 后 real 已替换, 历史旧 mock 原样保留;
            // replace 回 real 后与 body2 恒等 (charset 论证保证 replace 无错位).
            let text2 = match &ir2.messages[0].content[0] {
                IrBlock::Text { text, .. } => text.clone(),
                _ => panic!("expected Text"),
            };
            prop_assert!(!text2.contains(secret.as_str()), "real 已被替换");
            prop_assert!(
                text2.contains(mock1.as_str()),
                "历史中的旧 mock 不被本轮 redact/restore 触碰 (不在 map 中)"
            );
            prop_assert_eq!(
                &text2.replace(&mock2, &secret),
                &body2,
                "RED-6 round-trip 恒等 (mock1 保留是 round-trip 的一部分)"
            );
            // 不变量 4: 例外路径确定 (同输入必产同 mock2).
            let (map2b, _) = redact_ir(&mut sample_ir_with_text(&body2), &secrets);
            let mock2b = map2b
                .mock_for(&secret)
                .expect("同 round2: secret 在 IR 中, 必须命中")
                .to_string();
            prop_assert_eq!(
                mock2b,
                mock2,
                "例外路径仍确定性 (counter 推进可复现, 非随机)"
            );
        }

        /// 守卫 RED-5: redact_ir 生产路径产出的 mock 不含 real 子串 (端到端 probing 路径).
        /// property 版, 端到端: redact_ir 产出的 mock 不含 real 的任何
        /// ≥k(L) 字符连续子串. 现有 prop_no_real_substring 用 predict_mock (纯函数) 验证,
        /// 但生产路径在 mock 已出现在 IR 时会 probing 到 counter>0 候选, 该路径下的 C5
        /// 行为未被覆盖. 本测试走完整 redact_ir, 覆盖 probing 路径.
        ///
        /// 生成器覆盖度 (PR-D 扩宽, 详见 `arb_secret_for_c5` / `arb_filler_for_c5` 头注释):
        /// secret 维度覆盖 ASCII alphanumeric / JSON 元字符 / CJK+emoji 混合 / 长 secret,
        /// 不再仅是历史 `"[A-Za-z0-9]{4,32}"` 的窄覆盖.
        ///
        /// C5 契约细节 (阈值公式 / 重试链 / 历史边界) 见 `src/mock/mod.rs` 模块头部 "C5" 段落 (SSOT).
        #[test]
        fn prop_c5_redact_mock_no_real_substring_end_to_end(
            secret in arb_secret_for_c5(),
            filler in arb_filler_for_c5(),
        ) {
            let body = format!("{filler} {secret} {filler}");
            let mut ir = sample_ir_with_text(&body);
            let (map, _) = redact_ir(&mut ir, &[entry(&secret)]);
            let mock = map.mock_for(&secret).expect("secret must be redacted");
            crate::mock::assert_no_c5_substring(mock, &secret);
        }

        /// SEC-2: 任意触发 RedactError 的场景, error 的 Debug 输出 (`{:?}`) 不含 secret 明文.
        ///
        /// 契约 (docs/design/contracts.md §7 SEC-2): RedactError struct 类型系统级保证
        /// 只携带 `secret_id` + `reason` (无 value 字段). 本 property 是防御性第二道闸 —
        /// 即便未来有人误加 value 字段或 debug 实现泄露, property 也会 fail.
        ///
        /// 触发路径: 手动构造 MockCollision (C4 单射性违反的防御性分支). 既有
        /// redaction_map_insert_collision_returns_err_without_leaking_secret 是固定输入
        /// example 测试, 不构成 property.
        ///
        /// 字符集 [A-Z]{4,12}: 纯 ASCII 大写字母, 不含 JSON/Debug 转义字符,
        /// 避免 `contains(secret)` 因 escape 序列假阴性.
        #[test]
        fn prop_redact_error_debug_no_secret_leak(
            secret_a in "[A-Z]{4,12}",
            secret_b in "[A-Z]{4,12}"
        ) {
            prop_assume!(secret_a != secret_b, "需要两个不同 secret 才能触发 collision");
            // 手动构造 C4 单射性违反: 同一 mock 映射到两个不同 real.
            // secret_id 用占位 "id-a" / "id-b" (与生产路径语义一致: 由调用方传入).
            let mut map = RedactionMap::default();
            map.insert(secret_a.clone(), "mock-x".into(), "id-a")
                .expect("首次插入应成功");
            // 第二次插入同一 mock + 不同 real → MockCollision.
            let err = map
                .insert(secret_b.clone(), "mock-x".into(), "id-b")
                .expect_err("collision must return Err (not panic)");
            prop_assert_eq!(err.reason, RedactReason::MockCollision);
            let debug = format!("{:?}", err);
            // 核心: error debug 不得包含任一 secret 的明文.
            prop_assert!(
                !debug.contains(secret_a.as_str()) && !debug.contains(secret_b.as_str()),
                "SEC-2 violation: RedactError Debug leaks secret. debug={}",
                debug
            );
        }

        // ─── 响应侧 RED-6/7 property (C6/C7 响应半边) ───────────────────────
        //
        // 契约 (docs/design/contracts.md §2 RED-6/7): redact 在请求侧, restore 在响应侧.
        // 此前 proptest 只覆盖请求侧 round-trip, 响应侧仅 1 个固定样例
        // (`restore_ir_response_swaps_mock_back_to_real`). 以下 property 补齐响应侧
        // 的可逆性 / 不泄漏 / 工具调用 input / C4 单射性等覆盖盲区.

        /// 守卫 RED-6 响应半边: IrResponse 中含 mock 的 Text, 经 restore_ir_response 后
        /// 必须等价于"含 real secret 的原始 response". 这里直接断言叶子文本相等
        /// (响应侧 round-trip 不经过 reader/writer 重序列化, 无需 normalize_json).
        #[test]
        fn prop_response_round_trip_identity(
            body_prefix in "[a-z0-9 ,.!?'\"\n]{0,80}",
            secret in "[A-Z]{4,12}",
            body_suffix in "[a-z0-9 ,.!?'\"\n]{0,80}",
            tail in "[a-z0-9 ,.!?'\"\n]{0,30}",
        ) {
            let (map, pairs) = redact_secrets_for_response(&[entry(&secret)]);
            prop_assert!(!pairs.is_empty(), "secret 必须被 redact 映射");
            let (real, mock) = &pairs[0];
            // 构造"上游回响": response 文本含 mock (模拟 LLM 看到 redacted request 后原样回传).
            let redacted_text = format!("{body_prefix}{mock}{body_suffix}");
            let mut resp = mock_response_with_text(&format!("{redacted_text}{tail}"));
            let expected = format!("{body_prefix}{real}{body_suffix}{tail}");
            restore_ir_response(&mut resp, &map);
            // 比对唯一 Text 叶子.
            let restored_text = match &resp.content[0] {
                IrBlock::Text { text, .. } => text.clone(),
                _ => panic!("expected Text"),
            };
            prop_assert_eq!(restored_text, expected);
        }

        /// 守卫 RED-6 响应半边 (round-trip 完整性): restore 后的 IrResponse 任何字符串叶子
        /// 不应残留 mock (restore 把 mock 全部替换为 real, 这是 round-trip identity 的必要条件).
        /// 与 C5 (mock 不含 real 子串, request 侧 redact 时的不变量) 无关 — 本 property
        /// 验证的是 restore 行为本身, 而非 mock 生成质量.
        #[test]
        fn prop_response_no_mock_residual_after_restore(
            secret in "[A-Za-z0-9]{4,32}",
            filler in "[a-z0-9 ]{0,60}",
        ) {
            let (map, pairs) = redact_secrets_for_response(&[entry(&secret)]);
            prop_assert!(!pairs.is_empty(), "secret 必须被 redact 映射");
            let (_real, mock) = &pairs[0];
            let redacted_text = format!("{filler} {mock} {filler}");
            let mut resp = mock_response_with_text(&redacted_text);
            restore_ir_response(&mut resp, &map);
            // restore 后, 任何叶子不应再含 mock (mock 已全部被替换为 real).
            let leaves = collect_response_str_leaves(&resp);
            for leaf in &leaves {
                prop_assert!(
                    !leaf.contains(mock.as_str()),
                    "restore 后仍残留 mock='{}' 在叶子 '{}'",
                    mock, leaf
                );
            }
        }

        /// 守卫 RED-6 多 secret 响应半边: 多个 secret 同时出现时, response 的 round-trip
        /// 仍为 identity (多 mock 互不干扰, restore 全部命中).
        #[test]
        fn prop_response_multi_secret_round_trip(
            n in 1usize..=5,
            prefix in "[a-z]{0,20}",
            suffix in "[a-z]{0,20}",
        ) {
            let secrets: Vec<SecretEntry> = (0..n).map(|i| entry(&format!("SECRET_{:03}", i))).collect();
            let (map, pairs) = redact_secrets_for_response(&secrets);
            prop_assert_eq!(pairs.len(), n, "全部 secret 应被映射");
            // 构造含所有 mock 的响应文本 (用分隔符确保 mock 不互相粘连导致 replace 歧义).
            let mocks_joined = pairs
                .iter()
                .map(|(_, m)| m.as_str())
                .collect::<Vec<_>>()
                .join(" /// ");
            let redacted_text = format!("{prefix}{mocks_joined}{suffix}");
            let mut resp = mock_response_with_text(&redacted_text);
            let reals_joined = pairs
                .iter()
                .map(|(r, _)| r.as_str())
                .collect::<Vec<_>>()
                .join(" /// ");
            let expected = format!("{prefix}{reals_joined}{suffix}");
            restore_ir_response(&mut resp, &map);
            let restored_text = match &resp.content[0] {
                IrBlock::Text { text, .. } => text.clone(),
                _ => panic!("expected Text"),
            };
            prop_assert_eq!(restored_text, expected);
        }

        /// 守卫 RED-6 工具调用半边: ToolUse.input 的 JSON 字符串叶子含 mock 时,
        /// restore_ir_response 必须把 mock 还原为 real (AGENTS.md 强调的工具调用场景).
        /// 这是响应侧最关键的 property — LLM 调用工具时会把 redacted request 中的 mock
        /// 复制到 tool input, restore 必须正确还原, 否则本地工具拿不到真 secret.
        #[test]
        fn prop_response_tool_use_input_restored(
            secret in "[A-Z]{4,12}",
            tool_name in "[a-z_]{3,12}",
        ) {
            let (map, pairs) = redact_secrets_for_response(&[entry(&secret)]);
            prop_assert!(!pairs.is_empty(), "secret 必须被 redact 映射");
            let (real, mock) = &pairs[0];
            // 构造含 mock 的 ToolUse 响应 (模拟 LLM 把 mock 复制进 tool input).
            let mut resp = mock_response_with_tool_use("call_1", &tool_name, mock);
            restore_ir_response(&mut resp, &map);
            // 验证 ToolUse.input.token 已还原为 real.
            match &resp.content[0] {
                IrBlock::ToolUse { id, name, input, .. } => {
                    prop_assert_eq!(id, "call_1");
                    prop_assert_eq!(name, &tool_name);
                    let token = input
                        .get("token")
                        .and_then(|v| v.as_str())
                        .expect("input.token 应为 string");
                    prop_assert_eq!(token, real, "ToolUse.input.token 必须 restore 回 real");
                    prop_assert!(
                        !token.contains(mock.as_str()),
                        "restore 后 tool input 不应残留 mock"
                    );
                }
                _ => panic!("expected ToolUse"),
            }
        }

        /// 守卫 RED-4 (C4 单射) 响应半边: 含全部 mock 的响应 restore 后, 每个 mock 都被
        /// 还原为对应的 real (mock↔real 双射成立). 严格断言: 把 restored 文本按与构造时
        /// 相同的分隔符 split, 与预期 real 列表逐位 prop_assert_eq!, 避免弱 `contains` 检查
        /// 在 real 互为子串时的假阳性.
        #[test]
        fn prop_response_mock_never_in_real(
            n in 2usize..=6,
        ) {
            let secrets: Vec<SecretEntry> = (0..n).map(|i| entry(&format!("REAL_{:03}", i))).collect();
            let (map, pairs) = redact_secrets_for_response(&secrets);
            prop_assert_eq!(pairs.len(), n, "全部 secret 应被映射");
            let mocks: HashSet<&String> = pairs.iter().map(|(_, m)| m).collect();
            prop_assert_eq!(mocks.len(), n, "C4 单射违反: 不同 real 映射到相同 mock");
            // 构造含全部 mock 的响应, 用 " | " 分隔 (确保 mock 之间互不粘连).
            let sep = " | ";
            let mocks_text = pairs
                .iter()
                .map(|(_, m)| m.as_str())
                .collect::<Vec<_>>()
                .join(sep);
            let mut resp = mock_response_with_text(&mocks_text);
            restore_ir_response(&mut resp, &map);
            let restored = match &resp.content[0] {
                IrBlock::Text { text, .. } => text.clone(),
                _ => panic!("expected Text"),
            };
            // 严格双射断言: split restored, 与预期 real 列表逐位相等.
            // (弱 contains 检查在 real 互为子串时会假阳性, split 逐位比对才真正验证双射.)
            let expected_reals: Vec<&str> = pairs.iter().map(|(r, _)| r.as_str()).collect();
            let actual: Vec<&str> = restored.split(sep).collect();
            prop_assert_eq!(actual, expected_reals, "restore 后 real 顺序/内容与预期不符");
        }
    } // end proptest! block (C3/C4/C2/C5/SEC-2 + RED-6/7 response-side)

    /// 与 restore 中与平坦 mock 同守 round-trip identity — 形状维度不影响可逆性.
    #[test]
    fn pem_secret_structured_mock_round_trip() {
        let pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn\nNhAAAAAwEAAQAAAQEAtc0vLB3n6e5h8xNB7FJ7dX08ZD7kWrvFarcOeSNBjSM=\n-----END OPENSSH PRIVATE KEY-----";
        let e = pem_entry(pem);
        // mock 是结构化假 PEM (等长 + 边界行复用), 而非平坦乱码.
        let seed = init_seed(std::slice::from_ref(&e));
        let mock = crate::mock::gen_candidate(&e.value, &e.mock_strategy, seed, 0);
        assert_eq!(mock.chars().count(), pem.chars().count());
        assert!(mock.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        // round-trip: redact 整块替换 + restore 还原.
        let body = format!("deploy key:\n{pem}\n(end)");
        let mut ir = sample_ir_with_text(&body);
        let (map, _) = redact_ir(&mut ir, &[e]);
        let redacted_text = match &ir.messages[0].content[0] {
            IrBlock::Text { text, .. } => text.clone(),
            _ => panic!("expected Text"),
        };
        assert!(redacted_text.contains(&mock));
        assert!(!redacted_text.contains(pem));
        let mut restored = redacted_text;
        for (m, real) in &map.mock_to_real {
            restored = restored.replace(m, real);
        }
        assert_eq!(restored, body);
    }

    // ─── SEC-3: tracing log 不输出 secret 明文 ──────────────────────────
    //
    // 契约 (docs/design/contracts.md §7 SEC-3): 任何 tracing log 消息不得包含
    // secret 明文. redact_ir 在探测耗尽 (gen_mock_for_ir 返回 Err) 时降级跳过该
    // secret 并 `warn!(secret_id, reason, ...)`. 该 warn 的字段只用 secret_id +
    // reason, 永不内联 secret value. 本 property 触发该 warn 路径, 捕获 tracing
    // 输出, 断言不含 secret value.
    //
    // 捕获方式: 用 tracing::dispatcher::with_default 安装一个线程局部的 fmt
    // subscriber, 其 MakeWriter 写入 Mutex<Vec<u8>> sink. 不引入新 dev-dependency
    // (tracing + tracing-subscriber 已在 Cargo.toml).

    /// 可观察的 MakeWriter: 把所有 tracing 事件 fmt 输出收集到共享的 Mutex<Vec<u8>>.
    ///
    /// 设计: 用 Arc<Mutex<Vec<u8>>> 作为 sink, MakeWriter clone Arc 后返回 Writer
    /// (持有 Arc 的 clone + 写入 sink). fmt layer 会对每个事件调用 make_writer.
    struct CapturingMakeWriter {
        sink: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturingMakeWriter {
        type Writer = CapturingWriter;
        fn make_writer(&'a self) -> Self::Writer {
            CapturingWriter {
                sink: self.sink.clone(),
            }
        }
    }

    struct CapturingWriter {
        sink: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
    }

    impl std::io::Write for CapturingWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.sink.lock().expect("sink poisoned").write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// 触发探测耗尽路径 (redact_ir 发出 warn), 捕获 tracing 输出.
    ///
    /// 弱配置 (Auto + digits-only + length_range=(1,1)) 仅产生 10 个候选 ("0".."9"),
    /// 当 IR 已含全部 10 个候选时 gen_mock_for_ir 必然耗尽 → warn! 路径.
    ///
    /// **时间戳关闭 (SEC-3 测试正确性根基)**: 默认 fmt subscriber 会在每行注入 RFC3339
    /// 时间戳 (含 6 位微秒数字 run, 如 `...373719Z`). 这与纯数字 secret 生成器
    /// `[0-9]{6,24}` 冲突 — 当 6 位 secret 恰好等于当前微秒值时, `log.contains(secret)`
    /// 假阳性 fail. 用 `.with_timer(())` 关闭时间戳注入, 使捕获的 log 不含任何数字 run,
    /// 让本测试只断言我们控制的字段 (secret_id / reason) 而非 wall-clock 噪声.
    fn captured_log_with_exhausted_secret(secret: &str) -> String {
        let weak_entry = exhausted_secret_entry(secret);

        // IR 含全部 10 个数字候选 → gen_mock_for_ir 必然耗尽.
        let ir_text = format!("{EXHAUSTING_IR_TEXT_TEMPLATE}{secret}");
        let mut ir = sample_ir_with_text(&ir_text);

        // 共享 sink: subscriber 写入, 测试读取.
        let sink: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

        // with_default 设置线程局部 dispatcher, 闭包内的 redact_ir 发出的 warn 被
        // 我们的 capturing subscriber 捕获 (与全局 subscriber 隔离, 不污染其他测试).
        // with_timer(()) 关闭默认时间戳 (见函数级注释).
        tracing::dispatcher::with_default(
            &tracing::dispatcher::Dispatch::new(
                tracing_subscriber::fmt()
                    .with_env_filter(tracing_subscriber::EnvFilter::new("warn"))
                    .with_writer(CapturingMakeWriter { sink: sink.clone() })
                    .with_timer(())
                    .with_ansi(false)
                    .finish(),
            ),
            || {
                let _ = redact_ir(&mut ir, std::slice::from_ref(&weak_entry));
            },
        );
        let buf = sink.lock().expect("sink poisoned").clone();
        String::from_utf8(buf).expect("captured tracing output must be valid UTF-8")
    }

    proptest! {
        /// SEC-3: 探测耗尽路径触发的 tracing warn 输出不含 secret value.
        ///
        /// 字符集 `[a-zA-Z0-9_\-]{6,40}`: 覆盖真实 secret 形态 (sk-abc / ghp_xxx /
        /// 混合大小写). 时间戳已由 `captured_log_with_exhausted_secret` 内的
        /// `.with_timer(())` 关闭, 故 log 中无 wall-clock 数字 run; warn 消息字段
        /// (secret_id "weak-secret" + reason + 固定句式) 不含随机长字符串,
        /// 英文单词子串假阳性概率可忽略. 若引入会内联随机值的 warn 字段, 需重评估.
        #[test]
        fn prop_log_messages_no_secret(secret in "[a-zA-Z0-9_\\-]{6,40}") {
            let log = captured_log_with_exhausted_secret(&secret);
            // sanity: warn 必须实际触发 (log 非空), 否则本 property 退化为空洞断言.
            // 探测耗尽路径已由 ir_text 含全部 10 个数字候选保证触发, log 应含 warn 行.
            prop_assert!(
                !log.is_empty(),
                "sanity: warn must fire (probing exhausted path); empty log means path not hit. \
                 this would make the SEC-3 property vacuously true."
            );
            // 核心: 即便 warn 触发 (log 非空), 也不得包含 secret 明文.
            // warn 字段只有 secret_id ("weak-secret") + reason, 永不内联 value.
            prop_assert!(
                !log.contains(secret.as_str()),
                "SEC-3 violation: tracing log leaks secret. log={}",
                log
            );
        }
    }

    // ─── C8/RED-8 property: JSON 叶子级兜底 restore (任意 JSON 树 + 嵌入 mock) ────

    /// 任意 JSON 树生成器 (RED-8 覆盖度契约, §0.3): 字符串叶子限制在字母 'a'
    /// 字母表 — mock (`MOCKq7ZLEAF`) 不可能随机出现, 保证 "无残留" 断言对随机树
    /// 严格成立 (不靠概率). 树含 string/bool/number/null 叶子 + 嵌套 array/object.
    fn arb_json_tree() -> impl Strategy<Value = serde_json::Value> {
        let leaf = prop_oneof![
            6 => "a{0,8}".prop_map(serde_json::Value::String),
            1 => any::<bool>().prop_map(serde_json::Value::Bool),
            1 => any::<i64>().prop_map(serde_json::Value::from),
            1 => Just(serde_json::Value::Null),
        ];
        leaf.prop_recursive(3, 32, 4, |inner| {
            use proptest::collection::vec as vec_strategy;
            prop_oneof![
                vec_strategy(inner.clone(), 0..4).prop_map(serde_json::Value::Array),
                vec_strategy(("a{0,5}", inner.clone()), 0..4)
                    .prop_map(|kvs| { serde_json::Value::Object(kvs.into_iter().collect()) }),
            ]
        })
    }

    /// 在第一字符串**值**叶子 (确定性 DFS 序: array 按序 / object 按 map 迭代序,
    /// 与 `StringLeafOps for Value` 的遍历同构) 上套用 f. 无字符串叶子 → false.
    fn map_first_string_leaf(v: &mut serde_json::Value, f: &impl Fn(String) -> String) -> bool {
        match v {
            serde_json::Value::String(s) => {
                *s = f(std::mem::take(s));
                true
            }
            serde_json::Value::Array(arr) => arr.iter_mut().any(|e| map_first_string_leaf(e, f)),
            serde_json::Value::Object(obj) => obj.values_mut().any(|e| map_first_string_leaf(e, f)),
            _ => false,
        }
    }

    /// 按同一 DFS 序收集全部字符串值叶子 (供嵌入位置与还原结果的逐叶子比对).
    fn collect_str_leaves(v: &serde_json::Value) -> Vec<String> {
        let mut out = Vec::new();
        v.for_each_str_leaf(&mut |s| out.push(s.to_string()));
        out
    }

    proptest! {
        /// RED-8: 任意 JSON 树的任一字符串值叶子嵌入 mock → 兜底 restore 后:
        /// (i) 输出可 parse 为合法 JSON; (ii) 叶子列表 == [嵌入位置的预期串] ++
        /// [其余原叶子] — 同时锁定 "对应位置含 real"、"无 mock 残留"、"其他叶子
        /// 不变" 三个维度. 未嵌入时 (含无字符串叶子的树) → None (byte-exact 保持).
        /// real 含 `"`/反斜杠/中文 (需转义字符), 差异化价值场景常驻.
        #[test]
        fn prop_json_leaf_fallback_restores_mock(v in arb_json_tree()) {
            let real = "他说\"hi\"\\tok";
            let mock = "MOCKq7ZLEAF";
            let map = map_with(real, mock);

            // 无 mock 命中 → None (未命中的 body 不被重序列化).
            let orig_bytes = serde_json::to_vec(&v).unwrap();
            prop_assert!(restore_json_leaves_fallback(&orig_bytes, &map).is_none());

            let orig_leaves = collect_str_leaves(&v);
            let mut embedded = v.clone();
            if map_first_string_leaf(&mut embedded, &|_| format!("pre-{mock}-post")) {
                let emb_bytes = serde_json::to_vec(&embedded).unwrap();
                let out = restore_json_leaves_fallback(&emb_bytes, &map)
                    .expect("embedded mock must be restored");
                let restored: serde_json::Value = serde_json::from_slice(&out)
                    .expect("fallback output must be valid JSON");
                let mut expected_leaves = orig_leaves;
                expected_leaves[0] = format!("pre-{real}-post");
                prop_assert_eq!(collect_str_leaves(&restored), expected_leaves);
            }
            // else: 树无字符串叶子, 上方 None 断言已覆盖该分支.
        }
    }
}

// ─── count_hit_locations (USAGE-7 位置统计) ────────────────────────────────

#[cfg(test)]
mod hit_location_tests {
    use super::*;
    use crate::codec::ir::{IrBlock, IrMessage, IrRole, IrTool};

    fn msg(role: IrRole, text: &str, user_text: bool) -> IrMessage {
        IrMessage {
            role,
            content: vec![IrBlock::Text {
                text: text.to_string(),
                extra: Default::default(),
            }],
            contains_user_text: user_text,
            ..Default::default()
        }
    }

    #[test]
    fn hit_locations_classifies_system_tools_user_history_other() {
        let needle = "sk-secret";
        let ir = IrRequest {
            system: vec![IrBlock::Text {
                text: format!("preamble {needle} here"),
                extra: Default::default(),
            }],
            messages: vec![
                msg(IrRole::User, &format!("user pasted {needle}"), true),
                msg(
                    IrRole::Assistant,
                    &format!("assistant echoed {needle} {needle}"),
                    false,
                ),
                msg(IrRole::User, "tool result echoes sk-secret", false),
            ],
            tools: vec![IrTool::Function {
                name: format!("tool_{needle}"),
                description: None,
                input_schema: serde_json::Value::Null,
                extra: Default::default(),
            }],
            stop: vec![format!("stop-{needle}")],
            ..Default::default()
        };
        let h = count_hit_locations(&ir, needle);
        assert_eq!(h.system, 1);
        assert_eq!(h.tools, 1);
        assert_eq!(h.user, 1);
        // assistant 2 次 + tool_result 借 user 角色承载 1 次 (contains_user_text=false → history).
        assert_eq!(h.history, 3);
        assert_eq!(h.other, 1, "stop 序列入 other");
        assert_eq!(h.non_zero().count(), 5);
    }

    #[test]
    fn hit_locations_matches_actual_replacement_total() {
        // 一致性: map.hits 的分类总和 == replace 前的 needle 总出现数
        // (统计与替换遍历覆盖同一叶子集, StringLeafOps 单一实现保证).
        let needle = "sk-xyz";
        let mut ir = sample_ir_with_text(&format!("a {needle} b {needle} c"));
        let (map, _) = redact_ir(&mut ir, &[secret_entry("sid", needle)]);
        let total: u64 = map
            .hits
            .values()
            .map(|h| h.system + h.tools + h.user + h.history + h.other)
            .sum();
        assert_eq!(total, 2, "两处命中都计入位置统计");
        // sample_ir_with_text 的 fixture 未设 contains_user_text (Default false)
        // → 该位置的命中归 history; user/history 的分类判定由上方显式 fixture 测试覆盖.
        assert!(map.hits.values().all(|h| h.history == 2));
    }

    // ─── #321: IrTool::Raw 的 redact 扫描面 (红线) ─────────────────────────

    /// Raw 条目 (hosted/custom 工具原文) 的字符串叶子必须纳入扫描与替换 —
    /// 保真透传不得开 redact 洞. wire 级验证: Responses reader → redact → writer.
    #[test]
    fn raw_tool_entry_secret_redacted_and_roundtripped() {
        use crate::codec::responses::{ResponsesReader, ResponsesWriter};
        use crate::codec::{Reader, Writer};

        let secret = "sk-tpl9-secret-key";
        let body = serde_json::json!({
            "model": "gpt-5.4",
            "input": [{"type": "message", "role": "user",
                       "content": [{"type": "input_text", "text": "hi"}]}],
            "tools": [
                {"type": "tool_search", "defer_loading": true,
                 "description": format!("token is {secret} here")},
                {"type": "web_search"},
                {"type": "function", "name": "f", "parameters": {"type": "object"}},
            ]
        });
        let mut ir = ResponsesReader
            .read_request(&body)
            .expect("合法 Responses wire");
        let (map, _seed) = redact_ir(&mut ir, &[secret_entry("sid", secret)]);
        // 命中归因 tools 桶 (工具定义位置), 恰好 1 次.
        let h = map.hits.values().next().unwrap();
        assert_eq!(h.tools, 1, "Raw 条目 description 内的 secret 归因 tools 桶");
        let mock = map.mock_for("sk-tpl9-secret-key").expect("已建立映射");
        let out = ResponsesWriter.write_request(&ir);
        let out_str = serde_json::to_string(&out).unwrap();
        assert!(
            !out_str.contains(secret),
            "红线: Raw 条目内的 secret 必须被替换 (redact 洞 = 泄漏)"
        );
        assert!(out_str.contains(mock), "mock 必须出现在 Raw 条目的原位置");
        // 其余条目逐字节保真: 去掉含 mock 的 description 值后 normalize 相等.
        let mut expect = body.clone();
        expect["tools"][0]["description"] = serde_json::json!(format!("token is {mock} here"));
        assert_eq!(
            crate::codec::normalize::normalize_json(&expect),
            crate::codec::normalize::normalize_json(&out),
            "#321: 除 secret→mock 外 wire 必须保真"
        );
    }

    /// Raw 条目命中同样计入 HitLocations.tools (count_hit_locations 归因面).
    #[test]
    fn raw_tool_entry_hits_counted_in_tools_bucket() {
        let needle = "sk-raw-bucket";
        let mut ir = sample_ir_with_text("unrelated");
        ir.tools.push(IrTool::Raw {
            entry: serde_json::json!({
                "type": "tool_search",
                "description": format!("uses {needle}"),
            }),
        });
        let h = count_hit_locations(&ir, needle);
        assert_eq!(h.tools, 1);
        assert_eq!(h.history, 0);
    }

    fn secret_entry(id: &str, value: &str) -> crate::secrets::SecretEntry {
        let mut e = crate::secrets::SecretEntry {
            id: id.to_string(),
            name: None,
            category: crate::secrets::SecretCategory::ApiKey,
            value: value.to_string(),
            value_file: None,
            mock_strategy: crate::mock::MockStrategy::default(),
            strategy: crate::secrets::SecretStrategy::default(),
        };
        e.mock_strategy.resolve_against(&e.value, e.category, "");
        e
    }

    // ─── #363: IrBlock::Raw (content part 未知类型) 的 redact 扫描面 (红线) ───

    /// 未知 content part (audio 等) 必须保真透传且其字符串叶子纳入扫描与替换 —
    /// 修复前 reader 静默 drop 整个 part (FWD-1 违约). wire 级验证: reader →
    /// redact → writer 后除 real→mock 外逐字节保真 (normalize 相等).
    #[test]
    fn raw_content_part_secret_redacted_and_roundtripped_openai() {
        use crate::codec::openai::{OpenAiReader, OpenAiWriter};
        use crate::codec::{Reader, Writer};

        let secret = "sk-audio-secret-key";
        let body = serde_json::json!({
            "model": "gpt-4o",
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "transcribe this"},
                    {"type": "audio", "input_audio": {
                        "data": format!("b64-{secret}-payload"), "format": "wav"
                    }}
                ]
            }]
        });
        let mut ir = OpenAiReader.read_request(&body).expect("合法 OpenAI wire");
        let (map, _seed) = redact_ir(&mut ir, &[secret_entry("sid", secret)]);
        let mock = map.mock_for(secret).expect("audio part 内 secret 应被命中");
        let out = OpenAiWriter.write_request(&ir);
        let out_str = serde_json::to_string(&out).unwrap();
        assert!(
            !out_str.contains(secret),
            "红线: 未知 part 内的 secret 必须被替换 (redact 洞 = 泄漏)"
        );
        assert!(out_str.contains(mock), "mock 必须出现在未知 part 的原位置");
        // wire 级保真: 除 secret→mock 外 normalize 相等 — audio part 原样在 wire 上.
        let mut expect = body.clone();
        expect["messages"][0]["content"][1]["input_audio"]["data"] =
            serde_json::json!(format!("b64-{mock}-payload"));
        assert_eq!(
            crate::codec::normalize::normalize_json(&expect),
            crate::codec::normalize::normalize_json(&out),
            "#363: 除 secret→mock 外 wire 必须保真 (未知 part 不得被 drop)"
        );
    }

    /// Responses 协议同型红线 (#363): 未知 content part 类型保真透传 + redact 覆盖.
    #[test]
    fn raw_content_part_secret_redacted_and_roundtripped_responses() {
        use crate::codec::responses::{ResponsesReader, ResponsesWriter};
        use crate::codec::{Reader, Writer};

        let secret = "sk-input-file-key";
        let body = serde_json::json!({
            "model": "gpt-5.4",
            "input": [{
                "type": "message", "role": "user",
                "content": [
                    {"type": "input_text", "text": "summarize"},
                    {"type": "input_file", "file": {
                        "file_data": format!("data:text/plain;base64,{secret}")
                    }}
                ]
            }]
        });
        let mut ir = ResponsesReader
            .read_request(&body)
            .expect("合法 Responses wire");
        let (map, _) = redact_ir(&mut ir, &[secret_entry("sid", secret)]);
        let mock = map.mock_for(secret).expect("file part 内 secret 应被命中");
        let out = ResponsesWriter.write_request(&ir);
        let out_str = serde_json::to_string(&out).unwrap();
        assert!(
            !out_str.contains(secret),
            "红线: 未知 part 内 secret 必须被替换"
        );
        assert!(out_str.contains(mock), "mock 必须出现在未知 part 的原位置");
        let mut expect = body.clone();
        expect["input"][0]["content"][1]["file"]["file_data"] =
            serde_json::json!(format!("data:text/plain;base64,{mock}"));
        assert_eq!(
            crate::codec::normalize::normalize_json(&expect),
            crate::codec::normalize::normalize_json(&out),
            "#363: Responses 未知 part 不得被 drop"
        );
    }

    /// Anthropic 协议同型红线 (#363): 未知 content block 类型 (document 等) 保真
    /// 透传 + redact 覆盖.
    #[test]
    fn raw_content_part_secret_redacted_and_roundtripped_anthropic() {
        use crate::codec::anthropic::{AnthropicReader, AnthropicWriter};
        use crate::codec::{Reader, Writer};

        let secret = "sk-doc-secret-key";
        let body = serde_json::json!({
            "model": "claude-sonnet-5",
            "max_tokens": 64,
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "read this"},
                    {"type": "document", "source": {
                        "type": "url", "url": format!("https://example.com/{secret}.pdf")
                    }}
                ]
            }]
        });
        let mut ir = AnthropicReader
            .read_request(&body)
            .expect("合法 Anthropic wire");
        let (map, _) = redact_ir(&mut ir, &[secret_entry("sid", secret)]);
        let mock = map
            .mock_for(secret)
            .expect("document block 内 secret 应被命中");
        let out = AnthropicWriter.write_request(&ir);
        let out_str = serde_json::to_string(&out).unwrap();
        assert!(
            !out_str.contains(secret),
            "红线: 未知 block 内 secret 必须被替换"
        );
        assert!(out_str.contains(mock), "mock 必须出现在未知 block 的原位置");
        let mut expect = body.clone();
        expect["messages"][0]["content"][1]["source"]["url"] =
            serde_json::json!(format!("https://example.com/{mock}.pdf"));
        assert_eq!(
            crate::codec::normalize::normalize_json(&expect),
            crate::codec::normalize::normalize_json(&out),
            "#363: Anthropic 未知 block 不得被 drop"
        );
    }
}
