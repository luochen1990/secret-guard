//! Mock 策略: 为每个 secret 配置 redact 用的 mock 生成方式 (两维度正交).
//!
//! # 两维度
//!
//! 1. **初始值** ([`InitialValue`]): `Auto` (系统按 gen spec 生成) 或
//!    `Fixed { value }` (用户固定值; 冲突时加 `_1`/`_2`... 后缀 probing).
//! 2. **生成策略** ([`GenSpec`]): `prefix` + `charset` + `length_range`.
//!
//! # 确定性 (C3 前缀缓存友好性)
//!
//! 候选序列由 [`deterministic_seed`] 驱动 — 同一 `(real, strategy)` 总产生同一候选序列
//! (counter=0,1,2,...). 这是 C3 的根基: 多轮对话中同一 secret 的 mock 保持稳定,
//! 不破坏 LLM provider 的前缀缓存命中. 见 [`crate::redact`] 模块的 C3 契约.
//!
//! 候选序列稳定**不**意味着 "redact 总是产出同一个 mock". redact 时仍需满足 C2
//! (in-context uniqueness): 若候选 mock 已出现在当前请求 IR 中, 系统 probing 到序列的
//! 下一个候选 (counter 递增). 多数请求命中首项候选; 冲突时稳定跳到后续项, 后续项在多次
//! "首项冲突"的请求间也能共享前缀缓存.
//!
//! # 与 redact pipeline 的分工
//!
//! 本模块只负责 **候选生成** (给定策略 + seed + counter, 产出单个 mock 字符串).
//! C2 (不在 IR 中) 与 C4 (单射性) 的检查仍由 [`crate::redact::redact_ir`] 完成 —
//! 调用方按 probing 协议 (counter 递增) 消费本模块的候选, 直到找到合格的.
//!
//! # 向后兼容 + global_mock_prefix
//!
//! 未配置 `mock_strategy` 的旧 secret (`crate::secrets::SecretEntry`) 在 resolve 时
//! 自动得到 `MockStrategy::default_for` (Auto + infer 自 real 的 gen spec).
//! 行为尽可能接近原固定算法 (用 hash 生成等长 mock, charset 来自 real).
//!
//! `[redact] global_mock_prefix` (默认空串) 在 resolve 阶段注入到每个 secret 的
//! `gen_spec.prefix`, 让 Auto 模式生成的 mock 带统一可辨识前缀 (如 `"sgm_"`).
//! 空 prefix = mock 无前缀 (纯 hash body). 见 [`GenSpec::infer_default_for`].
//!
//! # category-aware 形状推断 (结构仿真)
//!
//! `SecretEntry.category` ([`SecretCategory`], 定义于本模块 — 它是 mock 生成器的
//! 选择参数) 参与 Auto 模式的 gen spec 推断, 决定 [`SecretShape`] (结构形状维度):
//!
//! - **PrivateKey (形状自证, 不 gate category)**: real 匹配 PEM 结构 (首行
//!   `-----BEGIN ...-----` / 末行 `-----END ...-----` / 中间全 b64 行) → 合成
//!   结构完整的假 PEM (复用 real 的公开边界行 + 等长随机 b64 body 行). 归类
//!   错误免疫: category 标错时 PEM 形状仍被识别.
//! - **Email (形状自证, 不 gate category, 同 PEM 先例)**: real 匹配 email 语法
//!   (见 `parse_email`) → `local@domain` 结构: domain 复用公开邮箱域白名单成员
//!   ([`EMAIL_DOMAINS`]), local 用名字池组合 (见 `gen_name_like`:
//!   [`FIRST_NAMES`]/[`LAST_NAMES`] + digit pad). gate: local 的 name-like 候选
//!   空间 ≥ [`MIN_CANDIDATE_SPACE_WARN`] — 短 local 物理空间不足时退化 Plain
//!   (仿真与空间不可兼得, 取空间). 存量归类为 other 的 email secret 直接受益.
//! - **Token + JWT 形状** (三段点分 b64url, 每段 ≥10 chars, 总长 ≥32) → 三段
//!   等长随机 b64url, 点分结构保留.
//! - **ApiKey + 公开前缀白名单** (sk-/ghp_/AKIA/AIza/glpat-/hf_/sg_/... 见
//!   [`PUBLIC_KEY_PREFIXES`], 最长命中, body ≥8 chars) → mock 保留公开前缀.
//! - **Phone (gate category)**: category == Phone 且 real 字符域合法 (⊆ digits
//!   与 `+ - ( ) . 空格` 分隔符, `+` 仅首位, digit ≥ 7 — 10^7 > 2^20 是空间
//!   物理边界, 不足退化 Plain) → 分隔符骨架保持 (见 `parse_phone`), digit 位
//!   随机.
//! - **Username (gate category)**: category == Username 且 name-like 候选空间
//!   达标 (real 长度 ≥ 7) → 名字池组合 + digit pad 到等长.
//! - 其余 (含 Password/Cookie/Other) → [`SecretShape::Plain`] 平坦串 (历史行为).
//!
//! **归类错误无害**: 所有增强都有形状 gate (或形状自证), category 标错最多退化
//! 为 Plain (与历史行为一致), 不产生错误行为. 标注与值形状的**矛盾** (PEM 但非
//! privatekey / email 形状但非 email 标注 / JWT 但非 token / 白名单前缀但非
//! apikey) 由 `MockStrategy::category_shape_mismatch` 在配置期 WARN (检测面与
//! 跳过条件见其 doc).
//!
//! **global_prefix 裁决**: `global_mock_prefix` 非空时恒推断 Plain — 用户显式
//! 配置辨识前缀 = 放弃结构仿真 (辨识度与仿真度互斥, 把矛盾交给配置).
//!
//! # C5: 不含 real_secret 子串 (实质确定性契约)
//!
//! C5 要求 mock 不含 real_secret 的**长**子串. 阈值 [`c5_threshold_len`] 随 real 长度 L
//! 自适应: `k(L) = max(4, ⌈L/3⌉)`. 设计依据 (信息论 + 业界 secret scanner 阈值):
//! - **短 secret (L ≤ 12)**: k=4. L=12 时信息比率 1/3, L=8 时 1/2, L<4 时 100%
//!   (此时退化为 [`MockStrategy::validate_against_real`] 的 `value == real` 检查).
//!   是 LLM reconstruct 与 secret scanner 阈值之上.
//! - **长 secret (L > 12)**: k=⌈L/3⌉, 单子串信息泄露率上界随 L 趋近 1/3 (因 div_ceil,
//!   实际峰值在 L=13 时约 36%, L mod 3=0 时恰为 1/3). 远低于 LLM reconstruct 所需的半数
//!   信息量, 也远低于 GitHub Secret Scanning / TruffleHog / gitleaks 最小匹配长度.
//! - 固定 k=4 对长 secret (real=23 base62) 在默认 proptest 下失败率 ≈ 4%; 固定 k=8 对短
//!   secret 几乎 trivially 成立但意义弱. k(L) 让阈值随 secret 长度走, 短强长弱, 总信息
//!   泄露率有上界.
//!
//! 即使有自适应阈值, 长 real + 高基数 charset 下单次 hash 生成仍有 ~1e-5 量级碰撞概率.
//! `gen_candidate` Auto 分支因此内置 **C5 内部重试链** (见 `C5_INTERNAL_RETRIES`):
//! 完全确定性地循环重 hash body 直到候选满足 C5. 重试上限 `C5_INTERNAL_RETRIES` = 10000
//! 是 **safety bound (仅防死循环)**, 非概率目标 — `(1e-5)^10000 = 1e-50000` 远超宇宙原子
//! 数 (~1e80), 因此 C5 在 Auto 模式下**实质等价于确定性契约**, 仅在理论上保留 best-effort
//! 兜底 (重试链耗尽时返回最后一次候选, 由上层 redact 的 C2/C4 probing 与下游 LLM provider
//! 兜底). 重试链不破坏 C3 (无副作用, 不消耗外部 counter).
//!
//! **公开格式子串豁免 (shape-aware, RED-5 精确化)**: [`SecretShape`] 的公开结构段
//! (PublicPrefixed 的白名单前缀 / Pem 的 BEGIN·END 边界行 / Email 的 `@domain`
//! 公开邮箱域段) 是 real 中**信息量为零的公开格式串** (业界约定, 非 secret 内容)
//! — mock 复用它们不泄露任何 secret 信息. C5 检查 (`c5_violated`) 在窗口比较前
//! 剥离 mock 的公开段, 随机部分照常做 ≥k 子串检查. 契约条文见 contracts.md RED-5.
//!
//! 本段是 C5 设计论据与概率数字的 **SSOT**, 其它位置 (如 [`c5_threshold_len`] 文档、
//! [`crate::redact`] 模块头部 C5 段) 只指针引用, 不重述.

use serde::{Deserialize, Serialize};

mod candidate;
mod shape;
mod spec;

#[cfg(test)]
mod testutil;

use self::candidate::contains_kchar_substring;
use self::shape::{find_public_prefix, parse_email, parse_jwt, parse_pem};

#[cfg(test)]
pub(crate) use self::candidate::assert_no_c5_substring;
pub use self::candidate::{c5_threshold_len, deterministic_seed, gen_candidate};
pub use self::shape::{
    EMAIL_DOMAINS, EMAIL_LOCAL_SEPS, FIRST_NAMES, LAST_NAMES, PUBLIC_KEY_PREFIXES, SecretCategory,
    SecretShape, USERNAME_SEPS,
};
pub use self::spec::{CandidateSpaceLint, Charset, GenSpec, MIN_CANDIDATE_SPACE_WARN};

// ─── InitialValue ──────────────────────────────────────────────────────────

/// 初始值模式 (维度一).
///
/// - `Auto`: 系统按 [`GenSpec`] 实时生成候选序列.
/// - `Fixed`: 用户固定值; 与 IR 冲突时按 `{value}_{n}` probing.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum InitialValue {
    /// 系统按 gen spec 生成.
    #[default]
    Auto,
    /// 用户固定值. 冲突时 probing 为 `{value}_1`, `{value}_2`, ...
    Fixed { value: String },
}

// ─── MockStrategy ──────────────────────────────────────────────────────────

/// Mock 策略: 两维度正交组合.
///
/// `PartialEq` / `Eq` / `Hash` 手写**只覆盖声明态** (`initial` + `gen_spec`) —
/// `gen_inferred` 是运行时标记, 参与 equality/seed 会让 "infer 前后" 的同一
/// 策略产生不同 seed (C3 违例) 或假性不等.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MockStrategy {
    /// 维度一: 初始值模式. 默认 `Auto`.
    #[serde(default)]
    pub initial: InitialValue,

    /// 维度二: 生成策略. `None` = 未配置 (resolve 时 infer); `Some` = 已定型
    /// (用户显式配置, 或 resolve 推断填充 — 区分见 `gen_inferred`).
    ///
    /// 仅 `initial = Auto` 时生效; `Fixed` 模式忽略此字段.
    ///
    /// 字段名 `gen_spec` 避免 `gen` (Rust 2024 保留关键字); serde rename 保 toml/json
    /// wire 兼容 (用户配置仍写 `gen = ...`).
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "gen")]
    pub gen_spec: Option<GenSpec>,

    /// 运行时标记: `gen_spec` 是否由 [`MockStrategy::resolve_against`] 推断填充
    /// (非用户显式配置). serde 形态: **只写不读** (`skip_deserializing` + false 时
    /// 省略) — `true` 时序列化进 GET DTO (EffectiveSecret/SecretMasked), WebUI
    /// 编辑器的脏检查以此区分 "gen 是 infer 结果 → 回传省略 gen 让后端 fresh
    /// infer" 与 "用户显式 → 原样回传防丢" (#319); 永不反序列化 ⇒ 经 wire
    /// (static/state toml / WebUI 请求) 进入的 `gen_spec` 恒为用户显式, 该
    /// 不变量不可被客户端伪造. 持久化层 (`DynamicTable::persist_dynamic` 经
    /// [`crate::config::DynamicEntry::strip_runtime_state`]) 依此把 infer 的
    /// gen_spec (连同标记) 从 state.toml 剥离 — 落盘只含用户声明, 每次加载
    /// fresh infer (避免 stale spec 固化, 也避免 "gen_spec 存在" 被误读为
    /// 用户显式配置).
    ///
    /// 不参与 `PartialEq` / `Eq` / `Hash` (见 struct 级手写 impl 说明).
    #[serde(skip_deserializing, skip_serializing_if = "std::ops::Not::not")]
    pub gen_inferred: bool,
}

impl PartialEq for MockStrategy {
    fn eq(&self, other: &Self) -> bool {
        self.initial == other.initial && self.gen_spec == other.gen_spec
    }
}

impl Eq for MockStrategy {}

impl std::hash::Hash for MockStrategy {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.initial.hash(state);
        self.gen_spec.hash(state);
    }
}

/// category 标注与值形状的矛盾 (配置期 WARN 的检测结果, 纯数据; 语义与检测面
/// 见 [`MockStrategy::category_shape_mismatch`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CategoryShapeMismatch {
    /// 值是 PEM 但标注非 privatekey — 行为已按 PEM 结构化 (不受标注影响),
    /// 提醒改标注保持所见 (WebUI category) 与所为 (mock 形状) 一致.
    PemButNotPrivatekey,
    /// 值是 email 形状但标注非 email — 行为已按 Email 结构化 (email 检测不
    /// gate category, 形状自证; local 空间达标时), 标注是纯语义债, 提醒改标注
    /// 保持所见与所为一致 (同 PEM 先例 — 空间不足时行为仍 Plain, 改标注不改变
    /// 行为, cosmetic).
    EmailButNotEmailCategory,
    /// 值是 JWT 形状但标注非 token — 退化 plain, 改标 token 可启用结构化 mock.
    JwtButNotToken,
    /// 值命中公开前缀白名单但标注非 apikey — 退化 plain, 改标 apikey 可启用
    /// 前缀保留.
    PublicPrefixButNotApiKey,
}

impl CategoryShapeMismatch {
    /// 检测到的形状名 (WARN 结构化字段用, 非 secret 内容).
    pub fn detected(&self) -> &'static str {
        match self {
            Self::PemButNotPrivatekey => "pem",
            Self::EmailButNotEmailCategory => "email",
            Self::JwtButNotToken => "jwt",
            Self::PublicPrefixButNotApiKey => "public_prefix",
        }
    }

    /// 建议标注 (WARN 行动建议用).
    pub fn suggested_category(&self) -> SecretCategory {
        match self {
            Self::PemButNotPrivatekey => SecretCategory::PrivateKey,
            Self::EmailButNotEmailCategory => SecretCategory::Email,
            Self::JwtButNotToken => SecretCategory::Token,
            Self::PublicPrefixButNotApiKey => SecretCategory::ApiKey,
        }
    }
}

impl MockStrategy {
    /// 在 resolve 拿到 real value 后调用:
    /// 若 `gen=None` 且 `initial=Auto`, 用 real + category + `global_prefix` infer
    /// 默认 gen spec (category-aware shape, 见 [`GenSpec::infer_default_for`]).
    /// Fixed 模式不需要 gen, 保持 None.
    ///
    /// `global_prefix` 来自 `[redact] global_mock_prefix` (默认空串), 透传给
    /// [`GenSpec::infer_default_for`] 作为 infer 出的 gen_spec.prefix.
    pub fn resolve_against(&mut self, real: &str, category: SecretCategory, global_prefix: &str) {
        if self.gen_spec.is_none() && matches!(self.initial, InitialValue::Auto) {
            self.gen_spec = Some(GenSpec::infer_default_for(real, category, global_prefix));
            self.gen_inferred = true;
        }
    }

    /// category 标注与值形状的矛盾检测 (配置期 WARN 的纯数据源, 与
    /// [`MockStrategy::lint_candidate_space`] 同型: 纯函数不直接打日志, 由调用方
    /// WARN — 便于单元测试). 严禁携带 secret value / mock 明文 (SEC 红线).
    ///
    /// # 检测面 (只报"矛盾", 不报"常态")
    ///
    /// - `PemButNotPrivatekey`: 值是 PEM 但标注非 privatekey — **行为已按 PEM
    ///   结构化** (PEM 检测不 gate category, 形状自证), 标注是纯语义债, 提醒改
    ///   标注保持 WebUI 所见与实际行为一致.
    /// - `EmailButNotEmailCategory`: 值是 email 形状 (语法级 `parse_email`, 不
    ///   预判空间 gate) 但标注非 email — 行为已按 Email 结构化 (email 检测同样
    ///   不 gate category), 标注是纯语义债 (同 PEM; local 空间不足时行为仍
    ///   Plain, 改标注不改变行为).
    /// - `JwtButNotToken` / `PublicPrefixButNotApiKey`: 值的形状需要标注佐证才
    ///   能启用结构化 mock (JWT/公开前缀 gate category), 标注不符 → **静默退化
    ///   plain, 丢失仿真增强** — 提醒改标注可启用 (暴露映射表/手工标注错误).
    ///
    /// 反向不检测 (设计内常态, warn 即噪音): 标注 token/privatekey/apikey 但值
    /// 无对应形状 (大量 token 是随机串 / WireGuard 私钥是单行 base64 / 绝大多数
    /// api key 无已知前缀), 平坦串即正确行为.
    ///
    /// # 跳过条件 (用户已接管, 矛盾无行动价值)
    ///
    /// - `initial = Fixed` 或用户显式配置了 `gen_spec` (含 shape; 判据 =
    ///   `gen_spec.is_some() && !gen_inferred` — infer 填充不算接管): mock 形态
    ///   由用户配置决定, 标注不参与行为.
    /// - `global_prefix` 非空: 用户显式选辨识度 = 放弃全部结构仿真 (恒推断
    ///   plain), "改标注可启用"不成立.
    ///
    /// # 调用时机
    ///
    /// 推荐在 [`MockStrategy::resolve_against`] **之前**调用 (如
    /// `crate::secrets::SecretEntry::validate_and_resolve` 第四步): 此时
    /// `gen_spec.is_some()` ⟺ 用户显式配置. `gen_inferred` 标记使其在之后
    /// (含同一 entry 重复 validate_and_resolve 的场景) 调用仍精确. real 须已
    /// resolve (value_file 已读入).
    pub fn category_shape_mismatch(
        &self,
        real: &str,
        category: SecretCategory,
        global_prefix: &str,
    ) -> Option<CategoryShapeMismatch> {
        if !matches!(self.initial, InitialValue::Auto)
            || (self.gen_spec.is_some() && !self.gen_inferred)
        {
            return None;
        }
        if !global_prefix.is_empty() {
            return None;
        }
        if parse_pem(real).is_some() && category != SecretCategory::PrivateKey {
            return Some(CategoryShapeMismatch::PemButNotPrivatekey);
        }
        if parse_email(real).is_some() && category != SecretCategory::Email {
            return Some(CategoryShapeMismatch::EmailButNotEmailCategory);
        }
        if category != SecretCategory::Token && parse_jwt(real).is_some() {
            return Some(CategoryShapeMismatch::JwtButNotToken);
        }
        if category != SecretCategory::ApiKey && find_public_prefix(real).is_some() {
            return Some(CategoryShapeMismatch::PublicPrefixButNotApiKey);
        }
        None
    }

    /// 基础校验 (不依赖 real value). 在 `crate::secrets::SecretEntry::validate` 中调用.
    pub fn validate(&self) -> Result<(), String> {
        match &self.initial {
            InitialValue::Fixed { value } => {
                if value.is_empty() {
                    return Err("fixed mock value must not be empty".into());
                }
            }
            InitialValue::Auto => {
                // gen=None 时由 resolve_against 填充, 这里不校验 (兼容 value_file 模式).
                if let Some(gen_spec) = &self.gen_spec {
                    gen_spec.validate()?;
                }
            }
        }
        Ok(())
    }

    /// resolve 后的完整校验 (含 real value 依赖的检查).
    /// 在 [`crate::secrets::SecretEntry::validate_and_resolve`] 的第四步调用.
    pub fn validate_against_real(&self, real: &str) -> Result<(), String> {
        self.validate()?;
        // C5 阈值与 real 长度相关 (信息比率 ≤ ~36%): 见模块头部 "C5" 段落.
        let k = c5_threshold_len(real);
        if let InitialValue::Fixed { value } = &self.initial {
            if value == real {
                return Err("fixed mock value must not equal real secret".into());
            }
            // C5 best-effort: Fixed 值不应含 real 的 ≥k 字符连续子串.
            // 用 char-level windows (而非 byte-level) 以正确处理 multibyte UTF-8 secret
            // (byte windows 在多字节字符上会跨 char boundary, from_utf8 失败导致漏检).
            if contains_kchar_substring(value, real, k) {
                return Err(format!(
                    "fixed mock value contains a ≥{k} char substring of the real secret"
                ));
            }
        }
        // Auto 模式: 若用户设置了 gen.prefix, 校验 prefix 不含 real 的 ≥k 字符子串
        // (否则 mock 开头部分会暴露 real 子串, 违反 C5). prefix == real 的场景也被覆盖
        // (real 是自身的 ≥k 字符子串的前提, contains_kchar_substring 会返回 true).
        if let Some(gen_spec) = &self.gen_spec
            && !gen_spec.prefix.is_empty()
            && contains_kchar_substring(&gen_spec.prefix, real, k)
        {
            return Err(format!(
                "gen prefix contains a ≥{k} char substring of the real secret (C5 violation)"
            ));
        }
        Ok(())
    }
}

impl MockStrategy {
    /// 配置期 lint: gen spec 的候选空间 < [`MIN_CANDIDATE_SPACE_WARN`] 时返回
    /// `Some` (弱配置信号). **纯函数不直接打日志/返回错误**, 由调用方处理 —
    /// 生产消费方是 `crate::secrets::SecretEntry::validate_and_resolve`: redact 策略下
    /// 把命中转为 **fail-fast Err** (#383 方案 D, 2026-10-21 自 WARN 升级), 本函数
    /// 是 Err message 的信息来源 (候选空间数字等).
    ///
    /// # 语义边界 (Auto widen 后)
    ///
    /// Auto 推断路径经 [`GenSpec::infer_default_for`] 的 widen 兜底, resolve 后
    /// 空间恒 ≥ 阈值 (极短 real 的物理边界除外) — Auto 场景实际不再触发本 lint;
    /// lint 的有效对象是**用户手动配置**的 gen_spec (`lint_explicit_weak_spec_is_some`).
    /// 极短 real (n ≤ 3) 的 Auto 形态在 validate_and_resolve 被 redact 策略的
    /// 独立短值 gate **更早拒绝** (引导换策略, 而非误导性的 "widen" 建议);
    /// 本函数对其 resolved spec 仍返回 Some (纯函数边界语义, 由
    /// `lint_auto_degenerate_real_widened_not_linted` 尾部钉住).
    ///
    /// # 调用前提 (无重复 resolve 副作用)
    ///
    /// 必须在 [`MockStrategy::resolve_against`] **之后**调用 (如
    /// `crate::secrets::SecretEntry::validate_and_resolve` 的第四步后): Auto 模式
    /// 此时 `gen_spec` 已是 `Some` (用户显式设置或 infer 填充), 直接读取即可,
    /// 本函数不做任何 resolve / 变异. 以下形态返回 `None` (无法 lint, 不误报):
    /// - `gen_spec = None` (Auto 未 resolve, 或 Fixed 模式): 前者空间未知,
    ///   后者的 probing 候选是 `{value}_{counter}` (counter 无上界), 不受 gen spec 限制.
    pub fn lint_candidate_space(&self) -> Option<CandidateSpaceLint> {
        let gen_spec = self.gen_spec.as_ref()?;
        let space = gen_spec.candidate_space();
        (space < MIN_CANDIDATE_SPACE_WARN).then(|| CandidateSpaceLint {
            space,
            charset_size: gen_spec.charset.enabled_chars().len(),
            body_length_range: gen_spec.body_length_range(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::testutil::{TEST_JWT, TEST_PEM, charset_of, resolved};

    // ─── 候选空间 lint (lint_candidate_space) ──────────────────────────────

    #[test]
    fn lint_explicit_weak_spec_is_some() {
        // 显式弱配置: charset 2 × len 4 = 16 << 2^20.
        let s = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: "".into(),
                charset: charset_of("ab"),
                length_range: (4, 4),
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        };
        let lint = s.lint_candidate_space().expect("weak spec should lint");
        assert_eq!(lint.space, 16);
        assert_eq!(lint.charset_size, 2);
        assert_eq!(lint.body_length_range, (4, 4));
    }

    #[test]
    fn lint_strong_spec_is_none() {
        // 强配置: charset 62 (alnum+_) × len 12 → 62^12 远超 2^20.
        let s = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: "".into(),
                charset: Charset {
                    digits: true,
                    lowercase: true,
                    uppercase: true,
                    underscore: true,
                    ..Default::default()
                },
                length_range: (12, 12),
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        };
        assert!(s.lint_candidate_space().is_none());
    }

    #[test]
    fn lint_auto_degenerate_real_widened_not_linted() {
        // Auto + 退化 real (widen 后语义): n ≥ 4 的退化 real resolve 后恒不可 lint
        // (widen 兜底; 机制见 GenSpec::infer_default_for, lint 有效范围见
        // lint_candidate_space 语义边界段). n ≤ 3 物理边界除外 (见尾部).
        // "aaaa": infer lowercase (26^4 = 456976 < 2^20) → widen 并入 digits →
        // 36^4 = 1679616 ≥ 2^20 → 停.
        let mut s = MockStrategy::default();
        s.resolve_against("aaaa", SecretCategory::default(), "");
        assert!(s.lint_candidate_space().is_none());
        // 全 "other" 字符的退化 real: infer 单字符 '!' (空间 1) → widen 并入
        // lowercase+digits ((1+26+10)^4 = 37^4 ≈ 187 万 ≥ 2^20) → 停, uppercase 未开.
        let mut s = MockStrategy::default();
        s.resolve_against("!!!!", SecretCategory::default(), "");
        assert!(s.lint_candidate_space().is_none());
        // **n=3 物理边界**: "abc" 全小写无 other, 全开后 62³ = 238,328 仍 < 2^20 —
        // (65³ ≈ 27.5 万是 n=3 含 other 的理论上界, 见 infer_default_for doc) —
        // Auto 极短 real 在全开兜底后仍 lint (边界语义钉住, 防 widen/阈值漂移).
        let mut s = MockStrategy::default();
        s.resolve_against("abc", SecretCategory::default(), "");
        let lint = s
            .lint_candidate_space()
            .expect("n=3 real 全开仍低于阈值, 应 lint");
        assert!(lint.space < MIN_CANDIDATE_SPACE_WARN);
    }

    #[test]
    fn lint_auto_normal_real_is_none() {
        // Auto + 正常 real (多种字符, 足够长) → infer 空间远超 2^20.
        let mut s = MockStrategy::default();
        s.resolve_against("sk-1234567890abcdef", SecretCategory::default(), "");
        assert!(s.lint_candidate_space().is_none());
    }

    #[test]
    fn lint_fixed_mode_and_unresolved_auto_are_none() {
        // Fixed 模式: probing 候选 {value}_{counter} 无上界, 不受 gen spec 限制.
        let fixed = MockStrategy {
            initial: InitialValue::Fixed {
                value: "mock-value".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        assert!(fixed.lint_candidate_space().is_none());
        // Auto 未 resolve (gen None): 空间未知, 不误报.
        let unresolved = MockStrategy::default();
        assert!(unresolved.lint_candidate_space().is_none());
    }

    #[test]
    fn lint_threshold_boundary() {
        // 边界语义: space == 阈值不 lint (< 才 lint); space == 阈值/2 lint.
        let at = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: "".into(),
                charset: charset_of("ab"),
                length_range: (20, 20), // 2^20 = MIN_CANDIDATE_SPACE_WARN.
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        };
        assert_eq!(
            at.gen_spec.as_ref().unwrap().candidate_space(),
            MIN_CANDIDATE_SPACE_WARN
        );
        assert!(at.lint_candidate_space().is_none(), "space == 阈值不 lint");

        let below = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: "".into(),
                charset: charset_of("ab"),
                length_range: (19, 19), // 2^19 = 阈值/2 < 阈值.
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        };
        assert!(
            below.lint_candidate_space().is_some(),
            "space < 阈值要 lint"
        );
    }

    // ─── MockStrategy ─────────────────────────────────────────────────────

    #[test]
    fn mock_strategy_default_is_auto_no_gen() {
        let s = MockStrategy::default();
        assert!(matches!(s.initial, InitialValue::Auto));
        assert!(s.gen_spec.is_none());
    }

    #[test]
    fn mock_strategy_resolve_infers_gen_for_auto() {
        let mut s = MockStrategy::default();
        s.resolve_against("sk-Abc123", SecretCategory::default(), "");
        let gen_spec = s.gen_spec.expect("gen should be inferred");
        assert_eq!(gen_spec.length_range, (9, 9));
        assert!(gen_spec.charset.lowercase);
    }

    #[test]
    fn mock_strategy_resolve_does_not_overwrite_user_gen() {
        let user_gen = GenSpec {
            prefix: "custom".into(),
            charset: Charset {
                digits: true,
                ..Default::default()
            },
            length_range: (20, 20),
            shape: SecretShape::Plain,
        };
        let mut s = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(user_gen.clone()),
            gen_inferred: false,
        };
        s.resolve_against("sk-Abc123", SecretCategory::default(), "");
        // 用户设置的 gen 不被覆盖.
        assert_eq!(s.gen_spec.as_ref().unwrap(), &user_gen);
    }

    #[test]
    fn mock_strategy_resolve_skips_fixed_mode() {
        // Fixed 模式不需要 gen.
        let mut s = MockStrategy {
            initial: InitialValue::Fixed {
                value: "my-mock".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        s.resolve_against("sk-Abc123", SecretCategory::default(), "");
        // Fixed 模式 gen 保持 None.
        assert!(s.gen_spec.is_none());
    }

    #[test]
    fn mock_strategy_validate_fixed_empty_rejected() {
        let s = MockStrategy {
            initial: InitialValue::Fixed { value: "".into() },
            gen_spec: None,
            gen_inferred: false,
        };
        assert!(s.validate().is_err());
    }

    #[test]
    fn mock_strategy_validate_auto_with_bad_gen_rejected() {
        let s = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: "".into(),
                charset: Charset::default(), // 空 charset.
                length_range: (10, 10),
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        };
        assert!(s.validate().is_err());
    }

    #[test]
    fn mock_strategy_validate_against_real_rejects_fixed_equals_real() {
        let s = MockStrategy {
            initial: InitialValue::Fixed {
                value: "secret123".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        let err = s.validate_against_real("secret123").unwrap_err();
        assert!(err.contains("must not equal"), "{err}");
    }

    #[test]
    fn mock_strategy_validate_against_real_rejects_fixed_with_real_substring() {
        // C5 阈值随 real 长度自适应 (见 c5_threshold_len). 这里覆盖两类场景:
        //
        // 1. 短 real (L≤12, k=4): 任何 ≥4 字符子串触发 C5 违反.
        let real_short = "sk-test123"; // 10 chars → k = max(4, ⌈10/3⌉) = 4
        let s_short = MockStrategy {
            initial: InitialValue::Fixed {
                value: "ask-tzzz".into(), // 含 real 4 字符子串 "sk-t".
            },
            gen_spec: None,
            gen_inferred: false,
        };
        let err = s_short.validate_against_real(real_short).unwrap_err();
        assert!(err.contains("≥4 char substring"), "{err}");
    }

    #[test]
    fn mock_strategy_validate_against_real_c5_threshold_scales_with_real_len() {
        // C5 阈值随 real 长度自适应: 长 real 时, 4 字符子串不再触发 C5 (信息比率 < 1/3),
        // 需要 ≥⌈L/3⌉ 字符子串才触发. 这条性质是 k(L) = max(4, ⌈L/3⌉) 的核心.
        // 覆盖三个关键长度: L=12 (k=4 短 secret 上界), L=13 (k=5 转折点), L=18 (k=6).

        // L=12 (k=4): 4 字符子串仍触发 C5.
        let real12 = "sk-test-1234"; // 12 chars → k=4
        let s12 = MockStrategy {
            initial: InitialValue::Fixed {
                value: "Xsk-tY".into(), // 含 real 的 4 字符子串 "sk-t".
            },
            gen_spec: None,
            gen_inferred: false,
        };
        assert!(
            s12.validate_against_real(real12).is_err(),
            "4-char substring must trigger C5 for L=12 (k=4)"
        );

        // L=13 (k=5, 转折点): 4 字符子串不再触发, 5 字符才触发.
        let real13 = "sk-test-12345"; // 13 chars → k=5
        let s13_clean = MockStrategy {
            initial: InitialValue::Fixed {
                value: "Xsk-tY".into(), // 仅 4 字符子串 "sk-t".
            },
            gen_spec: None,
            gen_inferred: false,
        };
        assert!(
            s13_clean.validate_against_real(real13).is_ok(),
            "4-char substring must NOT trigger C5 for L=13 (k=5)"
        );
        let s13_dirty = MockStrategy {
            initial: InitialValue::Fixed {
                value: "Xsk-teY".into(), // 含 real 的 5 字符子串 "sk-te".
            },
            gen_spec: None,
            gen_inferred: false,
        };
        let err = s13_dirty.validate_against_real(real13).unwrap_err();
        assert!(err.contains("≥5 char substring"), "{err}");

        // L=18 (k=6): 4 字符不触发, 6 字符才触发.
        let real18 = "sk-test-abcdef1234"; // 18 chars
        let s18_clean = MockStrategy {
            initial: InitialValue::Fixed {
                value: "Xsk-tY".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        assert!(
            s18_clean.validate_against_real(real18).is_ok(),
            "4-char substring must NOT trigger C5 for L=18 (k=6)"
        );
        let s18_dirty = MockStrategy {
            initial: InitialValue::Fixed {
                value: "Xsk-tesY".into(), // 含 real 的 6 字符子串 "sk-tes".
            },
            gen_spec: None,
            gen_inferred: false,
        };
        let err = s18_dirty.validate_against_real(real18).unwrap_err();
        assert!(err.contains("≥6 char substring"), "{err}");
    }

    #[test]
    fn mock_strategy_validate_against_real_accepts_clean_fixed() {
        let s = MockStrategy {
            initial: InitialValue::Fixed {
                value: "completely-different".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        assert!(s.validate_against_real("sk-test-123456").is_ok());
    }

    #[test]
    fn mock_strategy_validate_against_real_catches_multibyte_utf8_substring() {
        // C5 检查必须用 char-level windows (而非 byte-level), 否则 multibyte UTF-8
        // (如中文, 每字符 3 字节) 会让所有 4-byte windows 跨 char boundary → 全部漏检.
        // real = 4 中文字符 + 空格 + 6 ASCII = 11 chars → k = max(4, ⌈11/3⌉) = 4.
        let real = "你好世界 Secret";
        // Fixed value 含 real 的 4 字符子串 "你好世界".
        let s = MockStrategy {
            initial: InitialValue::Fixed {
                value: "prefix-你好世界-suffix".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        let err = s.validate_against_real(real).unwrap_err();
        assert!(err.contains("≥4 char substring"), "{err}");
    }

    #[test]
    fn mock_strategy_validate_against_real_rejects_auto_prefix_in_real() {
        // Auto 模式: gen.prefix 出现在 real 中 → mock 开头会暴露 real 子串 (C5).
        let real = "sk-test-secret-value";
        let s = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: "sk-test".into(), // 出现在 real 中.
                charset: Charset {
                    digits: true,
                    ..Default::default()
                },
                length_range: (20, 20),
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        };
        let err = s.validate_against_real(real).unwrap_err();
        assert!(err.contains("C5 violation"), "{err}");
    }

    #[test]
    fn mock_strategy_validate_against_real_accepts_auto_prefix_not_in_real() {
        // Auto 模式: gen.prefix 不出现在 real 中 → OK.
        let s = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: "MOCK-".into(),
                charset: Charset {
                    digits: true,
                    ..Default::default()
                },
                length_range: (20, 20),
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        };
        assert!(s.validate_against_real("sk-test-secret-value").is_ok());
    }

    #[test]
    fn gen_inferred_wire_is_serialize_only() {
        // #319: GET DTO 需要区分 "gen 是 infer 结果" (WebUI 未触碰回传省略 →
        // 后端 fresh infer) 与 "用户显式" (原样回传防丢) — 序列化必须带标记.
        let s = resolved(TEST_PEM, SecretCategory::PrivateKey);
        let json = serde_json::to_value(&s).unwrap();
        assert_eq!(json["gen_inferred"], serde_json::json!(true));
        // 只写不读: 反序列化忽略该字段 (恒 false) — 经 wire (toml / WebUI 请求)
        // 供给的 gen_spec 恒为用户显式, "infer 态" 不可被客户端伪造 (免 sanitize 点).
        let rt: MockStrategy = serde_json::from_value(json).unwrap();
        assert!(!rt.gen_inferred);
        assert_eq!(
            rt.gen_spec, s.gen_spec,
            "gen_spec 本身 wire round-trip 不变"
        );
        // false 时省略 — 显式配置 / 声明态的 DTO 不多带字段 (state.toml 持久化
        // 投影 strip 后同形态, 落盘零扰动).
        let explicit = MockStrategy::default();
        assert!(
            serde_json::to_value(&explicit)
                .unwrap()
                .get("gen_inferred")
                .is_none()
        );
    }

    // ─── gen_inferred 运行时标记 (持久化剥离 + seed 不变性) ──────────────

    #[test]
    fn gen_inferred_excluded_from_equality_and_seed() {
        // 同一策略 infer 前后 (gen_spec None → Some + gen_inferred=true) 的
        // 声明态不同, 但 "同一声明态 ± gen_inferred" 的 eq/hash 必须一致 —
        // gen_inferred 参与 Hash 会让 resolve 前后的 seed 漂移 (C3 违例).
        let mut a = MockStrategy::default();
        a.resolve_against("sk-1234567890abcdef", SecretCategory::ApiKey, "");
        assert!(a.gen_inferred);
        let mut b = a.clone();
        b.gen_inferred = false;
        assert_eq!(a, b, "gen_inferred must not affect equality");
        assert_eq!(
            crate::util::hash64(&a),
            crate::util::hash64(&b),
            "gen_inferred must not affect hash/seed"
        );
        // serde round-trip 后标记恒 false (只写不读: 序列化携带, 反序列化忽略, #319).
        let json = serde_json::to_string(&a).unwrap();
        let back: MockStrategy = serde_json::from_str(&json).unwrap();
        assert!(!back.gen_inferred);
        assert_eq!(back.gen_spec, a.gen_spec, "gen_spec itself round-trips");
    }

    // ─── category↔形状矛盾检测 (category_shape_mismatch) ────────────────

    #[test]
    fn mismatch_detects_all_four_contradictions() {
        let s = MockStrategy::default();
        // PEM + 非 privatekey 标注 → 行为已按 PEM (不受标注影响), 提醒改标注.
        assert_eq!(
            s.category_shape_mismatch(TEST_PEM, SecretCategory::ApiKey, ""),
            Some(CategoryShapeMismatch::PemButNotPrivatekey)
        );
        // email 形状 + 非 email 标注 → 行为已按 Email 结构化 (形状自证), 纯语义债.
        assert_eq!(
            s.category_shape_mismatch("zhang.wei@gmail.com", SecretCategory::Other, ""),
            Some(CategoryShapeMismatch::EmailButNotEmailCategory)
        );
        // JWT + 非 token 标注 → 静默丢失增强, 提醒改标注可启用.
        assert_eq!(
            s.category_shape_mismatch(TEST_JWT, SecretCategory::Other, ""),
            Some(CategoryShapeMismatch::JwtButNotToken)
        );
        // 白名单前缀 + 非 apikey 标注 → 同上.
        let m = s
            .category_shape_mismatch("AKIAIOSFODNN7EXAMPLE", SecretCategory::Token, "")
            .unwrap();
        assert_eq!(m, CategoryShapeMismatch::PublicPrefixButNotApiKey);
        // WARN 文案数据源映射的正确性 (写错只会产生误导性 WARN, 类型不挡).
        assert_eq!(m.detected(), "public_prefix");
        assert_eq!(m.suggested_category(), SecretCategory::ApiKey);
        assert_eq!(CategoryShapeMismatch::PemButNotPrivatekey.detected(), "pem");
        assert_eq!(
            CategoryShapeMismatch::PemButNotPrivatekey.suggested_category(),
            SecretCategory::PrivateKey
        );
        assert_eq!(
            CategoryShapeMismatch::EmailButNotEmailCategory.detected(),
            "email"
        );
        assert_eq!(
            CategoryShapeMismatch::EmailButNotEmailCategory.suggested_category(),
            SecretCategory::Email
        );
        assert_eq!(CategoryShapeMismatch::JwtButNotToken.detected(), "jwt");
        assert_eq!(
            CategoryShapeMismatch::JwtButNotToken.suggested_category(),
            SecretCategory::Token
        );
        // 标注匹配 → 无矛盾.
        assert_eq!(
            s.category_shape_mismatch(TEST_PEM, SecretCategory::PrivateKey, ""),
            None
        );
        assert_eq!(
            s.category_shape_mismatch("zhang.wei@gmail.com", SecretCategory::Email, ""),
            None
        );
        assert_eq!(
            s.category_shape_mismatch(TEST_JWT, SecretCategory::Token, ""),
            None
        );
        assert_eq!(
            s.category_shape_mismatch("AKIAIOSFODNN7EXAMPLE", SecretCategory::ApiKey, ""),
            None
        );
    }

    #[test]
    fn mismatch_silent_for_design_normal_cases() {
        // 反向不检测 (设计内常态, warn 即噪音): 标注 token/privatekey/apikey 但
        // 值无对应形状 — 平坦串即正确行为 (随机串 token / 单行 b64 私钥 /
        // 无前缀 api key).
        let s = MockStrategy::default();
        assert_eq!(
            s.category_shape_mismatch("random-access-token-xyz", SecretCategory::PrivateKey, ""),
            None
        );
        assert_eq!(
            s.category_shape_mismatch("plain-password-value", SecretCategory::Token, ""),
            None
        );
        assert_eq!(
            s.category_shape_mismatch("no-known-prefix-key", SecretCategory::ApiKey, ""),
            None
        );
    }

    #[test]
    fn mismatch_skipped_when_user_took_over() {
        // Fixed / 用户显式 gen_spec / global_prefix 非空 = 用户接管, 矛盾无行动
        // 价值, 不检测.
        let fixed = MockStrategy {
            initial: InitialValue::Fixed {
                value: "mock-x".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        assert_eq!(
            fixed.category_shape_mismatch(TEST_PEM, SecretCategory::ApiKey, ""),
            None
        );
        // 用户显式 gen (gen_inferred = false): mock 形态由用户配置决定, 跳过.
        let explicit = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: resolved("whatever-value-here", SecretCategory::Other)
                .gen_spec
                .clone(),
            gen_inferred: false,
        };
        assert_eq!(
            explicit.category_shape_mismatch(TEST_JWT, SecretCategory::Other, ""),
            None
        );
        // resolve 推断填充的 gen (gen_inferred = true) 不算接管 — 同一 entry
        // 重复 validate_and_resolve (加载后再编辑等场景) 检测仍有效.
        let mut inferred = MockStrategy::default();
        inferred.resolve_against("whatever-value-here", SecretCategory::Other, "");
        assert_eq!(
            inferred.category_shape_mismatch(TEST_JWT, SecretCategory::Other, ""),
            Some(CategoryShapeMismatch::JwtButNotToken)
        );
        assert_eq!(
            MockStrategy::default().category_shape_mismatch(
                TEST_PEM,
                SecretCategory::ApiKey,
                "sgm_"
            ),
            None
        );
    }

    // ─── serde roundtrip ─────────────────────────────────────────────────

    #[test]
    fn mock_strategy_serde_roundtrip_auto() {
        let s = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: "sk-".into(),
                charset: Charset {
                    digits: true,
                    lowercase: true,
                    other: vec!['!'],
                    ..Default::default()
                },
                length_range: (15, 20),
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        };
        let json = serde_json::to_string(&s).unwrap();
        let back: MockStrategy = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }

    #[test]
    fn mock_strategy_serde_roundtrip_fixed() {
        let s = MockStrategy {
            initial: InitialValue::Fixed {
                value: "my-fixed-mock".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        let json = serde_json::to_string(&s).unwrap();
        let back: MockStrategy = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
    }

    #[test]
    fn mock_strategy_serde_omits_none_gen() {
        // gen=None 时不应出现在 JSON 中 (skip_serializing_if = "Option::is_none").
        let s = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: None,
            gen_inferred: false,
        };
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("gen"), "None gen should be omitted: {json}");
    }

    #[test]
    fn mock_strategy_serde_default_deserializes_from_empty() {
        // 空对象 {} 应反序列化为 Default (向后兼容旧配置无此字段).
        let back: MockStrategy = serde_json::from_str("{}").unwrap();
        assert!(matches!(back.initial, InitialValue::Auto));
        assert!(back.gen_spec.is_none());
    }

    #[test]
    fn initial_value_tagged_serde() {
        // 验证 tag = "kind".
        let auto_json = serde_json::to_string(&InitialValue::Auto).unwrap();
        assert!(auto_json.contains("\"kind\":\"auto\""));
        let fixed_json = serde_json::to_string(&InitialValue::Fixed { value: "x".into() }).unwrap();
        assert!(fixed_json.contains("\"kind\":\"fixed\""));
        assert!(fixed_json.contains("\"value\":\"x\""));

        let back: InitialValue = serde_json::from_str(&auto_json).unwrap();
        assert_eq!(back, InitialValue::Auto);
    }

    #[test]
    fn mock_strategy_serde_toml_roundtrip() {
        // 验证 TOML 序列化 (config 文件用 TOML).
        let s = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: "sk-".into(),
                charset: Charset {
                    digits: true,
                    lowercase: true,
                    ..Default::default()
                },
                length_range: (10, 15),
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        };
        // 用一个 wrapper struct 因为 TOML 顶层必须是 table.
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Wrapper {
            mock_strategy: MockStrategy,
        }
        let w = Wrapper { mock_strategy: s };
        let toml_str = toml::to_string(&w).unwrap();
        let back: Wrapper = toml::from_str(&toml_str).unwrap();
        assert_eq!(w.mock_strategy, back.mock_strategy);
    }
}
