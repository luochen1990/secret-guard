# secret-guard 数据正确性契约

> Status: **normative (尺子)** — 本文档定义 secret-guard 数据正确性的**理想目标**.
> 每条契约是断言式的"应该是什么", 不是描述性的"现在是什么".
> 现状符合度由源文件头部 `//!` 注释 + 设计文档的 implementation drift 标注负责.
>
> Scope: client ↔ upstream 转发链 + upstream → DAG → webapi → WebUI 派生链 的全部数据正确性属性.
>
> 与本文档的关系:
> - 源文件头部 / 模块 AGENTS.md 的局部契约 (C1-C7, INV-*, I1-I3 等) 是**模块级细化**, 本文档**收录并重新编号**, 不替换原位置.
> - 编号映射见 [§0.2 编号映射](#02-编号映射).
> - 当本文档与源文件头部冲突时, **本文档为准** (源文件头部需同步修正, 见 [§0.5 漂移处理流程](#05-漂移处理流程)).

---

## 0. 导读

### 0.1 数据流与信任域

```text
┌─────────────────────── 信任域 A: 转发链 (forward pipeline) ───────────────────────┐
│                                                                                   │
│   client ──► ingress ──► codec.reader ──► redact ──► codec.writer ──► egress ──► upstream
│     ▲                                                                       │
│     │                                                                       ▼
│   client ◄── ingress ◄── codec.writer ◄── restore ◄── codec.reader ◄── egress ◄── upstream
│                                                                                   │
└───────────────────────────────────────────────────────────────────────────────────┘
                                          │
                                          ▼ (proxy 层 fan_out 累积)
┌─────────────────────── 信任域 B: 派生链 (derivation pipeline) ───────────────────┐
│                                                                                   │
│   upstream bytes ──► StreamScan ──► resp_parsed (流式进行中)                       │
│   upstream bytes ──► DAG Node (req_delta + response.message)                      │
│   RedactionMap    ──► redactions 字段                                              │
│   req_body        ──► preview / model                                              │
│   req_delta (B1)  ──► req_delta_messages (BlockPool 派生 + 投影替换 + writer)      │
│   response.message (B1) ──► resp_parsed (finalize 后渲染派生)                      │
│                                                                                   │
└───────────────────────────────────────────────────────────────────────────────────┘
                                          │
                                          ▼ (webapi 序列化为 JSON)
┌─────────────────────── 信任域 C: 渲染层 (rendering) ─────────────────────────────┐
│                                                                                   │
│   webapi JSON ──► index.html DOM                                                  │
│     sessions       ──► sidebar 一级                                               │
│     timeline       ──► sidebar 二/三级 + timeline .tl-round                        │
│     parsed view    ──► response drawer                                            │
│                                                                                   │
└───────────────────────────────────────────────────────────────────────────────────┘
```

**三域分工**:
- **域 A (转发链)**: secret-guard 核心职责. 对任意字节流零失败. byte-exact 是最高目标.
- **域 B (派生链)**: 附加功能, best-effort 永不 panic. 派生字段必须与原始数据视图一致.
- **域 C (渲染层)**: WebUI 可视化. DOM 状态必须与数据模型一致.

**域间契约**: 每个域向下游域承诺不变量, 下游域不得违反. 域 A 的字节正确性是域 B/C 一切派生的根基.

### 0.2 编号映射

本文档采用 **段前缀 + 序号** 的契约编号 (如 `FWD-1`, `RED-3`). 现有局部契约完整收纳, 映射如下:

| 段前缀 | 域 | 现有编号 → 新编号 | 原位置 |
|---|---|---|---|
| `FWD-*` | 转发忠实性 (域 A) | codec INV-1/2/5 → FWD-1/2/5; proxy DoD → FWD-4/6 | `src/proxy/mod.rs` 头部 + `src/codec/AGENTS.md` |
| `RED-*` | Redact/Restore (域 A) | C1→RED-1, C2→RED-2, C3→RED-3, C4→RED-4, C5→RED-5, C6→RED-6, C7→RED-7, C8→RED-8, RED-9 (新增, #305 批1), RED-10 (新增, #305 批2) | `src/redact.rs` + `src/mock/` 模块头部 |
| `STR-*` | 流式 SSE (域 A) | codec INV-4 → STR-5 | `src/codec/stream/` (目录, 拆分见 `src/codec/AGENTS.md`) |
| `CDAG-*` | Conversation DAG (域 B) | INV-1→CDAG-1, INV-2→CDAG-2, INV-3→CDAG-3, INV-4→CDAG-4, INV-5→CDAG-5 | `src/dag/mod.rs` 头部 + `docs/design/conversation-dag.md` |
| `DTO-*` | WebUI DTO 派生 (域 B) | (新增) | `src/web/AGENTS.md` + `src/record.rs` 头部 |
| `CFG-*` | 双层配置 (域 B) | (新增) | `src/config/mod.rs` 头部 |
| `SEC-*` | 安全姿态 (跨域) | (新增) | `src/web/AGENTS.md` + `src/secrets.rs` + `src/provider.rs` + `src/server_host_guard.rs` (SEC-7) + `src/util.rs` (SEC-8) |
| `ROB-*` | 鲁棒性 (跨域) | (新增) | 根 `AGENTS.md` "鲁棒性原则" |
| `VIEW-*` | 视图正确性机制 (跨域) | (新增) | 根 `AGENTS.md` "视图正确性确保机制" |
| `UI-*` | WebUI 渲染 (域 C) | I1→UI-1, I2→UI-2, I3→UI-3, I4→UI-6 (selectedRound 子属性), I5→UI-6 | 根 `AGENTS.md` "前端不变量" |
| `USAGE-*` | 模型用量统计 (域 B, usage-stats) | (新增) | `docs/design/usage-stats.md` + `src/usage/` 头部 |
| `POOL-*` | 套餐池 failover + 池调度 v2 (FEFO/遥测/续窗) (域 A, Pool Provider) | POOL-1..6 已授权; POOL-7/8 待授权 | `src/pool.rs` 头部 + `src/pool_telemetry.rs` 头部 (v2) + `src/provider.rs` (PoolProvider / resolve_route Pool 跳) + `tests/pool_failover.rs` + `tests/pool_fefo.rs` (v2) |
| `PRIV-*` | 隐私旁路扫描 (跨域, PrivacyScan) | (新增, #361 收编) | `src/privacy.rs` 头部 (五条红线) + `tests/integration.rs` |

**编号稳定性**: 契约编号一经分配**永不变更** (即使内容演进). 删除契约时编号作废不重用.

### 0.3 Property 设计原则

每条契约的可测 property 必须遵循:

1. **描述外部可观察行为, 不依赖内部实现**. 例如"客户端收到的 wire 经 normalize 后 byte-exact"是好的; "writer 必须保留 IR 的 block index 字段"是过拟合的 (block index 是 IR 内部表示, 将来换实现就失效).
2. **优先 byte-exact (normalize 后) 而非语义等价**. 语义等价要求 case-by-case 定义"语义", 永远追不完; byte-exact 是可机械验证的最强 property. normalize = canonical JSON (BTreeMap key 排序 + 紧凑序列化 + 无空白), 消除对语义无影响的字节差异 (字段顺序 / 空白), 剩下的差异全部是真正的信息差异.
3. **测试生成器覆盖度也作为契约要求**. 历史 bug 多次出现"property 存在但生成器太窄导致漏测" (9712c52 只测单 tool_call, 229b2cb 没测 choices:[] 空数组). 因此 proptest 生成器必须覆盖已知边界场景, 列在对应 property 下.

### 0.4 冗余覆盖原则

**强契约 (端到端) 与其分解契约 (单步) 必须分别独立形式化、独立可测**.

理由: 测试原则是"不信任其他代码". 端到端契约 (如 FWD-1 透明中继 byte-exact) 测试通过, 不代表其分解步骤 (codec / redact / restore) 各自正确 — 可能是两个 bug 互相抵消. 端到端契约失败时, 也需要单步契约来定位根因 (是 codec 还是 redact 出错).

因此本文档中:
- FWD-1 (透明中继) 是端到端最强尺子.
- FWD-2 (纯 codec round-trip) + RED-6/7 (redact/restore 可逆性) 是 FWD-1 的分解, **独立形式化, 不因被覆盖而省略**.

### 0.5 漂移处理流程

**契约不能擅自修改, 必须经过人工授权.**

当发现代码与契约冲突时:
1. 编码人员 (含 AI agent) 修代码使其符合契约, commit msg 引用契约 ID.
2. 若认为契约本身过时, **必须先报告人工 (项目维护者) 审批**, 批准后才能改契约. 改契约的 commit msg 注明 "docs(contracts): <ID> 因为 <原因> 调整", 重大调整 (语义变化) 在 [§99 变更日志](#99-变更日志) 记录.

**免授权例外 (2026-09-23 用户授权, 政策依据 = 根 AGENTS.md "契约演进原则")**:
两类方向的契约修订**免人工授权** (同步更新契约正文与 property 断言即可, 重大调整
仍在 §99 记录) — ① **诚实化**: 诚实呈现数据的缺失/来源/粒度 (如 usage 缺失时写
null 而非伪造全零对象); ② **精确化**: 协议间互译把粗粒度映射改精确、消除信息损失
(如 stop_reason 按 output 推断). 契约锁定的断言可能只是之前实现阶段的折衷, 这两类
演进不受其阻碍. 其余方向 (行为弱化、语义收窄等) 仍走人工授权.

### 0.6 Property 落地状态标注 + traceability lint (#144)

每条 property 行尾**必须**带三种落地状态标注之一, 由 `just check-contracts` (进 `just check`
阻塞链) 机械守卫. **行格式契约**: property 行必须顶格 `- \`prop_...\`` (无缩进, 非表格),
缩进/表格形式不被 lint 扫描.

| 标注 | 语义 | lint 校验 |
|---|---|---|
| `✅` | 同名落地: property 名在 `src/+tests/` (*.rs/*.ts) 有**测试载体级**字面命中 | 名字 word-match 且命中行含 fn/test 定义形态 (纯注释提及不算, 防注释伪造 ✅) |
| `🔁→\`锚点\`` | 改名落地 / 弱形式覆盖: 锚点 (通常是实际测试名) 在 `src/+tests/+justfile+ci.yml` grep 命中 | 🔁→ 起的全部反引号锚点 (排除 \`路径\` 形态) `grep -F` 命中 |
| `⏳` | 待补: 真零测试 (语义核验后确认无近似落地) | 免 grep, 仅计数报告 |

标注格式细节: 🔁 的锚点 = `🔁→` 之后行内反引号对 (排除文件路径形态; 前置说明如
"🔁→人工审查项: `锚点`" 合法); 弱形式覆盖 (如仅部分维度 / 间接断言) 应在锚点后注明.
UI 段的 Playwright 测试用中文标题, 锚点即标题子串 (须避开反引号; 可含空格与括号 —
lint 按 while-read 整串字面校验, glob 字符 `* ? [` 亦安全).

**⏳ 项补齐优先级** (按风险排序, 排期依据 — 剩 10 条 = 9 条 property (lint 口径) + VIEW-2 表格注记 = 2026-09-17 走查稳态集; RED-10 (#305 批2) 的 3 条暂态 ⏳ 已于 2026-10-11 合并时按 T1 实名翻转为 6 条 ✅; 原始 23 条见 2026-08-15 版变更日志):

1. **待裁决 / 架构受限 (3 条)** — 补齐前需先做实现路线裁决或架构改动:
   STR-3 `prop_non_2xx_sse_no_mock_to_client` (已知实现 gap, 见 STR-3 "理想 vs 现状" 注记 —
   危害定性 = 客户端混淆而非机密性, mock 经 RED-5 不可反推 real; 出路与 SEC-10 opt-in 哲学纠缠, 需维护者拍板); DTO-6
   `prop_cross_proto_delta_no_silent_misalignment` (B1 已把行为定义为 "尾部对齐,
   丢失本轮头部" 并锁定等价; 残留 ⏳ = 前端拆分场景的显式降级标记, 需 UI-1 渲染
   语义配合演进, 见 DTO-6 正文); VIEW-2 流式 `resp_parsed`
   (Phase A 已物理删除源字节, 需 Phase B 或 consistency-check 双累积).
2. **UI e2e 类 (5 条: DTO-4 + UI-3×3 + UI-7)** — 后端半边多已覆盖, 缺 Playwright
   专项 e2e (fallback 占位 / prepend / replace / 乱序自愈 / 重复 append 幂等);
   构造确定性有成本, 随前端改动顺带补齐.
3. **可排期 (2 条: FWD-2 流式双 round-trip + RED-7 block 隔离)** — 生成器/基建齐全,
   FWD-2 流式条初期可能红灯 (writer 的 id/created 合成不确定性), 红灯本身即定位价值.

> 2026-09-17 集中补齐批次 (9 条 ⏳→✅): RED-1 charset/length + RED-5 确定性 +
> RED-6 extra + STR-3 timeout/disconnect (断连双防线实证: StreamingRestorer::flush
> restore + mpsc 保序) + CDAG-7 (is_orphan 后端落地, wire 传播留后续) + DTO-1 +
> SEC-4 set-cookie; 另补 CFG-4 跨表失败回滚 (原 "后续工作" 注记关闭) 与
> dto::UsageView 饱和边界 (DTO 未编号加固).
>
> 2026-10-20 CDAG-7 后续项完成: wire 传播接通 (ForwardRecord / TimelineRound
> 携带 is_orphan + WebUI 徽章/横幅), 新增 property 🔁
> `prop_timeline_round_carries_orphan_flag` — 上行 "wire 传播留后续" 至此关闭.

新增契约条目时必须同步给 property 标注 (lint 强制), 杜绝 "愿望清单" 再现
(#144: 走查发现 ~85/156 条零落地标注, 全量标注后剩 23 条真 ⏳).

---

## 1. FWD: 转发忠实性 (Forwarding Fidelity)

> 信任域 A. 适用于 client ↔ upstream 的完整字节流路径.

### FWD-1 透明中继 byte-exact (半段式, normalize 后)

**陈述**: secret-guard 是客户端与上游之间的字节级透明中继. **两个半段各自满足 byte-exact**:

- **请求半段** (client → upstream): 客户端发送的请求 wire 经 secret-guard redact 后发往上游, 要求
  `normalize(发往上游的 wire) == normalize(客户端请求 wire).replace(real, mock)`; 若路由链上命中了携带
  `upstream_model` 的路由 (#183 语义被 `Route.upstream_model` 吸收), 额外允许 model 字段重写:
  `normalize(发往上游的 wire) == normalize(客户端请求 wire).replace(real, mock).replace(model, rewrite)`
  (rewrite = 链上最后一次命中的路由 `upstream_model`, pipeline 语义).
- **响应半段** (upstream → client): secret-guard 收到上游响应 wire 后经 restore 返回客户端, 要求
  `normalize(返回客户端的 wire) == normalize(上游响应 wire).replace(mock, real)`.

> **原始形状保持是高优先契约** (2026-09-23 用户裁决, issue #269): 同协议转发时, **保持请求的原始形状是高优先契约** — 客户端发什么, 发往上游的就是什么 (在 real↔mock 替换与已授权修改的等式约束下). 上方枚举的两种合法修改是**显式列举的例外**, 均有明确的授权记录; **不引入任何"主动添加客户端未发送内容"的功能** — 客户端发的请求上游不认可就让其失败 (用户绕过 secret-guard 直连同样失败, 网关不代为兜底或增强), 修复方向永远是"把破坏形状的 bug 修回形状保持" (如 #269 的 M1/M2), 而非新增形状改写或差异. (同日曾短暂实现的顶层缓存标记注入方案被此裁决否决并移除.)

> **sg-thinking envelope 例外注记** (T7, 2026-09-29, **PR review 授权 — PR #293 用户 approve 即授权记录**; o-origin 扩展 = **2026-10-20 issue #2 用户裁决**): thinking/encrypted_content passthrough (STR-6) 在 FWD-1 等式上引入三类**显式登记的偏离**, 与上方 "显式列举的例外" 同列:
> ① **跨协议 egress 写入客户端未发送的 envelope 工件**: a→r 把 sg-envelope 写进 reasoning item 的 `encrypted_content` / r→a 与 o→a 写进 thinking block 的 `signature` (o→a 载荷为 rc 形态 — o-origin 思考正文的容器借用, issue #2) — 这是跨协议路径 (FWD-3 管辖), 不触及同协议 FWD-1 等式; 登记于此因 "不主动添加客户端未发送内容" 的原则表述按字面覆盖它, 依据是 envelope 内容 = 客户端**已发送**的思考上下文的重新编码 (搬运不合成), 且经本跳 redact/restore 处理.
> ② **reader 见 sg- 前缀解包时, envelope 块是权威源** — wire 上的 body 文本 (thinking/summary) 被丢弃、以 envelope 内文本重建: 自产 envelope 两者一致 (等式成立), 恶意构造的不一致 envelope 触发非 mock 替换的字节改写, 方向是 over-redaction (丢弃的 wire body 若含 secret 不会到达上游), 与 RED-3 例外同型的安全向裁决. 该偏离可达于同协议路径 (客户端回传我们合成的 envelope) — FWD-1 等式对 "wire body 与 envelope 不一致" 的病态输入不成立, 属登记例外.
> ③ **ec/signature 载荷的 real↔mock 语义发生在 base64 解码层**: envelope 是 base64(明文 JSON), 替换作用于解包后的 text/summary 叶子而非 envelope 字符串本身 — `prop_request_half_byte_exact` 的字节级 replace 公式对 `encrypted_content`/`signature` 字段弱化为**解码层等价** (envelope 原串不含明文 real/mock, 字节级断言对 base64 载荷恒真空). 正常 wire (opaque 为 provider 原生签名/密文) 不受影响 — 字段 verbatim 透传, 等式严格成立.

等价表述: **secret-guard 对 wire 的合法修改有且仅有两种: real↔mock 替换, 以及 model 字段重写 (仅当路由链上命中了携带 `upstream_model` 的路由)**, 除此之外的任何字节差异 (字段丢失 / 顺序错乱 / 重序列化改变 / 任意字段值变化) 都是 bug.

> **路由 model 重写代价明示** (2026-08-24 修订 / 2026-08-25 措辞随多规则化同步, §99 登记): 重写生效时,
> 同协议无-secret 请求从字节直传 (passthrough) 降级为 IR 改写路径 — 前者对无 redact 请求是 byte-exact
> 的, 后者经 reader→IR→writer 重序列化, 仅保证 normalize 后等价 (与 "同协议 + Redact" 的既有降级同型).
> 这是用户配置 route.upstream_model 时**主动选择的降级**, 非 bug. 经济性代价: 重写值与客户端请求的
> model 不同时, 上游前缀缓存从该请求起失效. 解析语义 (链上 pipeline / 无 codec 协议降级) 见
> FWD-5 `prop_model_rewrite_*` 系列.

> **router /models 本地终结** (2026-08-31 登记修订 / **2026-10-21 授权** #361 — §99): router provider 的模型列表
> GET 请求 (端点清单见 FWD-7) 在 dispatch 内本地终结, 对这类请求 FWD-1 **不适用** — 响应为本地合成
> (别名 + 可含缓存的上游清单, 非实时中继, 最旧可 stale 300s), 不存在 "发往上游的 wire" 半段.
> Direct provider 的 /models 仍受 FWD-1 约束 (透传, 见 FWD-7 的 D6 回归守卫). #196.

> **Anthropic messages[].role=system 位置保真** (2026-09-23 修正, **取代同日的"正规化"决策** —
> §99, issue #269): `messages[]` 数组内的 `role=system` 条目 (中途 system 消息, claude code
> 实测发送 billing header 与消息级 effort 切换) 是 **Anthropic 官方已正式支持的合法 wire 形态**
> (无需 beta header; 官方文档明确此形态正是"追加指令不失效缓存前缀"的推荐方式, 支持范围见
> 官方模型清单 — Claude Sonnet 5 等部分模型不支持, 由客户端按目标上游自行选择形态).
> IR 路径 (redact / model 重写强制) 对该形态**按原位保留与写回**: reader 不再提升合并到顶层
> system, writer 按原位输出 role=system — FWD-1 字面等式对该形态成立 (无位置搬移).

> **伪流式上游的合成 SSE 形态适配** (2026-09-29 登记, 审计 T5 / PR #291): 当三元组条件成立 —
> ① 客户端请求显式顶层 `stream=true` ② 上游 2xx ③ 判型为非 SSE (响应走 buffered 翻译: 跨协议
> 翻译或同协议 redact 重序列化, 两 seam 本已授权经 IR 改写) — 响应半段不再以 `application/json`
> 单块返回, 而是 restore 之后的 IrResponse **重放 (synthesize) 为 ingress 协议的完整 SSE 事件流**
> (`text/event-stream`). FWD-1 响应半段的字面等式对该场景**不适用**: 替代不变式为 **合成流经
> ingress 协议流式 reader (StreamScan) 解析回的 IrResponse 与 buffered 翻译产出语义等价**
> (message 内容 / stop_reason / usage), 且 restore (mock→real) 严格先于合成 (mock 不泄漏,
> RED-7 延伸). 定位: 这是 "客户端要 SSE 却拿到单块 JSON" (伪流式上游违约) 的**形态履约修复**,
> 非新增改写类别; same-proto 无 redact 的字节透传路径 (FWD-1 铁域) 不受影响. 回归守卫:
> `tests/integration.rs` 的 `pseudo_streaming_*` 族 (5 测试: o/a/r 三 ingress 合成 round-trip +
> same-proto redact 安全序 + parse 失败回落 JSON 兜底); 行为边界细则见 known-limitations.md
> codec 节 T5 条目.
>
> **修正记录**: 同日早前的"正规化"决策 (reader 提升合并 + 契约例外注记) 定性为错误 —
> ① 提升改变指令生效位置 (从中途变为开头), ② 顶层 system 增长使缓存前缀从该点整体失效
> (官方文档正是为此推荐留在 messages[]), ③ 消息级字段 (如 `output_config.effort`) 在提升
> 中丢失. 该例外注记随之删除, FWD-1 等式无例外. 实现与测试锚点:
> `src/codec/anthropic.rs` read_request 位置保留 + `read_request_keeps_system_role_message_in_place`
> / `system_role_message_round_trips_in_place` / 端到端 `anthropic_messages_system_role_position_fidelity`
> (tests/integration.rs); FWD-2 生成器已解除 role=system 排除, 位置保真由 property 机械锁定.
> 兼容性边界: 形态是客户端自选的 — 目标上游/模型不支持时 400 属客户端形态选择问题,
> 网关不代为改写 (字节透明原则); passthrough 路径行为不变 (字节透传).
> 跨协议路径 (Anthropic ingress → 非 Anthropic egress) system 消息按 egress 协议惯例
> 原位落位 (OpenAI messages[].system / Responses message item, FWD-3 语义保留管辖).

> **Anthropic 缓存友好性保真** (2026-09-23 登记, issue #269, FWD-2 wire-fidelity 扩展):
> IR 路径不得损失请求的缓存相关信息 —
> ① **block 级/工具级 `cache_control`** (claude code 每请求 2-4 个缓存断点): 经 wire-fidelity
> extra (message/tool/block 级) 原样保真, FWD-2 生成器锁定; ② **显式 `is_error: false`**:
> Option<bool> 建模, 显式形态不省略; ③ **顶层 `system` 字段形态** (string/array): `system_form`
> 元数据保真, 单 block array 不折叠为 string; ④ **消息级未建模字段** (如消息级
> `output_config.effort`): message-level extra 保真. ⑤ 顶层 `extra` (含客户端自发的顶层
> automatic `cache_control`) 既有透传不变. 以上均系"不丢客户端已有的信息", 非 FWD-1 合法
> 修改类别 (等式约束成立).
>
> 缓存标记的"不丢失"以上述 wire-fidelity 保真为限 — 网关**不代客户端注入**任何缓存标记
> (原始形状保持, 见上方注记); 不发缓存标记的客户端经 IR 路径后仍无缓存命中, 属客户端
> 自身行为, 与直连一致.

> **跨协议翻译剥离 Anthropic billing header** (T9, 2026-09-30 登记, **用户授权 —
> 2026-09-30 裁决**): 触发条件 = ① 跨协议翻译路径 (a→o / a→r, dispatch 后
> `cross_proto_forward` seam — 该 seam 恒 ingress != egress) ② Anthropic 源请求的
> **顶层 system 首 block** 文本以精确标记 `x-anthropic-billing-header:` 开头. 满足时
> 首 block 的标记行 (含紧随的一个空行) 被剥除, 剥空的 block 整块移除. **定性**: 该标记
> 是 Anthropic 协议特定的**计费层元数据** (以嵌在 system 文本首部的形态存在), 对目标
> 协议无语义对应 — 剥离是翻译语义的组成部分, 对齐 extra 契约 "源协议特有、无跨协议
> 映射的字段跨协议时该丢" 的精神 (属 FWD-3 管辖的跨协议路径, 登记于此因 "不删客户端
> 字节" 的原则表述按字面覆盖它), 非 "删用户 prompt 内容". 依据: cc-switch #2350 实证
> 标记行的 `cch=` 值每轮轮换, 翻译到目标协议使前缀缓存每轮全 miss, 成本放大一个
> 数量级 (C3 经济性精神在翻译路径的延伸). **同协议零触碰**: a→a (含 redact 的
> reader → IR → writer 重序列化路径) 的 system 文本原样流过 — 同协议上游是
> Anthropic 本尊, 原生处理自家计费标记, 缓存语义与直连一致. **识别边界** (保守,
> cc-switch 对齐): 只剥 system 首部**首次出现**; 后续 block / `messages[]` 内 (含
> role=system 条目) 的同标记文本不动 (用户正文引用零误伤); 不匹配绝不动. 回归守卫:
> `tests/integration.rs` 的 `cross_protocol_strips_leading_anthropic_billing_header_*`
> (a→o / a→r 剥离 + 非首部保留 + 无标记零影响) + 恒绿守卫
> `same_proto_redact_keeps_anthropic_billing_header_verbatim` (同协议原样 round-trip);
> 行为边界细则见 known-limitations.md codec 节 T9 条目.

> **tool_result 媒体块搬运 (o egress)** (#403, 2026-10-26 登记, **授权记录 — issue #403
> 任务本身即用户指令**): OpenAI Chat 的 `role:"tool"` 消息 content 官方仅支持 text part
> (image part 被 API 400 拒收 — "Image URLs are only allowed for messages with role
> 'user'"), ToolResult content 含 Image 块时 o writer 把媒体**搬运**到紧随连续 tool 消息
> 批次之后的**合成 user 消息** (原位置留占位标记行, 合成消息内 per-call 标签 text part +
> image parts; 协议约束 tool 消息必须紧跟 assistant tool_calls, 故 flush 只能在批次边界).
> 该偏离登记为 "显式列举的例外" 家族: ① **o→o 同协议 redact 的 FWD-1/FWD-2 normalize
> 等式在 image-bearing tool result 上让位于搬运** — `role:"tool"` content array 携带
> image part 的 wire (computer-use 客户端形态) 经 reader→IR→writer 重序列化后, 消息
> 序列多出合成 user 消息且 tool content 含标记行 (媒体不丢, 位置与形态改变); 无媒体的
> tool result 路径等式严格成立 (不受影响). ② 依据: 搬运内容 = 客户端**已发送**的媒体
> (搬运不合成), 上游协议约束下无原位载体 — 与 sg-thinking envelope 例外① 的 "搬运
> 不合成" 同型, 对齐 cc-switch `tool_media` 先例. ③ **r egress 无此例外** —
> `function_call_output.output` 官方支持 `string | array of (input_text|input_image|
> input_file)` (2025-09 起), Responses writer 原位保真 (array 形态媒体 part 留在 output
> 内, `content_form` 形态回写), r→r round-trip 等式严格成立. ④ a egress 无损 (blocks
> 原样写回). 回归守卫: `src/codec/openai.rs` 的 `write_request_tool_result_media_moved_to_user_message` + `write_request_tool_result_media_flushes_after_tool_batch` + `src/codec/responses/mod.rs` 的
> `read_request_function_call_output_form_and_media_round_trip` + FWD-2 生成器媒体轴
> (`arb_function_call_output_item_media`, r→r 媒体 part 原位 round-trip 机械覆盖) +
> WARN 面 `tool_result_media_fate` 单测; 行为边界细则见 known-limitations.md codec 节
> T8 条目.

`normalize` = canonical JSON (BTreeMap key 排序 + 紧凑序列化 + 无空白). 消除对语义无影响的字节差异, 剩下的差异全部是真正的信息差异.

**适用范围**: 同协议路径. 非流式 wire JSON + 流式 SSE wire.

**不适用**: 跨协议路径 (ingress wire 与 egress wire 是不同协议格式, 由 FWD-3 单独约束).

**Properties**:
- `prop_request_half_byte_exact` (非流式, 请求侧): 对任意合法请求 wire 含 real secret, `normalize(secret-guard 发往上游的 wire) == normalize(原始 wire).replace(real, mock)` (无路由 model 重写时). 🔁→`openai_request_redact_preserves_wire_except_secret` + `anthropic_request_redact_preserves_wire_except_secret` (半段式含 redact, `src/codec/fwd_property.rs`; 端到端 `redact_strips_secret_from_upstream_request`)
- `prop_request_half_byte_exact_with_model_rewrite` (非流式, 请求侧; 2026-08-25 前名 `prop_request_half_byte_exact_with_model_override`): 路由链命中携带 `upstream_model` 的路由时, `normalize(secret-guard 发往上游的 wire) == normalize(原始 wire).replace(real, mock).replace(model, rewrite)` — 无-secret 场景亦成立 (重写强制 IR 路径). 🔁→`model_rewrite_reaches_upstream` + `model_rewrite_no_secret_forces_ir_path` + `model_rewrite_with_secret_joint` (联合公式端到端) (`tests/integration.rs`)
- `prop_response_half_byte_exact` (非流式, 响应侧): 对任意合法响应 wire 含 mock, `normalize(secret-guard 返回客户端的 wire) == normalize(上游 wire).replace(mock, real)`. 🔁→`prop_response_round_trip_identity` / `prop_response_tool_use_input_restored` (redact.rs 响应侧) + 端到端 `restore_inserts_secret_back_for_client` (非流式) — 流式半段见 FWD-1 `prop_streaming_response_half_byte_exact` 弱化形式注记
- `prop_streaming_response_half_byte_exact` (流式, 响应侧): 流式响应的 restore, 经任意 chunk 切分, 同上. mock 含 `"`/`\` (JSON 特殊字符, #356) 时 InputJson 路径按 JSON 转义形态 restore (`json_wire_escaped`, 2026-10-20 修复: raw 查找恒 miss 致 mock 逃逸), no-mock-leak 扫 raw + 转义双形态. 🔁→`prop_streaming_response_half_byte_exact_openai` + `prop_streaming_response_half_byte_exact_anthropic` + `prop_streaming_response_half_byte_exact_responses` + `prop_streaming_response_byte_by_byte_responses` (`src/codec/fwd_streaming_property.rs`; 语义等价弱化形式, 见下方 "理想 vs 现状" 注记; Responses 侧 done 族全量帧由 writer 从 restore 后 IR 重合成, no-mock-leak 扫描覆盖)
- `prop_raw_tool_secret_redacted` (#321 红线, 2026-10-18): tools 数组中无法建模为 Function 的条目 (OpenAI Tool Search / hosted / custom / server tools / 畸形) 收为 `IrTool::Raw` 原文保真, 其**字符串叶子必须在 redact 扫描面内** — wire 级: reader → redact_ir → writer 后 real 不出现, mock 出现在原位置, 其余字节保真 (保真透传不得开 redact 洞; 命中归因 HitLocations.tools 桶). 🔁→`raw_tool_entry_secret_redacted_and_roundtripped` + `same_proto_redact_preserves_tool_search_defs_and_redacts_embedded_secret` + `raw_tool_entry_hits_counted_in_tools_bucket` (生成器注入: `arb_openai_request_with_embedded_secret` / `arb_anthropic_request_with_embedded_secret` 的 tools Raw 注入分支, `src/codec/fwd_property.rs`)
- `prop_raw_content_part_secret_redacted` (#363 红线, 2026-10-20): content array 中无法建模的 part/block (未知 type — OpenAI `audio` / Responses `input_file` / Anthropic `document` 等; 结构畸形的已知 type — 缺 text / 缺 source / 缺 name; 非对象元素) 收为 `IrBlock::Raw` 原文保真, 其**字符串叶子必须在 redact 扫描面内** — wire 级: reader → redact_ir → writer 后 real 不出现, mock 出现在原位置, 其余字节保真 (修复前的静默 drop 是本契约违约, 修复 = 把形状破坏修回形状保持, 非 FWD-1 新增例外; 裁决依据 #321 已批准先例 — 畸形/未知载荷不丢弃、透传由上游裁决; 命中归因所在消息的 user/history 桶). 🔁→`raw_content_part_secret_redacted_and_roundtripped_openai` + `raw_content_part_secret_redacted_and_roundtripped_responses` + `raw_content_part_secret_redacted_and_roundtripped_anthropic` + `same_proto_redact_preserves_unknown_content_part_and_redacts_embedded_secret` (生成器注入: `arb_openai_request_with_embedded_secret` / `arb_anthropic_request_with_embedded_secret` 的 content Raw 注入分支, `src/codec/fwd_property.rs`)

> **理想 vs 现状**: `prop_streaming_response_half_byte_exact` 的字面形式 (byte-exact) 在
> `StreamTranslate::new_same_proto_restore` 路径下**不成立** — 该路径显式放弃 byte-exact 走
> IR re-serialize (见 `src/codec/stream/translate.rs` 头部注释 "失去 byte-exact, 但语义等价"). 已知结构
> 差异 (除 mock→real 替换外): ① id/created 重新生成 (writer 合成); ② chunk 重组 (StreamingRestorer
> sliding window 在 mock 边界拆/并 chunk); ③ usage input_tokens backfill (terminal delta 填回
> MessageStart 锁定值); ④ 元数据字段去重 (OpenAI writer 仅 MessageStart chunk 输出 id/created/model).
> 当前 property (`fwd_streaming_property.rs`) 守卫**语义等价弱化形式**: no mock leak + content
> fidelity + tool input fidelity + usage output fidelity. 完整 byte-exact 需重新设计
> same_proto_restore 为字节级扫描替换 (避免 IR re-serialize), 作为独立架构改动.
- `prop_proptest_generator_covers_edge_cases`: wire 生成器必须覆盖: secret 轴宽域四臂 (转义字符/CJK+emoji/长 secret, #356) 与流式 mock 转义臂 (含 `"`/`\`) 属覆盖要求. 🔁→`arb_openai_request_with_embedded_secret` + `arb_secret_for_fwd1` 等生成器组 (`src/codec/fwd_property.rs` 头部 "# 生成器覆盖" 段 + `arb_openai_request_value` doc 的场景清单 + `fwd_streaming_property.rs` 的 `arb_mock_body` 与 byte_by_byte 用例)
  - 多个并行 tool_call (≥2)        [9712c52: writer 硬编码 index=0 致 N→1 合并]
  - 空 choices 数组                 [229b2cb: 3 处独立 bug 联合丢失 usage]
  - usage chunk (terminal delta)    [229b2cb]
  - 跨字段重复 secret
  - 流式 chunk 任意切分 (1-byte 切分)
  - 未知/畸形 content part type     [#363: audio / input_file / document / 缺字段畸形 → Raw]

### FWD-2 同协议 codec round-trip byte-exact (FWD-1 的分解)

**陈述**: 同协议下, codec 的 reader/writer 互为镜像. 任意合法 IrRequest 经 `Writer → 字节 → Reader → IrRequest' → Writer → 字节'` 的两次 round-trip 后, 两次的字节输出经 normalize 后 byte-exact:
`normalize(Writer(ir)) == normalize(Writer(Reader(Writer(ir))))`.

**等价表述**: Writer 对同一 IrRequest 的输出是字节级确定的; Reader → Writer 不丢信息.

**与 FWD-1 的关系**: FWD-1 (端到端) 失败时, 跑 FWD-2 可定位是 codec 还是 redact/restore 的问题. FWD-2 失败 → codec bug; FWD-2 过但 FWD-1 失败 → redact/restore bug.

**适用范围**: 非流式 wire JSON (IrRequest / IrResponse) + 流式 SSE wire (IrStreamEvent 序列).

**Properties**:
- `prop_codec_round_trip_byte_exact_after_normalize` (非流式): `normalize(Writer(Reader(Writer(ir)))) == normalize(Writer(ir))`. 🔁→`openai_request_preserves_wire_semantics` + `anthropic_request_preserves_wire_semantics` + 响应侧 `openai_response_preserves_wire_semantics` + `anthropic_response_preserves_wire_semantics` (`src/codec/fwd_property.rs`; L8 位置形态已解除 — OpenAI 半面 #284, Anthropic 半面 2026-10-20 生成器收紧至已建模字段的真实协议形态, 两个 response property 均常驻; #388 增补: Anthropic 响应 stop_reason 官方枚举全覆盖 — `pause_turn`/`model_context_window_exceeded` 经 `IrStopReason` 显式变体 (PauseTurn/ContextWindowExceeded) 同协议 verbatim 回写, 跨协议投影与 Other 一致 (o→"stop" / r→"completed", 不引入新跨协议语义); 响应 content 的 thinking 族 block 轴纳入生成器 (T7 保真随 property 常驻守卫); #402 增补: usage 未建模子字段 (`cache_creation` TTL 分解 / `server_tool_use` / `service_tier` / `speed` / `output_tokens_details` / `inference_geo` / 未来 key, 经 `IrUsage.extra`) 与响应顶层未建模字段 (`container`/`stop_details`/`diagnostics`/未来 key 含 null 形态, 经 `IrResponse.extra`) 纳入捕获回写 + 生成器守卫面 — 非流式与流式共用 read_usage/write_usage, a→a redact (含流式 restore) 全保真, 跨协议在响应侧 seam 清空 (`IrResponse::clear_wire_fidelity` / StreamTranslate 跨协议模式); 未建模残余 (stop_reason 未来新增官方 token 被改写 / `null` 防御形态 / 流式响应顶层 extra 不进 IR) 见 `docs/known-limitations.md` codec 节 "L8 残余面" 条目, property 对此面无守卫)
- `prop_codec_stream_round_trip_byte_exact_after_normalize` (流式): 流式 reader → writer → 字节 → reader → writer → 字节, 两次最终字节 normalize 后 byte-exact. ⏳
- `prop_raw_tool_entries_round_trip_verbatim` (#321, 2026-10-18): tools 数组中无法建模为 Function 的条目 (hosted / custom / server tools / 畸形 function / 非对象元素) 经 `IrTool::Raw` 同协议 round-trip **normalize byte-exact** (含混合数组的顺序与位置; function 条目的未建模字段 — Responses/OpenAI `strict` 等 — 经工具级 extra 保真, parameters/input_schema 缺席不注入默认 schema). 🔁→`responses_hosted_tools_kept_as_raw_roundtrip` + `read_request_raw_tools_kept_verbatim` + `read_request_malformed_function_entry_is_raw` + `read_request_function_tool_unmodeled_fields_via_extra` + `read_tool_def_falls_back_to_raw_for_unmodelable_entries` + `same_proto_redact_preserves_anthropic_server_tools` (生成器混合注入: `arb_tool_def` / `arb_anthropic_tool_def` / `arb_function_tool_def` 的 Raw 分支)
- `prop_raw_content_parts_round_trip_verbatim` (#363, 2026-10-20): content array 中无法建模的 part/block (未知 type / 畸形已知 type / 非对象元素) 经 `IrBlock::Raw` 同协议 round-trip **normalize byte-exact** (含混合数组的顺序与位置; 唯一例外是空文本形态按既有约定视为缺席 — writer 对称跳过, 生成器不生成). 唯一已知残余偏差: Responses 响应侧 (r→r 非流式 restore) 的 Raw part 以独立 message item 重包装 — part 字节保真但 message item 分组归一 (IrResponse.content 平铺模型无分组信息, 见 known-limitations codec 节). 🔁→`raw_content_parts_round_trip_verbatim` (三协议) + `responses_request_preserves_wire_semantics` (生成器混合注入: `arb_openai_content_part` / `arb_anthropic_block` / `arb_message_item` 的 Raw 分支)
- 生成器覆盖要求见 FWD-1 的 `prop_proptest_generator_covers_edge_cases` (两契约共享同一组生成器要求).

### FWD-3 跨协议翻译: 建模范围内语义保留 + 范围外显式丢弃

**陈述**: 跨协议路径 (ingress != egress) 通过 IR 中介翻译 (ingress Reader → IR → egress Writer). 翻译契约分两层:

1. **建模范围内语义保留**: 在 chat completion 建模范围 (messages / tools / tool_use / tool_result / usage 总数 / stop_reason) 内, 翻译保留语义.
2. **范围外显式丢弃**: 建模范围外的字段 (reasoning / thinking / citations / logprobs / prompt caching / usage 细分如 cache_hit_input_tokens 等) **必须显式丢弃**, 不允许源协议独有字段以 `extra` 形式泄漏到 egress.

**为什么不要求 byte-exact**: 跨协议时 ingress wire 与 egress wire 是不同协议格式 (OpenAI Chat Completions JSON vs Anthropic Messages JSON), 字节层面本就不同. 契约只能落在"建模范围内语义保留".

**语义损失的显式清单** (人工审查项, 维护在 `src/codec/AGENTS.md`):
- 请求侧 reasoning **配置** 已建模并跨协议翻译 (roadmap A1 批次 1, 2026-09-29 精确化:
  `reasoning_effort` / `thinking` / `reasoning.effort` ↔ `IrRequest.reasoning`,
  投影有损 — Budget 连续→6档离散 / Adaptive→o 投影 Medium / Disabled→o 无字段);
  响应侧思考上下文 (reasoning_content / thinking blocks / reasoning items) 已建模
  (T7, 2026-09-29): 同协议保真 + a⇄r 与 o→a 经 sg-envelope 搬运 (细节见 STR-6
  跨协议处置; o→a = 2026-10-20 issue #2 用户裁决, 消除 T7 初裁的 o-origin 丢弃);
  剩余损失: 任何 origin 的 thinking/opaque 跨到 OpenAI Chat 时 opaque 丢弃
  (o 无容器, 正文保留为 reasoning_content) — 有 WARN 计数
  (`proxy/cross_proto.rs::count_reasoning_blocks`).
- **thinking 注入联动** (T6 用户裁决, 2026-09-30; 损失清单精确化, 不改 FWD-3 语义框架 —
  属第 1 层 "建模范围内语义保留" 的显式登记例外): 跨协议翻译**注入** thinking
  (IrReasoning 以 Effort/Budget/Adaptive 写出到 Anthropic) 时, 已建模的采样参数
  (`temperature`/`top_p`/`top_k`) **不翻译** (Anthropic "thinking × 非默认采样" 上游 400,
  网关增值注入不得引入回归); forced tool_choice (客户端显式意图) 优先 — 冲突时跳过
  thinking 注入 + WARN, 采样参数恢复翻译。同协议路径零触碰 (FWD-1 管辖, 等式不受影响)。
  配套缺省 max_tokens 合成 (正交预算: `thinking_budget + 4096`) 是注入语义的组成部分,
  非 "不算损失" 的缺省注入扩展。语义 SSOT 与决策依据 (竞品先例 cc-switch/LiteLLM) 见
  `docs/known-limitations.md` codec 节采样联动条目与 `codec::apply_thinking_linkage` 头注。
- citations / logprobs 不建模, 丢弃.
- prompt caching 字段不建模, 丢弃.
- usage 只保留 input/output 总数 + cache_read/cache_creation 4 个字段, 细分字段丢弃.
- Anthropic `disable_parallel_tool_use` 通过 tool_choice 载体映射, 语义脆弱.

**Properties**:
- `prop_cross_proto_modeled_fields_preserved`: 建模范围内的字段 (messages/tools/tool_use/tool_result/usage 总数/stop_reason/reasoning 配置) 跨协议 round-trip 后保留 — reasoning 等价断言用 `to_effort()` 投影 (映射已知有损: Budget 离散化/Adaptive→Medium/Disabled→o 无字段, 生成器域收窄到无损档, #356); 等价清单含 "新增 first-class 字段必须同步" 纪律注释. 🔁→`prop_cross_proto_modeled_fields_preserved_openai_to_anthropic` + `prop_cross_proto_modeled_fields_preserved_anthropic_to_openai` (`src/codec/fwd_cross_proto_property.rs`)
- `prop_cross_proto_stream_content_fidelity` (2026-09-15, 流式半段; 2026-09-23 起覆盖 Responses 任一侧): 跨协议流式翻译 (StreamTranslate 跨协议模式, 任意 chunk 切分含 1-byte) 内容保真 — text / tool input 拼接相等, tool_use id/name 保真, usage output_tokens 透传; wire 帧顺序合法性由确定性单测守卫 (双方向: Anthropic ingress 的 message_delta-before-message_stop + 跳过 block 配对, OpenAI ingress 的 content-before-finish_reason + restore 尾部及时冲刷). Responses 组合 (r→o / o→r / r→a / a→r + r→o 1-byte) 覆盖 Responses reader 状态机跨 chunk 稳定性 + Responses writer 有状态合成 (item+part 两帧 / done 族全量帧 / deferred stop). 🔁→`prop_cross_proto_stream_openai_to_anthropic` + `prop_cross_proto_stream_byte_by_byte_openai_to_anthropic` + `prop_cross_proto_stream_byte_by_byte_anthropic_to_openai` + `prop_cross_proto_stream_responses_to_openai` + `prop_cross_proto_stream_openai_to_responses` + `prop_cross_proto_stream_responses_to_anthropic` + `prop_cross_proto_stream_anthropic_to_responses` + `prop_cross_proto_stream_byte_by_byte_responses_to_openai` + `cross_proto_reasoning_block_yields_no_unpaired_block_stop` + `cross_proto_defers_message_stop_until_post_stop_usage` + `cross_proto_flushes_pending_stop_at_finish_without_usage_chunk` + `cross_proto_openai_ingress_flushes_skipped_block_tail_before_finish_reason`
- `prop_cross_proto_unmodeled_fields_explicitly_dropped`: 范围外字段 (如顶层 `reasoning_content` 配置对象) 不出现在 egress wire (T7 精确化后思考原文三方向均保留: o→a 经 envelope 搬运 (issue #2) / o→r summary 保留 / 其余同协议原生 — 均属 STR-6 建模范围; 本 property 守卫的是**顶层未建模字段 key 不泄漏**, 与思考正文建模正交). ✅
- `prop_cross_proto_thinking_budget_always_below_max_tokens` (T6 裁决②, 2026-09-30): 任意 IrReasoning × max_tokens 显隐组合, 经 seam 联动 (`codec::apply_thinking_linkage`, 与生产同一 SSOT) + Anthropic writer 后, egress wire 恒满足 `max_tokens ≥ 1` 且 `budget_tokens < max_tokens` (当 budget 存在) — 缺省路径由正交合成保证, 显式路径由 writer clamp 保证, `Budget(u32::MAX)` 病态值由 saturating_add + clamp 联合吸收; 域排除: 显式 max_tokens=0 (三协议 reader 均按 `n>0` 过滤视为缺省, 仅内部构造可达的 GIGO 病态输入) 不在生成域. ✅
- `prop_cross_proto_extra_cleared`: 跨协议路径下 ingress IR 的 extra 字段必须清空, 不允许源协议独有字段泄漏到 egress. ✅
- `prop_cross_proto_raw_tools_dropped_with_warn` (#321, 2026-10-18): 跨协议翻译丢弃 `IrTool::Raw` 条目 (hosted/custom/server tools 在目标协议无法表示 — 假翻译成空 schema function 是语义伪造, 丢弃 + WARN 更诚实) 且不泄漏到 egress wire; 丢弃收口在 `clear_wire_fidelity` (SSOT 清空点) — 同协议路径不经该函数, Raw verbatim 透传不受影响. 🔁→`prop_responses_to_chat_hosted_tools_dropped_cross_proto` + `cross_proto_hosted_tools_drop_warns`
- `prop_documented_semantic_loss_list`: 所有已知的语义损失点必须在 `src/codec/AGENTS.md` 显式列出 (人工审查项). ✅

### FWD-4 HTTP 语义透传 + 客户端响应与 record 累积分离

**陈述**: 除 hop-by-hop header 外, HTTP 语义 (method / status / headers / stream 模式) 透传. **客户端响应路径与 record 累积路径是两条独立路径**: 客户端响应永远流式透传无大小上限, record 累积受 `MAX_RESP_BODY_RECORD` (32 MiB) 上限保护.

**响应头超时分档 (#175; 默认值 2026-09-23 用户授权再放宽)**: send().await 的"响应头到达"超时按请求的 stream 语义分两档 — 显式 `stream=true` → TTFT 档 (`upstream_response_header_timeout_secs`); 其余 (含缺字段 / 非布尔 / 非 JSON, OpenAI/Anthropic/Responses 均默认非流式) → 整响应档 (`upstream_nonstream_response_header_timeout_secs`). 语义 SSOT = "显式顶层布尔 true 才算流式", 两处实现须保持等价: `proxy::helpers::requests_stream` (passthrough 路径, 字节扫描) 与 codec reader 的 stream 解析 (IR 路径, `ir.stream`). 已知盲区: Gemini `alt=sse` / Ollama 默认流式经 body 检测不可见, 落非流式档 (保守方向, 可接受).

**超时职责分工 (2026-09-23 用户裁决, 授权记录见对应 PR)**: 应用层超时 (响应头两档 + `upstream_stream_idle_timeout_secs`) 的角色是**防挂兜底** (默认统一 3600s, 保证 record 最终有终态), 不再兼任"正常时长上界" — 深度思考 / 大上下文 prefill / relay 伪流式 / 思考期静默均为合法慢, 误杀代价 = 3 倍账单 (上游已付 + 客户端零产出 + 重试重付). **连接活性的精确检测归 TCP keepalive** (`build_upstream_client` 显式设置 idle 15s + interval 15s + retries 3; Linux TCP_USER_TIMEOUT 30s 来自锁定的 reqwest 0.12.28 默认值, Linux 亚分钟级 ~45s 判死, macOS 的 reqwest 无此选项): 网络分区 / NAT 黑洞下探测包无响应 → 内核判死 → 网络错误 → 502, 活着的慢连接永不误伤; keepalive 探测不到的 "进程活着但死锁" 残余场景由 3600s 兜底. 建连超时 (15s) 量纲自信, 保持设紧. 历史: 流式档 60s / 非流式档 300s (#175) / idle 120s 均有误杀合法慢请求的事故记录.

**Properties**:
- `prop_status_code_preserved`: 上游响应 status code 透传给客户端 (任意 status, 含错误码). 🔁→`upstream_non_2xx_is_forwarded` (`tests/integration.rs`)
- `prop_headers_preserved_except_hop_by_hop`: 上游响应 header 透传, 除 RFC 7230 §6.1 定义的 hop-by-hop header 外不丢失. 正向半面 (#356): 任意自定义 header (非 hop-by-hop / 非 Connection-listed / 非 host·content-length) 全数保留含多值序 — 剥离向锚之外契约主断言的正向 property. 🔁→`sanitize_strips_hop_by_hop_and_host` + `strips_custom_connection_listed_header` + `prop_sanitize_preserves_arbitrary_custom_headers` (`src/proxy/helpers.rs`) + `forwards_custom_headers_verbatim_to_upstream` (`tests/integration.rs`)
- `prop_stream_mode_preserved`: 上游若返回 SSE/chunked, 客户端也以流式收到 (非 buffered). 🔁→`forwards_streaming_sse` (弱形式: 断言 chunk 语义透传, 未断言非 buffered 到达时序)
- `prop_client_response_not_capped_even_when_record_truncated`: 即使 record 累积超过 MAX_RESP_BODY_RECORD 被截断 (写入 TRUNCATED_BANNER), 客户端响应仍收到完整上游字节. 此契约禁止有人把 MAX_RESP_BODY_RECORD 改成"客户端响应上限" (会静默截断用户响应). 🔁→`fan_out_streaming_truncates_record_but_not_client_response` (`src/proxy/fan_out.rs`)
- `prop_header_timeout_matches_stream_semantics`: 响应头超时按 stream 语义选档 (显式 `stream=true` → TTFT 档; 缺字段 / 非布尔 / 非 JSON / 嵌套 stream → 整响应档), 且 504 错误消息内嵌实际生效的超时值. ✅ (选档本体同名单测; 畸形形态半句由同文件 `requests_stream_malformed_bodies_fall_back_to_nonstream` + `prop_requests_stream_strict_bool_gate` 守卫; "504 消息内嵌实际超时值" 半句由 🔁→`stream_request_still_killed_by_stream_timeout_with_observable_message` 覆盖)

### FWD-5 路由分发契约

**陈述**: URL = `/{proto_short}/{provider_id}/*path`. 未知 protocol / 未知 provider / 禁用 provider / 不支持的协议组合 必须返回明确错误码. provider 可能是**路由的** (Router 构造, `routes` 路由列表, #179 多规则化): dispatch 在**请求 body 收集后**提取顶层 `model` 字段, router 按**请求 model** 匹配路由并链式解析到链尾实体 provider — 解析是 per-request 的, 切换路由只影响新请求. ingress 协议由 URL 决定; egress 协议由链尾 Direct 实体的**选定端点**决定 (multi-endpoint, 2026-09-20 增补): Direct 条目可含多协议端点 (`endpoints` 有序数组, 每协议至多一条 — validate 强制; 数组序 = fallback 序), dispatch 经 `select_endpoint(ingress)` 选端点 (**D2**): ingress 精确匹配 → (该端点, exact) 同协议路径; 无匹配 → (首端点, fallback) 跨协议翻译 (单端点配置下行为与演进前逐字节一致); 空 endpoints (绕过 validate 的非法配置) → 503. Router 构造无 protocol 字段 (其 egress = 链尾实体的选定端点).

**路由选择** (`RouterProvider::select_route`): 启用 (`priority` 非 None) 且 model_pattern 匹配 in-flight model 的路由中 `priority` **最大**者; 同值并列按**列表出现顺序**取先者 (确定性 tie-break). model_pattern 是 model 名通配符: 仅 `*` 是元字符 (匹配任意串, 含空串), 其余字符字面匹配 (大小写敏感). **model 重写 pipeline 语义** (`resolve_route`): 命中路由的 `upstream_model` 为 Some 时改写**立即生效** — in-flight model 被改写, 后续跳 router 按改写后的 model 匹配路由; 多跳重写后者覆盖前者; `ResolvedRoute.model_rewrite` = 最后一次命中的 route.upstream_model (全链未配置 = 透传客户端 model).

**路由错误语义** (全部 503, message 只含 provider id / model 名 + reason 枚举, SEC-2 同型): 无匹配路由 (NoMatch — 启用路由中无 model_pattern 匹配请求 model) / 链上目标缺失 (Missing, 含被 decision-disabled 排除) / 链上目标 entry-level disabled (Disabled) / 成环 (Cycle, `resolve_route` visited-set 运行时兜底, 有限步终止). 悬空 `target` 写入放行 (创建顺序无关), 运行时 503 兜底; upsert 侧环检查 (`would_cycle`) 的边集 = 所有**启用**路由的 `target` (禁用路由不构成边), 任一分支成环 → 400.

**Properties**:
- `prop_unknown_protocol_returns_404`: 未知 proto_short → 404 not_found. 🔁→`unknown_protocol_returns_404` (`tests/integration.rs`)
- `prop_unknown_provider_returns_404`: 未知 provider_id → 404 not_found. 🔁→`unknown_provider_returns_404` (`tests/integration.rs`)
- `prop_disabled_provider_returns_503`: provider.enabled=false → 503 unavailable. 🔁→`disabled_provider_returns_503` (`tests/integration.rs`)
- `prop_cross_proto_streaming_responses_translates` (2026-09-23 翻转; 前身 `prop_cross_proto_streaming_responses_returns_501` 随 Responses 流式 writer 落地 + proxy 501 门解除作废): 跨协议 + stream=true 含 **Responses 任一侧** → 200 流式翻译 (StreamTranslate 跨协议模式, 不再 501) — Responses ingress 侧客户端收到合法 Responses SSE (response.created 开头 / response.completed 结尾, 无 [DONE]), OpenAI/Anthropic ingress 侧收到各自原生终止符; 文本与 usage 总数保真. 🔁→`cross_protocol_streaming_translates_responses_ingress_from_openai_upstream` + `cross_protocol_streaming_translates_openai_ingress_from_responses_upstream` + `cross_protocol_streaming_translates_anthropic_ingress_from_responses_upstream` (`tests/integration.rs`)
- `prop_unsupported_codec_returns_501`: Gemini/Ollama 跨协议 → 501 (codec 未覆盖). 🔁→`cross_protocol_unknown_pair_returns_501` (`tests/integration.rs`)
- `prop_internal_url_404_no_forward`: `/api/*` 未匹配子路径 → 404, 绝不进入 forward (防止内部 URL 泄漏到上游; 同 SEC-6 的 property 名). 🔁→`web_namespace_not_forwarded_to_upstream` + `unmatched_path_returns_404` (`tests/integration.rs`)
- `prop_route_resolution_per_request` (#179): 路由 provider 的路由解析是 per-request 的 (body 收集后携带本请求 model) — 修改路由 / 切换指向只影响新请求, in-flight 请求按已解析目标完成; 每轮 record 的 upstream_id 如实记录该轮实际归属, 历史轮次不随切换改写. 🔁→`router_provider_switches_routes_mid_session` (`tests/integration.rs`)
- `prop_router_request_model_extraction` (#179): 路由匹配的输入 model 取自请求 body 的 **JSON 顶层** string `model` 字段; 非 JSON / 顶层非 object / 无字段 / 非 string / 空 body → `""` (此时仅 `*` 类 model_pattern 可命中); 嵌套结构 (如 `messages` 内) 的 model 不误取. 🔁→`router_routes_route_by_model` (`tests/integration.rs`) + `request_model_extracts_top_level_string` / `request_model_nested_model_not_picked_up` / `request_model_malformed_bodies_fall_back_to_empty` (`src/proxy/helpers.rs`)
- `prop_router_pattern_wildcard_semantics` (#179): model_pattern 通配语义: 仅 `*` 是元字符 (匹配任意串, 含空串), 其余字符字面匹配 (大小写敏感); `"*"` 匹配一切; 连续 `**` 折叠为单个 `*`; 无 `*` 的 model_pattern 退化为全等比较. 🔁→`prop_wildcard_split_pattern_matches_concat` + `prop_wildcard_star_matches_anything` (`src/provider.rs` proptest) + `wildcard_match_star_matches_all_including_empty` / `wildcard_match_consecutive_stars_collapse` (确定性边界用例)
- `prop_router_rule_priority_ordering` (#179; ID 保留 rules→routes 重命名前的历史命名): 路由选择 = 启用路由中 model_pattern 匹配者的 priority 最大者; 同值并列按列表出现顺序取先者 (确定性 tie-break). 🔁→`router_routes_priority_decides_winner` (`tests/integration.rs`) + `select_route_highest_priority_wins` / `select_route_tie_breaks_by_list_order` (`src/provider.rs`)
- `prop_router_disabled_rule_skipped` (#179; ID 保留 rules→routes 重命名前的历史命名): `priority = None` 的路由**禁用** — 不参与匹配 (让位给列表中更后的通配路由), 也不构成环检查边集. 🔁→`router_routes_disabled_route_skipped` (`tests/integration.rs`) + `select_route_skips_disabled_routes` (`src/provider.rs`)
- `prop_router_no_match_returns_503` (#179): router 的启用路由中无 model_pattern 匹配请求 model → 503, message 形如 `router provider '{id}' has no route matching model '{model}'` (只含 id + model 名, SEC-2 同型). 🔁→`router_routes_no_match_returns_503` (`tests/integration.rs`) + `resolve_route_no_matching_route` (`src/provider.rs`)
- `prop_route_broken_returns_503` (#179): 链上目标缺失 / entry-level disabled / 成环 → 503, message 只含 provider id 与 reason 枚举 (SEC-2 同型, 无 secret). 🔁→`router_provider_dangling_returns_503` + `router_provider_disabled_target_returns_503` (`tests/integration.rs`) + `resolve_route_missing_target` / `resolve_route_disabled_target` / `resolve_route_detects_cycles` (`src/provider.rs`)
- `prop_route_cycle_termination` (#179): 任意 route 图 (含环 / 悬空 / 自环), `resolve_route` 有限步返回 (Ok ⇒ 链尾必为 Direct 构造 — #187 起由 `ResolvedRoute.provider: DirectProvider` 类型保证, proptest 断言随之弱化为纯终止性). 🔁→`prop_resolve_route_terminates_on_random_graphs` (`src/provider.rs`, proptest; 生成器覆盖环与悬空)
- `prop_route_cycle_rejected_at_upsert` (#179): upsert 形成环 (含自环) → 400 validation; 环检查边集 = **启用**路由的 `target` (禁用路由不构成边; 汇聚型 diamond 分支不误报); 悬空目标放行 (创建顺序无关, 运行时 503 兜底). 🔁→`router_provider_cycle_upsert_rejected` (`tests/integration.rs`) + `would_cycle_rejects_indirect_cycle` / `would_cycle_updates_entry_in_place` / `would_cycle_checks_every_enabled_route_branch` / `would_cycle_diamond_convergence_is_not_a_cycle` / `validate_router_semantics` (`src/provider.rs`)
- `prop_upstream_id_observable` (#179): 每轮 record 携带 upstream_id = 路由链解析后的链尾实体 provider id (非路由请求 = URL provider id), 经 NodeView / TimelineRound / ForwardRecord 暴露给 WebUI. 🔁→`router_provider_switches_routes_mid_session` (`tests/integration.rs`, latest_upstream_id 断言)
- `prop_model_rewrite_pipeline_feeds_next_hop` (#183; 2026-08-25 前身 `prop_model_override_first_hop_wins` 已随 first-wins 语义作废): 命中路由的 `upstream_model` 重写对**下一跳路由**可见 — in-flight model 被改写后, 后续 router 按改写后的 model 匹配路由 (pipeline 语义, 非 first-wins). 🔁→`resolve_route_model_rewrite_pipeline_feeds_next_hop` (`src/provider.rs`)
- `prop_model_rewrite_later_overrides_earlier` (#183): 多跳命中携带 `upstream_model` 的路由时, 后者重写值覆盖前者 — `ResolvedRoute.model_rewrite` = 最后一次命中; 全链未配置 = 透传客户端 model. 🔁→`resolve_route_later_rewrite_overrides_earlier` (`src/provider.rs`)
- `prop_model_rewrite_injects_into_egress_ir` (#183; 2026-08-25 前名 `prop_model_override_injects_into_egress_ir`): 路由 upstream_model 重写生效且 codec 可用时, egress IR 的 model 字段被无条件改写为重写值 (客户端 body 缺 model 字段亦注入); 无-secret 请求因重写强制走 IR 路径 (不再字节直传). 🔁→`model_rewrite_reaches_upstream` + `model_rewrite_no_secret_forces_ir_path` + `model_rewrite_switch_via_put` (`tests/integration.rs`)
- `prop_model_rewrite_no_codec_passthrough` (#183; 2026-08-25 前名 `prop_model_override_no_codec_passthrough`): 无 codec 协议 (Gemini/Ollama) + 路由 upstream_model 重写 → 不改写 body, 字节透传 + WARN (与 "codec 缺失 + secrets" 降级同型). 🔁→`model_rewrite_gemini_passthrough_unrewritten` (`tests/integration.rs`)
- `prop_endpoint_selection_membership_and_exactness` (multi-endpoint D2, 2026-09-20): 对任意 endpoints (协议唯一, 可空 — 空 = 绕过 validate 的非法配置) 与任意 ingress: `select_endpoint(ingress)` 要么 None (仅当空), 要么 `(e, exact)` 且 e ∈ endpoints ∧ `exact ⟺ ∃ x ∈ endpoints. x.protocol == ingress` (双向蕴含) ∧ exact 时 e 为列表序首个匹配者 ∧ ¬exact 时 e == 首端点 (fallback 序, **声明序**而非协议位阶). dispatch 层的外部可观察形态 (同协议 byte-exact 透传 / fallback 翻译到首端点 / 空 503; router 链尾与 pool 成员同型) 由 e2e 锚定. 🔁→`prop_select_endpoint_membership_exactness_fallback` (`src/provider.rs` proptest; 生成器覆盖 多端点/单端点/无匹配 ingress/空数组 + 子集随机排列) + `multi_endpoint_dual_ingress_same_proto_byte_exact` + `multi_endpoint_fallback_cross_proto_to_first_endpoint` + `multi_endpoint_fallback_uses_declaration_order_not_protocol_rank` + `router_tail_multi_endpoint_selects_endpoint_by_ingress` + `pool_member_multi_endpoint_selects_endpoint_by_ingress` (`tests/integration.rs`)

### FWD-6 Provider 鉴权注入

**陈述**: secret-guard 用 provider 配置的 api_key 覆盖客户端可能误传的 auth header, 注入对应协议的 auth header. 发往上游的请求**只含 ingress 协议对应的 auth header**, 其他协议的 auth header (`Authorization` / `x-api-key` / `x-goog-api-key` 三者中非 ingress 的两个) 必须剥离.

**Properties**:
- `prop_only_ingress_protocol_auth_header_sent`: 发往上游的请求只含 ingress 协议对应的 auth header, 非 ingress 协议的 auth header 被剥离 (避免客户端误传对手协议 header 干扰上游). 🔁→`apply_provider_auth_strips_competing_headers` (`src/proxy/auth.rs`)
- `prop_correct_auth_injected_per_protocol`: OpenAI/Ollama → `Authorization: Bearer`; Anthropic → `x-api-key`; Gemini → `x-goog-api-key`. 🔁→`provider_api_key_overrides_client_auth` (OpenAI Bearer) + `anthropic_provider_uses_x_api_key`; Gemini `x-goog-api-key` 注入无专项
- `prop_api_key_two_sources_resolved`: api_key 来自 `api_key` (直接值) 或 `api_key_file` (运行时读文件) 任一来源, 解析为同一 effective value. 🔁→`provider_api_key_file_reads_secret_from_path` + `provider_api_key_file_missing_falls_through_to_no_auth` + `put_static_fork_null_api_key_inherits_api_key_file`

### FWD-7 Router provider 模型列表本地合成 (GET /models, #196)

**陈述**: router provider (`ProviderKind::Router`) 的模型列表类 GET 请求 (按 ingress 协议: o/r/a 的 `/models` 与 `/v1/models`; g 另含 `/v1beta/models`; l 的 `/api/tags`; query 参数忽略, rest 前导 `/` 形态容错) 在 dispatch 内**本地终结**, 不进转发链 (无 body 收集 / 无路由解析 / 无 DAG 记录 — D5)。响应 = **别名清单 ∪ 过滤后的上游模型清单**:

- **别名段** (N2): 启用路由中不含 `*` 的 model_pattern (exact pattern), 按路由表序去重; 经 `resolve_route` 校验**可解析**才广告 (D2: advertised ⇒ resolvable)。
- **合并段** (N1): `advertise(M) ⟺ resolve_route(router, M) = (T, E) ∧ E ∈ cached(T)` — E = 链上生效的 `model_rewrite` ∨ M; **广告名是 M** (客户端可寻址名), 不是 E。列表序 = 可达 Direct 的 walk 序 (DFS 按路由表序首达; 悬空 / disabled target 分支终止不贡献) × 各 provider 清单的**上游响应数组序**, 跨 provider 及与别名段去重。
- **N6 顶层 wildcard gate**: 被查询 router 的**启用**路由中存在含 `*` 的 model_pattern 才 fetch+merge; 否则只返回别名 (**零上游请求**)。gate 只看顶层 (不看链上更深处) — exact-only 顶层 ⇒ 准入名 ⊆ 别名集 ⇒ merge 贡献 ≡ ∅。顺带修复 exact-only router 对 GET /models 的历史 503 (GET 无 body → `request_model=""` → NoMatch)。
- **上游清单缓存** (N3/N4): per-(Direct-provider, 选定端点 egress 协议) 条目 (`{models, fetched_at, common_uri_hit}`; multi-endpoint 增补 2026-09-20: 缓存键 = (provider id, `select_endpoint(ingress)` 选定端点的协议) — 不同 ingress 入口对同一 Direct 各自缓存各自清单, 广告的模型必须真能被该入口的服务端点提供; 单端点配置下 egress 恒一, 键退化为裸 id), union 查询时现算 (不做 flat union 缓存); TTL 300s 常量 (不进配置); serve-stale-on-error (刷新失败保留旧数据); single-flight (持缓存锁串行 refresh, 等锁者读新鲜缓存); 懒加载 (首个查询触发 fetch); **失败退避** (fetch 失败后 30s 常量窗口内的过期/从未成功条目不再重试 — 窗口内查询立即 serve stale 或无贡献, 不阻塞不占锁重试, 防 dead target 逐查询阻塞 × 全局锁串行的可用性放大)。fetch 端点选择与 dispatch 转发路径**同一语义** (`select_endpoint(ingress)`: 精确匹配 ingress 协议的端点, 无匹配 → 首端点, D2), 按选定端点的 egress 协议请求 (单端点配置下 = 目标 provider 自身 protocol): o/a/r → `{base_url}{common_uri}/models` `{data:[{id}]}` — common_uri 候选序 = `DirectProvider.common_uri` (detect 固化, fast path) > 缓存 `common_uri_hit` > 默认序 `["/v1", ""]`, **仅 404|405 触发下一候选** (懒回退, 2026-09-19 修订 / 2026-10-21 授权 #361 — §99), 命中值记进 `common_uri_hit` 供下轮 fast path; g → `/v1beta/models` `{models:[{name:"models/X"}]}` (剥前缀); l → `/api/tags` `{models:[{name}]}`。
- **ROB (best-effort 永不 fail 查询)**: 上游 fetch 失败 / 超时 (10s) / 非 2xx / 响应畸形 → 该 provider 跳过 + warn (只含 provider id + reason, 永不含 key/secret), 查询仍 200 (从未成功过则该 provider 无贡献 → 仅别名)。
- **N5**: 所有条目 `owned_by: "router"` (统一, 不泄漏内部 provider id)。
- **D1**: wildcard pattern 本身不列入响应 (其覆盖的真实模型名经 merge 自然出现)。
- **D6 (回归守卫)**: Direct provider 的模型列表请求**不进此路径**, 透传行为完全不变 (byte-exact, 不进缓存)。
- **锁纪律**: walk 可达集快照 (触碰 ProviderTable 读锁) 必须在持有缓存 Mutex 之前完成 (持缓存锁跨 await 期间不得再取 ProviderTable 读锁)。实现级锁纪律的完整 SSOT (含 api_key 锁外预解析, #196 review L2) 见 `src/proxy/models.rs` 模块头 "锁纪律" 段。

**Properties**:
- `prop_router_models_advertise_matches_cached_oracle` (#196): 以缓存快照为 oracle, 合并段广告集恰为 {M ∈ ∪cached : resolve_route(M)=(T,E) ∧ E ∈ cached(T)}; 三边界成立 — 遮蔽 (更高 priority 路由夺走但目标清单无该名 → 过滤) / 重写 (判定看 egress E 是否在目标清单, 不看 M) / 解析失败 (NoMatch / 悬空 / 环 → 不广告); 列表序 = 别名 (路由表序) → walk 序 × 上游响应数组序, 全程去重。🔁→`router_models_default_plan_merge` + `n1_shadowing_and_fallback_boundaries` + `n1_rewrite_judges_egress_model_not_client_model` + `n1_broken_chain_not_advertised`
- `prop_router_models_exact_only_zero_fetch` (#196, N6): exact-only router (启用路由均无 `*`) 的 /models 查询**零上游请求** (上游 mock 命中数为 0), 响应只含别名。🔁→`router_models_exact_only_skips_upstream` + `advertised_names_exact_only_returns_aliases_without_merge`
- `prop_router_models_fetch_never_fails_query` (#196, ROB): 上游 fetch 失败 (非 2xx / 超时 / 畸形) 时 /models 查询仍 200 — 从未成功过则仅别名; 曾成功且 TTL 过期后刷新失败则 serve-stale 旧数据; TTL 过期后上游恢复则重新 fetch 覆盖。🔁→`router_models_upstream_error_serves_aliases_only` + `model_list_cache_stale_on_error_and_refresh_after_ttl`
- `prop_router_models_fetch_failure_backoff` (#196, N4/M1): fetch 失败后的退避窗口 (30s 常量) 内, 过期/从未成功的条目**不再重试** — 窗口内后续查询立即 serve stale (或无贡献), 上游恰命中一次失败请求; 窗口过后允许重试 (上游恢复则拿到数据)。🔁→`model_list_cache_failure_backoff_blocks_retry_within_window`
- `prop_router_models_single_flight` (#196, N4/M2): 并发 /models 查询 (首个 fetch 进行中到达第二个) 对同一 provider 的上游只发起**一次** fetch (等锁者随后读新鲜缓存, 不 stampede), 两查询响应一致。🔁→`router_models_single_flight_under_concurrency`
- `prop_direct_models_passthrough_unchanged` (#196, D6 回归): Direct provider 的 GET /models 仍上游字节原样透传 (byte-exact), 且不进 router 的清单缓存 (每次查询都触达上游)。🔁→`direct_provider_models_passthrough_byte_exact`
- `prop_router_models_alias_advertised_implies_resolvable` (#196, D2): 出现在响应别名段的 exact pattern 必可经 resolve_route 完整解析 (悬空 / 链上 NoMatch / disabled target 的 pattern 不广告); 禁用路由与 wildcard pattern 不进别名段。🔁→`alias_names_requires_full_chain_resolvable` + `alias_names_order_dedup_skip_disabled_and_wildcard`
- `prop_router_models_no_dag_records` (#196, D5): /models 本地终结与上游 cache-fill fetch 均不产生 DAG session / node (查询后 /api/sessions total=0)。🔁→`router_models_default_plan_merge`
- `prop_router_models_cache_keyed_by_egress_protocol` (multi-endpoint, 2026-09-20): 上游清单缓存条目键控 (provider id, 选定端点 egress 协议) — 不同 ingress 入口对同一 Direct provider 各自缓存各自清单: 同一入口 TTL 内重复查询零上游请求 (N4 复用), 另一入口的首次查询触发其各自端点的独立 fetch (不共享条目, 清单不串台)。🔁→`router_models_multi_endpoint_cache_per_ingress` (`tests/router_models.rs`) + `model_list_cache_keyed_by_id_and_egress_protocol` (`src/proxy/models.rs`)
- `prop_router_models_fetch_selects_endpoint_by_ingress` (multi-endpoint, 2026-09-20): /models 的上游 fetch 端点选择与 dispatch 转发路径同一语义 (`select_endpoint(ingress)`): ingress 精确匹配 → 该端点 + 其 egress 协议方言的请求 (anthropic 端点 fetch 带 anthropic-version header); 无匹配 → 首端点 (D2)。🔁→`router_models_multi_endpoint_cache_per_ingress` (match_header 锁定 egress 方言) + `router_tail_multi_endpoint_selects_endpoint_by_ingress` + `pool_member_multi_endpoint_selects_endpoint_by_ingress` (`tests/integration.rs`, dispatch 层同型语义)

### FWD-8 graceful shutdown drain 语义 (#365, 2026-10-20)

**陈述**: SIGTERM / Ctrl-C 到达后: ① 停止接受新连接; ② 置 shutdown flag (watch channel) 唤醒无限长流 (`/api/events` SSE 等 — 否则 drain 挂起); ③ 已建立的在途连接 **drain 到完成** — 客户端收到完整响应后进程才退出 (exit 0)。drain 无独立超时上限: 防挂职责归上游超时体系 (FWD-4 "超时职责分工"), drain 只是等待。drain 完成后 serve 返回前执行 usage 尾批落库屏障 (USAGE-8)。实现: `server.rs::serve` (`with_graceful_shutdown` + watch flag 两段式)。

**Properties**:
- `prop_sigterm_drains_inflight_request`: 上游慢响应 (2s) 请求在途时发 SIGTERM → 客户端仍收到完整 200 响应 (body 完整) 且进程 exit 0 (非 kill 退出)。🔁→`sigterm_drains_inflight_request_to_completion` (`tests/shutdown_drain.rs`, 真实二进制端到端)
- `prop_shutdown_flag_wakes_infinite_streams`: shutdown flag 置位 → SSE 无限长流限时结束 (drain 不被挂起的前置)。🔁→`sse_events_stream_ends_on_shutdown_flag` (`tests/integration.rs`)

---

## 2. RED: Redact / Restore

> 信任域 A. secret-guard 的核心安全功能. 来自原 C1-C7 契约.
> **独立形式化** (不因被 FWD-1 覆盖而省略, 见 §0.4 冗余覆盖原则).

### RED-1 mock 非空性

**陈述**: 每个 mock 必须非空, 且满足其 `GenSpec` 的 prefix/charset/length 约束.

> **叶子定义注记 (T7, 2026-09-29)**: redact 扫描的 "字符串叶子" 按设计**排除** thinking 族 provider opaque (`Reasoning.opaque` / `ReasoningContent.opaque` — signature/密文非明文, 见 `src/codec/thinking.rs` 安全链注记: envelope 打包在 writer 侧 post-redact, 解包在 reader 侧 pre-redact, 解包文本以 text/summary 叶子身份进入本扫描集)。这不是遗漏, 勿 "修复"。

**Properties**:
- `prop_mock_non_empty`: 对任意 (secret, strategy), 生成的 mock 非空. ✅
- `prop_mock_matches_gen_spec_charset`: mock 字符全部来自 gen_spec.charset ∪ gen_spec.prefix. ✅
- `prop_mock_length_in_range`: mock 长度 ∈ gen_spec.length_range. ✅ (长度含 prefix — 与 mock::spec `body_length_range` 归一化语义一致)

### RED-2 上下文唯一性 (in-context uniqueness)

**陈述**: 一次 `redact_ir` 调用内, 每个 mock 必须不出现在 pre-replace IR 中 (traverse IR 检查), 也不出现在已分配 mock 集合中.

**Properties**:
- `prop_mock_not_in_pre_redact_ir`: 对任意 (ir, secret), gen 出的 mock 不在 ir 的任何字符串叶子中. ✅
- `prop_mock_not_in_allocated`: 一次 redact_ir 调用内, 不同 secret 得到不同 mock. 🔁→`prop_redact_produces_distinct_mocks` (`src/redact.rs`; N secret → N mock 即 "不在已分配集合"的加强形式)

### RED-3 前缀缓存友好性 (确定性)

**陈述**: redact 不应无必要改变 request body 字节. 同一 (policy, OriginRecord, seed) 三元组 → 同一 RedactionMap.

**例外场景 (裁决, #143)**: pre-replace IR 已含该 secret 的**旧 mock** 时, 允许 (且实质必然, counter 候选哈希碰撞概率 ~26⁻ᴸ 可忽略 — "实质确定性" 术语先例见 RED-5) 生成不同 mock (probing counter 推进换候选). 现实触发路径: 上游响应 parse 失败 → fallback 透传含 mock 的字节 (根 AGENTS.md "已知限制") → 客户端把 mock 回传进历史 → 下一轮 IR 含旧 mock.

**裁决理由**: 若复用旧 mock, restore 会把历史中自然出现的旧 mock 错替成 real, 破坏 RED-6 round-trip — RED-2 (in-context uniqueness) 保护 restore 正确性**优先于** RED-3 缓存稳定性. 后果是 token 缓存费用 (经济性), 非 secret 泄漏 (安全性). 例外路径仍确定性 (counter 推进可复现); 若旧 mock 消失, mock 回退 counter=0 候选 (跨轮振荡是本裁决的已知代价).

**Properties**:
- `prop_c3_redact_ir_idempotent`: 对同一 (IrRequest, SecretTable, init_seed), 两次 `redact_ir` 产出语义相等的 RedactionMap. (legacy C3 命名) ✅ `src/redact.rs::prop_c3_redact_ir_idempotent`.
- `prop_same_policy_same_messages_same_mock`: 在多轮对话中 (IR 前缀增长, 历史不含旧 mock), 同一 secret 得到同一 mock (mock 在会话全程稳定, 前缀缓存友好核心声明). ✅ `src/redact.rs::prop_same_policy_same_messages_same_mock` + 多 secret 交互变体 `prop_same_policy_same_messages_same_mock_multi_secret`.
- `prop_policy_change_invalidates_all_mocks`: policy 变动 (添加/删除/编辑任一 secret) 改变 init_seed → 所有 mock 变化 (此为 per-request seed 模型的已知代价). ✅ `src/redact.rs::prop_policy_change_invalidates_all_mocks`.
- `prop_mock_changes_when_ir_contains_old_mock_exception`: 例外场景锁定 — IR 含旧 mock 时新 mock 实质必然不同 (碰撞概率可忽略), 但 RED-2 (新 mock 不在 pre-replace IR) + RED-6 (round-trip 恒等, 旧 mock 不被触碰) + 确定性仍成立. ✅ `src/redact.rs::prop_mock_changes_when_ir_contains_old_mock_exception`.

### RED-4 单射性 + 降级 (可配置: fail_open / fail_closed)

**陈述**: 一次 `redact_ir` 内不同 secret → 不同 mock. 极端弱配置下探测耗尽时的降级行为由 `[redact] on_probe_exhausted` 配置 (默认 `fail_closed`, SEC-10 降级偏安全 — 2026-09 翻转, 见 §99). 注: 弱配置 (手动 gen_spec 候选空间 < 2^20 / redact 短 real < 4 chars) 自 2026-10-21 起在配置期被 fail-fast 拒绝 (RED-9 "配置期弱配置拒绝", #383 方案 D) — 本契约的耗尽触发面残余 = 仅空间达标但对抗构造的 IR:

- **fail_closed (默认)**: **拒绝转发整个请求** (proxy 返回 503, body 的变量部分只含 secret id + reason 枚举, 不含 secret 明文), 防止 secret 泄露到 LLM provider.
- **fail_open (显式 opt-in, 历史行为)**: **跳过该 secret** (原样发往上游) 而非 panic, 优先保进程存活.

**Properties**:
- `prop_distinct_secrets_distinct_mocks`: 对 N 个不同 secret, 得到 N 个不同 mock. ✅ `src/redact.rs::prop_distinct_secrets_distinct_mocks` + `prop_redact_produces_distinct_mocks`.
- `prop_probing_exhausted_skips_not_panics` (fail_open 模式下): 弱配置 (charset=1 char, length=1) 耗尽候选时, 跳过该 secret, 进程存活. 🔁→`redact_ir_skips_secret_when_probing_exhausted_instead_of_panicking` + `redact_ir_checked_fail_open_skips_exhausted_secret` + `redact_ir_legacy_remains_fail_open_after_refactor` (`src/redact.rs`)
- `prop_probing_exhausted_fail_closed_refuses_forward` (fail_closed 模式下): 弱配置 + 对抗性 IR 耗尽候选时, 返回 503 + 上游未被调用 + 503 body 无 secret 明文 (载荷卫生交叉引用 SEC-2 — fail_closed 使 RedactError 首次在转发路径可达, SEC-2 重要性上升). 🔁→`fail_closed_mode_returns_503_when_probing_exhausted` (`tests/integration.rs`) + `redact_ir_checked_fail_closed_returns_err_on_exhaustion` 系列 (`src/redact.rs`)
- `prop_redact_error_never_carries_secret_value`: RedactError 只携带 secret_id + reason, 不含 secret 明文. 🔁→`redaction_map_insert_collision_returns_err_without_leaking_secret` + `prop_redact_error_debug_no_secret_leak` (`src/redact.rs`; SEC-2 property 形式化)

### RED-5 mock 不含 real_secret 子串 (实质确定性)

**陈述**: mock 不含 real_secret 的 ≥ `k(L)=max(4, ⌈L/3⌉)` 字符连续子串. 阈值随 secret 长度 L 自适应 (短 secret 强保护, 长 secret 弱保护, 信息泄露率上界 ~36%).

> **公开格式子串豁免 (2026-10, category-aware shape 精确化; #410 扩展 Email)**:
> SecretShape 的公开结构段 — PublicPrefixed 的白名单前缀 (sk-/ghp_/AKIA...,
> `src/mock/shape.rs` 的 `PUBLIC_KEY_PREFIXES`) / Pem 的 BEGIN/END 边界行 / Email 的
> `@domain` 白名单域名段 (`src/mock/shape.rs` 的 `EMAIL_DOMAINS`) — 是 real 中**信息量
> 为零的公开格式串** (业界约定, 非 secret 内容), mock 复用它们不泄露任何 secret
> 信息. C5 检查 (`src/mock/candidate.rs` 的 `c5_violated`) 在窗口比较前剥离 mock 的公开段
> (Email 剥离 `@domain` 后缀, 仅查 local 段), 随机部分照常做 ≥k 子串窗口检查
> (Auto 模式重试链语义不变). 豁免只覆盖公开段本身: 随机部分撞上 real 任意 ≥k 窗口
> 仍算违反. **手动配置的 Email domain 必须 ∈ 白名单** (`GenSpec::validate` 强制,
> #410 — 防 "固定段夹带真值并整段豁免" 的绕过面, 同 PublicPrefixed 白名单约束).
> Phone 的骨架分隔符与 Username 的名字池无需豁免 (分隔符单字符 < k 阈值; 名字池
> 是公开常量数据, 非 real 派生). **Phone 已知边界 — 连续分隔符链 ≥ k** (#410
> review 登记于 known-limitations): real 含 ≥k(L) 的连续分隔符 (如 `"----1234567"`)
> 时骨架 literal 段自身是 real 的违规窗口 — 每个候选恒 C5 violated, 重试链
> (C5_INTERNAL_RETRIES) 耗尽后按 safety-bound 语义返回最后候选 (mock 与 real
> 共享该分隔符链 — 骨架保持本就是 Phone shape 的设计目的, 泄露面为零信息格式串);
> 行为可接受, 代价是白跑一轮重试链 (mock::candidate `c5_violated` 头注释的既有登记).

**Properties**:
- `prop_no_real_substring_ascii`: 对任意 ASCII secret, mock 不含其 ≥ k(L) 子串. 🔁→`prop_no_real_substring` (`src/redact.rs`) + `prop_c5_gen_candidate_auto_body_no_real_substring` (`src/mock/candidate.rs`)
- `prop_no_real_substring_multibyte`: 对任意 UTF-8 secret (中文/emoji), 同上, char-level 而非 byte-level. ✅
- `prop_c5_auto_mode_deterministic`: Auto 模式下, 内部重试链 (C5_INTERNAL_RETRIES=10000) 使失败概率 ~(1e-5)^10000 ≈ 0, 实质等价于确定性契约. ✅
- `prop_c5_fixed_mode_validated_on_upsert`: Fixed 模式 / 用户 prefix 在 `validate_against_real` (upsert 时) 校验, 不合格的 secret 拒绝入库. 🔁→`mock_strategy_validate_against_real_rejects_fixed_equals_real` 等 mock::mod validate 组 (upsert 链路经 `SecretEntry::validate_and_resolve` 调用)
- `prop_secret_with_mock_prefix_rejected`: secret value 含 `global_mock_prefix` 时被 `validate_value` 拒绝 (前缀非空时生效). 🔁→`validate_value_rejects_short_pua_and_mock_prefix` (`src/secrets.rs`) + `validate_value_rejects_mock_prefix` (`tests/integration.rs`)
- `prop_category_shape_mock_equal_length` (2026-10, category-aware shape; #410 扩展: category 值域 9 (含 Email/Phone/Username), kind 定向构造 7 (含 email/phone/username 形态) — 等长 + shape-aware C5 对新形状同样成立): 对任意 (category, real) 含定向构造的 PEM/JWT/公开前缀/email/phone/username 形态, Auto infer + `gen_candidate` 的 mock 总字符数 == real 总字符数 (等长不变量 — wire 字节量无扰动), 且 shape-aware C5 (公开段豁免后随机部分无 ≥k 子串) 成立. ✅ `src/mock/candidate.rs` (+ shape 单元组 (跨 `src/mock/{candidate,shape,spec}.rs`): `pem_mock_is_structured_and_equal_length` / `pem_mock_c5_exemption_covers_boundary_lines_only` / `jwt_mock_is_three_segment_and_equal_length` / `public_prefixed_mock_keeps_prefix_and_equal_length` / `email_mock_is_structured_and_equal_length` / `email_mock_c5_exemption_covers_domain_only` / `phone_mock_preserves_skeleton_and_equal_length` / `username_mock_is_name_like_and_equal_length` / `shape_infer_email_not_gated_by_category` / `shape_infer_space_fallbacks_to_plain` / `validate_email_domain_must_be_whitelisted_and_single_point` / `validate_phone_skeleton_and_digits_only_charset` / `validate_username_accepts_range_lengths` / `username_mock_manual_range_length_within_bounds` / `secret_category_all_covers_email_phone_username`; RED-6 交叉: `pem_secret_structured_mock_round_trip` `src/redact.rs`)

### RED-6 可逆性 (round-trip identity, 非流式)

**陈述**: `restore_ir_response(redact_ir(req).0)` 后 IR 语义等价于原 IR. redact + restore 是可逆双射 (real ↔ mock 一一对应).

**Properties**:
- `prop_round_trip_identity_text`: text block 中 secret 的 round-trip identity. 🔁→`prop_round_trip_identity` (`src/redact.rs`, text 场景)
- `prop_round_trip_identity_tool_use_input`: tool_use input JSON 中 secret 的 round-trip identity. 🔁→`prop_response_tool_use_input_restored` (`src/redact.rs`)
- `prop_round_trip_identity_tool_result`: tool_result 嵌套 text 中 secret 的 round-trip identity. 🔁→`prop_round_trip_identity_all_positions` (`src/redact.rs`)
- `prop_round_trip_identity_system`: system prompt 中 secret 的 round-trip identity. 🔁→`prop_round_trip_identity_all_positions` (`src/redact.rs`)
- `prop_round_trip_identity_extra`: extra 字段 (未建模 JSON) 中 secret 的 round-trip identity. ✅
- `prop_round_trip_identity_multi_secret`: 多 secret (1..10) 同时出现的 round-trip identity. 🔁→`prop_multi_secret_round_trip` + `prop_response_multi_secret_round_trip` (`src/redact.rs`)
- `prop_round_trip_identity_repeated_secret`: 同 secret 在多字段重复出现的 round-trip identity. 🔁→`prop_repeated_secret_round_trip` (`src/redact.rs`)

### RED-7 流式可逆性 (streaming restorability)

**陈述**: `StreamingRestorer` 在任意 chunk 切分下保证 round-trip identity — `concat(push(c_1..n), flush().1)` 严格等于 `content.replace(mock, real)`. UTF-8 安全. 同协议路径 (StreamTranslate 同协议 restore 模式) 与跨协议路径 (StreamTranslate 跨协议模式注入 hook, 2026-09-15 起接入 dispatch) 均适用. **范围 (2026-10-20 扩展)**: 流式 restore 的覆盖面与非流式 `restore_ir_response` 的叶子扫描面对齐 — 除 BlockDelta 内容流 (滑窗) 外, `BlockStart{ToolUse}` 的 id/name (单事件内完整到达) 经 `restore_inline` 就地还原 (与非流式同一 matcher); 实现上该还原必须先于**任何** ingress writer 调用 (跨协议跳过过滤探测在内 — Responses writer 的 encode state 首次注册即锁定 accum.call_id/name, 晚于探测会让 done 族帧从 accum 合成 mock). 仍不还原: `MessageStart{id,model}` / opaque 增量 (SignatureDelta / ReasoningOpaqueDelta) — 与非流式扫描面逐项对齐 (IrResponse.id/model 不在扫描面).

**Properties**:
- `prop_streaming_restorer_round_trip`: 对任意 chunk_size (1..N), round-trip identity 成立. ✅
- `prop_streaming_restorer_utf8_safe`: 多字节字符不在 char boundary 中间切的 round-trip identity. 🔁→`prop_streaming_restorer_round_trip_utf8` (`src/redact.rs`)
- `prop_streaming_restorer_multi_mock`: 多 mock 在同一段文本中的 round-trip identity. 🔁→`prop_streaming_restorer_round_trip_multi_mock` + `restorer_round_trip_on_multiple_mocks_in_one_chunk` (`src/redact.rs`)
- `prop_streaming_restorer_overlapping_mocks` (#356): mock 重叠可达域 (互为子串 / 周期性 — 弱配置下 charset 退化真实可达) 且出现非交叠、无自重叠时 round-trip identity; 替换序 = mock 长度倒序预排序 (与 redact 侧 span 消费对称, 输出不依赖 HashMap 迭代序); 交叠/自重叠出现域属实现定义行为 (输入不可能由 redact 产生), 不伪造等式. 🔁→`prop_streaming_restorer_round_trip_overlapping_mocks` (`src/redact.rs`)
- `prop_streaming_restorer_per_block_isolated`: 不同 block 的 restorer 状态独立 (block 间 mock 边界互不干扰). ⏳
- `prop_cross_proto_streaming_no_mock_leak_dispatch_integrated` (2026-09-15): 跨协议流式 + restore (生产 dispatch 同型构造) 下, 客户端 SSE 不含 mock 且 content / tool input == 上游拼接 `.replace(mock, real)` (端到端 HTTP 层由集成测试 `cross_protocol_streaming_redact_restores_mock_no_leak` 覆盖). ✅
- `prop_cross_proto_streaming_no_mock_leak_responses_combos` (2026-09-23, T5): Responses 任一侧的跨协议流式 + restore (r→o / o→r / r→a / a→r, 生产 dispatch 同型构造) 下, 客户端 SSE 不含 mock 且 content / tool input == 上游拼接 `.replace(mock, real)`; r→a 组合的 reasoning 块被 Anthropic ingress 显式丢弃 (STR-6 裁决), 其中 mock 一并消失属预期; o→r 组合的 Responses done 族全量帧由 writer 从 restore 后 IR 重合成 (no-mock-leak 扫描整条字节流覆盖). 🔁→`prop_cross_proto_streaming_no_mock_leak_responses_egress` + `prop_cross_proto_streaming_no_mock_leak_responses_ingress` + `prop_cross_proto_streaming_no_mock_leak_responses_to_anthropic` + `prop_cross_proto_streaming_no_mock_leak_anthropic_to_responses`
- `prop_same_proto_streaming_responses_restore_no_leak` (2026-09-23): Responses 同协议 + redact 命中 + stream=true (生产 dispatch 同型构造) 下, 客户端 SSE 不含 mock 且 delta / done 族帧文本 == 上游对应文本 `.replace(mock, real)` (done 帧由 writer 从 restore 后的 IR delta 重合成); 事件序列 response.created 开头 / response.completed 结尾; 流式 resp_parsed (LLM 视角, 含 mock) 经 StreamScan 累积非 None. 🔁→`responses_streaming_with_secret_hit_restores_mock` (`tests/integration.rs`)
- `prop_streaming_restore_tool_use_id_name` (2026-10-20, 范围扩展): 流式 restore 覆盖 `BlockStart{ToolUse}` 的 id/name — 任意 chunk 切分下客户端 BlockStart 的 (id, name) 列表 == 上游列表逐项 `.replace(mock, real)` (同协议) / 经 expect 映射 (跨协议, 纯翻译恒等), 整流无 mock; 三个 SSE 生成器 (openai/anthropic/responses) 把 mock 嵌入 tool id/name; 跨协议 Responses ingress 下 added 与 done/completed 帧 (encode state accum 派生) 一致为 real. 🔁→`same_proto_restore_restores_tool_use_block_start_id_name` + `cross_proto_responses_ingress_restores_tool_use_id_name_in_added_and_done` (`src/codec/stream/translate.rs`) + `streaming_redact_restores_tool_call_id_and_name` + `responses_streaming_restores_function_call_id_and_name` (`tests/integration.rs`) + 生成器/断言扩展 (`arb_openai_sse_stream_with_mock` 族 + `assert_streaming_restore_fidelity` + `assert_cross_proto_content_fidelity_with`, `src/codec/fwd_streaming_property.rs`)

### RED-8 JSON 叶子级兜底 restore (fallback restorability, opt-in)

**陈述**: **仅当 `[redact] on_fallback_restore = "restore"` (显式 opt-in, SEC-10)** 时: codec 无法 parse 上游响应 (`fan_out_buffered_ir` / `cross_proto_forward` 的 reader-拒绝 fallback 分支), 若 body 仍是**单个合法 JSON Value**, `restore_json_leaves_fallback` 必须在字符串**值叶子**上把 mock 还原为 real (JSON 树遍历, 非 byte find/replace — real 含 `"`/反斜杠/非 ASCII 时字节级替换会产出非法 JSON); 未命中任何 mock / parse 失败 (含 SSE-shaped 多帧 body) / map 空时返回 None, 调用方保持**原字节透传** (byte-exact 优先). Object key 不在遍历范围. 兜底**命中**时的输出为 normalize_json 等价 (serde_json 未启 preserve_order, key 按字母序重排), 非 byte-exact — 该路径本就以"codec 已拒绝 body"为前提, byte-exact 不成立, 由 restored-via-fallback WARN 保持可观测.

**默认行为 (withhold) 归 SEC-10**: 默认 `on_fallback_restore = "withhold"` 下 reader-拒绝分支**不尝试 restore** — 保留 Mock 原字节透传 + mock-not-restored WARN (detail 含 opt-in 提示; 仅降级体实存 mock 时打, 零命中 (eg 429 error envelope 不回显请求内容) 降 debug — #395 降噪 gate, 不改数据流), real 不进入降级响应体. 非 JSON 分支两模式行为一致 (恒透传 + WARN, restore 本就无意义). 裁决 rationale (失败/降级响应体是最高概率被客户端日志系统 / 错误追踪 / 会话记录采集的内容, 把 real 还原进去等于精准投放泄露) 见 **SEC-10**.

**Properties** (opt-in 模式下; 对应测试均显式配 `restore`):
- `prop_json_leaf_fallback_restores_mock`: 任意 JSON 树的任一字符串值叶子嵌入 mock → 兜底后输出可 parse 且叶子列表 == [嵌入位置的预期串 (含 real)] ++ [其余原叶子] (同时锁定 "对应位置含 real" / "无 mock 残留" / "其他叶子不变"); 未嵌入 → None. 生成器: string/bool/number/null 叶子 + 嵌套 array/object, 字符串字母表与 mock 不相交 (无残留断言严格成立); real 含 `"`/反斜杠/中文. ✅ `src/redact.rs::prop_json_leaf_fallback_restores_mock`.
- `prop_json_leaf_fallback_escaped_real`: real 含 `"`/反斜杠/中文时, 兜底输出仍是合法 JSON 且叶子 == real 原文 (wire 上正确转义 — 字节级替换会破坏 JSON, 本 helper 的差异化价值). 🔁→`restore_json_leaves_fallback_escapes_real_secret_correctly` (`src/redact.rs`)
- `prop_json_leaf_fallback_none_paths`: 未命中 / 非法 JSON / SSE-shaped 多帧 / map 空 → None (原字节透传, FWD-1 byte-exact 保持). 🔁→`restore_json_leaves_fallback_no_mock_returns_none` + `restore_json_leaves_fallback_empty_map_returns_none` (`src/redact.rs`) + `non_json_body_with_mock_still_passes_through_when_fallback_fails` (`tests/integration.rs`, 端到端行为守卫)
- `prop_json_leaf_fallback_wired_in_fallback_branches`: 同协议 reader 拒绝 / 跨协议 reader 拒绝的端到端场景 (显式 `restore` 配置), 客户端收到还原后的 JSON + restored-via-fallback WARN (不带 secret 明文). 🔁→`buffered_reader_reject_restores_mock_via_json_leaf_fallback` + `cross_proto_reader_reject_restores_mock_via_json_leaf_fallback` (`tests/integration.rs`)
- `prop_json_leaf_fallback_keys_untouched`: 只遍历字符串**值**叶子, Object key 不被改写. 🔁→`restore_json_leaves_fallback_leaves_object_keys_untouched` (`src/redact.rs`)

### RED-9 per-secret 处理策略 (strategy: redact / reject / placeholder / monitor; protect 预留)

**陈述**: `[[secrets.entries]]` 的 `strategy` 字段 (serde snake_case 枚举, 缺省 `redact` — 旧配置零改动) 定义该 Secret 真值在请求侧命中后的处理策略:

- **redact (缺省, 现状)**: 透明替换 (real→mock), 行为由既有 RED-1..RED-8 管辖, 本契约对其零触碰.
- **reject (#305 批1)**: 该 Secret 的真值出现于请求 IR 的任一字符串叶子 (扫描面与 RED-2 的 redact 遍历同源, 含 extra 叶子) → **整请求拒绝转发**: 客户端收 503 (`AppError::Unavailable`, 与 RED-4 fail_closed 同型), message 只含 secret id + reason 枚举, 不含 secret 明文 (SEC-2 同型); **零上游请求** (判定先于 mock 生成, 上游零命中). reject 是**显式策略而非降级** — 不受 `[redact] on_probe_exhausted` 模式影响 (fail_open 下同样拒绝, 与探测耗尽正交, SEC-10 的降级开关族不适用).
- **placeholder (#305 批2 → RED-10)**: 请求侧命中替换为**明示假值** `[REDACTED:{secret_id}]`, 响应侧**不还原** + 蜜罐检测报警 (不干预转发) — 完整行为契约见 **RED-10**, 本条不重复陈述.
- **monitor (#410)**: 真值出现于请求 IR 的任一字符串叶子 (扫描面与 redact 遍历同源) → **原样放行** (IR 零改写, 无 mock 生成, 不入 allocated — FWD-1 最干净形态: 对 wire 零修改), 位置分类命中计入**审计通道** (`RedactionMap.monitor_hits`, id-keyed 无真值) → usage redacts 落账 (mock 字段 = "(passthrough)" 标记, WebUI Redactions 视图呈现; 不进 record.redactions 替换投影) + 响应侧无 restore 交互 (real_to_mock 无条目) + 无蜜罐检测 (真值本已合法外发, 响应出现属正常). **显式授权语义**: 真值对上游可见是策略本身而非降级 — SEC-10 降级开关族与 `[redact] on_probe_exhausted` 不适用; #383 配置期两道 gate (短值/弱空间) 豁免 (不做 mock 生成, 同 reject/placeholder). 适合 "agent 需要真值干活 + 用户要可观测" 的场景 (如 email).
- **protect (值域预留, fail-fast)**: serde 值域已定义但行为**搁置** (#305 完结决策, 2026-10-11 — 用户未想清语义; 初裁语义 "请求侧 mock 伪装 + 全响应 mock→placeholder" 保留在 `SecretStrategy::Protect` 变体 doc 供重启参考) — static 加载 / dynamic 加载 / WebUI upsert 凡遇此值, validate 报错拒绝 ("not implemented yet (shelved)", 防止以为受保护而实际静默失效); 重启时另立 issue 与新契约编号, 不预留编号.

**向后兼容锚**: 缺省 `strategy = "redact"` 时, 全部既有 RED-* 契约 (RED-1..RED-8) 逐字不变 — 不加 strategy 的旧配置与旧请求行为零变化.

**遍历顺序边界**: reject 判定面 = 该 secret 轮次开始时刻的 IR 命中 (与 redact 同一循环, 长值优先的既定顺序). 两个已知遮蔽交互 (与 mock_strategy 的同值歧义同型, 机密性均不破 — 真值不外发): ① 同值多 entry: `sort + dedup` 先者胜出, strategy 随先者 (redact 在前则 reject 意图不生效, 该值仍被 mock 替换); ② 嵌套子串: 长 redact secret 的值包含短 reject secret 的值时, 前者先行整体替换可遮蔽后者的命中 (请求以 mock 形式放行). monitor 同型遮蔽 (#410): ① 同值多 entry 先者胜 (redact 在前则 monitor 意图不生效, 该值仍被 mock 替换); ② 长 redact secret 嵌套包含 monitor 真值时先行整体替换, 遮蔽 monitor 命中 (该 span 以 mock 形态放行, monitor 零审计). **③ 长 monitor 值内嵌短 redact/placeholder 值 (#410 review 补登, 机密性优先方向)**: monitor 分支先记审计并放行本值, 但**后续 redact/placeholder 循环继续独立扫描** — 短值命中照常替换 (含发生在 monitor 值内部的子串), 故 monitor 审计照记而 wire 上该子串是 mock; "(passthrough)" 的语义是**策略处理通道** (该值未被 monitor 改写) 而非逐字节原样保证, 该配置下 agent 收到的 monitor 值已被部分脱敏. redact 的机密性优先于 monitor 的放行意图 (嵌套方向与 ② 对称, 方向安全 — 真值不外发; placeholder 子串还会改变总长). 配置期若需绝对语义, 避免同值/嵌套值组合.

**配置期弱配置拒绝 (#383 方案 D, 2026-10-21)**: `on_probe_exhausted = "fail_open"` (显式 opt-in) 时被跳过 secret 的 record 含真值回显 (读端点族 → WebUI), 与 **SEC-1** 冲突 — 裁决从配置期源头消灭 probing 耗尽的触发面, 而非登记契约例外. `SecretEntry::validate_and_resolve` choke point (static 加载 / dynamic 加载 / WebUI upsert 三条进入路径) 对 **redact 策略**新增两道 fail-fast 拒绝 (Err message 只含 id / 数字 / 建议, 不含 secret 明文 — SEC 红线): ① 手动配置的 gen_spec 候选空间 < `mock::MIN_CANDIDATE_SPACE_WARN` (2^20, 与 `redact::MOCK_PROBE_LIMIT` 同值) — Auto 路径经 widen 兜底恒达标, 命中的必是用户手动配置 (引导: 加宽 charset/length_range 或换 strategy); ② real < 4 chars — 等长约束下候选空间物理不可达 (上界 65³ ≈ 27 万 < 2^20), Auto widen 救不了 (引导: 换 reject/placeholder/monitor). reject / placeholder / monitor 不做 mock 生成 (无 probing 触发面), 不受两道 gate 约束 — 引导目标恒可达. Auto widen 兜底与 `on_probe_exhausted` 开关语义不变; 运行时残余触发面 = 仅空间达标但对抗构造的 IR (概率天文级), fail_closed 默认拒绝, fail_open 显式 opt-in 保留 (adversarial 应急).

**Properties**:
- `prop_reject_strategy_503_zero_upstream_sec2_message`: 端到端 — reject secret 的真值出现于请求 → 客户端 503 + message 含 secret id 不含真值 (SEC-2 同型) + 上游零请求 (mockito 零命中). ✅ `tests/integration.rs::prop_reject_strategy_503_zero_upstream_sec2_message`
- `prop_reject_strategy_hits_refuse_regardless_of_mode`: 单元 — 命中 → `Err(RedactError { reason: StrategyReject })`, 且 fail_open / fail_closed 两种 on_probe_exhausted 模式下同样拒绝 (显式策略不受降级配置影响). ✅ `src/redact.rs::prop_reject_strategy_hits_refuse_regardless_of_mode`
- `prop_reject_strategy_miss_passes_through`: 单元 — reject secret 存在但未命中 (请求不含其真值) → 不触发拒绝, 其余 secret 正常 redact (`prop_reject_strategy_miss_preserves_other_secrets_redact`) / 请求正常转发 (集成回归 `prop_reject_strategy_unhit_forwards_normally`) (缺省路径零行为变化的回归面). ✅ `src/redact.rs::prop_reject_strategy_miss_passes_through` + `tests/integration.rs::prop_reject_strategy_unhit_forwards_normally`
- `prop_validated_manual_gen_spec_meets_candidate_space_floor` (#383): redact 策略下, 任意手动配置的 gen_spec 经 `validate_and_resolve` 通过 ⟹ 候选空间 ≥ 2^20 (弱配置拒绝的 property 化 — 通过即强配置). ✅ `src/secrets.rs::prop_validated_manual_gen_spec_meets_candidate_space_floor`
- `prop_short_real_redact_rejected_other_strategies_pass` (#383): 过短 real (恰 3 chars — 通过 validate_value 字节下限, 落在等长约束物理边界) — redact 恒被拒且 Err 引导 reject/placeholder/monitor (#410 起文案含 monitor) 而不含真值 (SEC 红线); 引导目标 reject/placeholder/monitor 恒通过 (本测试枚举面 = reject/placeholder, monitor 短值面独立锁定于 `prop_monitor_short_real_exempt_from_gates`). ✅ `src/secrets.rs::prop_short_real_redact_rejected_other_strategies_pass`
- `prop_monitor_strategy_hits_pass_through_and_audits` (#410, 单元): monitor 真值命中 → IR 逐字节不变 (放行, 无 mock 生成) + `monitor_hits` 审计 (id + 位置分类, 不含真值) + `map.real_to_mock` 空 (无 restore 数据面). 🔁→`monitor_strategy_hits_pass_through_and_audits` (`src/redact.rs`)
- `prop_monitor_and_redact_mixed_round_trip` (#410, 单元): 混合策略 (monitor + redact 并存) 互不干扰 — redact 条目照常替换 + round-trip (RED-6 对 redact 条目保持), monitor 条目放行 + 审计 (redact 命中不混入 monitor_hits, 反之亦然). 🔁→`monitor_and_redact_mixed_round_trip` (`src/redact.rs`)
- `prop_monitor_strategy_unhit_no_audit` (#410, 单元): monitor secret 未命中 (请求不含其真值) → `monitor_hits` 空 (零噪声审计, 缺省路径零行为变化). 🔁→`monitor_strategy_unhit_no_audit` (`src/redact.rs`)
- `prop_monitor_hits_derive_to_usage_projection` (#410, 单元): monitor 命中进 usage 审计投影 (`derive_redact_hits` 合并通道, mock 字段 = "(passthrough)"), 不进 record.redactions (`derive_redactions` 仅含替换通道 — 两投影分野). 🔁→`monitor_hits_derive_to_usage_projection` (`src/proxy/recorder.rs`)
- `prop_monitor_short_real_exempt_from_gates` (#410): monitor 豁免 #383 两道配置期 gate (短 real / 弱空间 — 两道 gate 代码侧均以 redact 策略为前提, monitor 零 mock 生成无 probing 触发面, 同 reject/placeholder; 测试锁短 real 面: monitor 短值 (如 email) 恒合法, 对比 redact 同值被拒). 🔁→`validate_allows_short_real_for_monitor` (`src/secrets.rs`)
- `prop_monitor_strategy_upstream_sees_real_value_and_audits` (#410, 端到端): 上游收到的 body 含真值原样 (放行, 零改写) + 客户端响应透传 + usage redacts 审计落账 (by_secret 聚合含 "(passthrough)"). 🔁→`monitor_strategy_upstream_sees_real_value_and_audits` (`tests/integration.rs`)
- `prop_email_category_mock_realistic_upstream` (#410, 端到端): email 类 secret (redact 策略) → 上游 body 见拟真等长 mock 不见真值 (白名单域名段保留), 客户端 restore 真值 (RED-6). 🔁→`email_category_mock_is_realistic_upstream` (`tests/integration.rs`)

### RED-10 placeholder 策略 (明示假值 + 蜜罐检测)

**陈述**: `strategy = "placeholder"` (#305 批2) 的 Secret, 请求侧命中后替换为**明示假值**
`[REDACTED:{secret_id}]` (LLM 可识别 "此处已脱敏", 非仿真 mock), 响应侧**不还原**
(placeholder 原样到达客户端), 并对该类 Secret 的真值做**蜜罐检测** — LLM 响应中出现
真值 → 日志 WARN + record 打标 (WebUI timeline 轮次警示徽章), **不干预转发**.

**请求侧 (替换语义)**:

- **形态与生成**: `redact::placeholder_for(id)` 产出 `[REDACTED:{id}]`. **确定性**: 同 id 恒同值, 不依赖 per-request seed, 无 probing (值固定); **唯一性**: id 唯一 ⇒ placeholder 唯一 (RED-4 单射检查天然覆盖); **不含真值子串** (明示假值, 天然满足 RED-5).
- **幂等**: `[REDACTED:{id}]` 已在 IR 中 (客户端把上轮含 placeholder 的响应 echo 回传) 是正常态而非冲突 — 再替换结果不变 (对比 redact 的旧 mock 例外 (RED-3 裁决): placeholder 值固定, 无该例外).
- **usage 审计同源**: 命中计入 `map.hits`, `derive_redact_hits` 天然涵盖 (mock 字段装 placeholder 值), 无需单独统计口径.

**响应侧 (不还原 + 蜜罐检测)**:

- **不还原**: placeholder 条目从一切 restore 投影中排除 (`restore_str_inplace` / `restore_ir_response` / `StreamingRestorer` 的 hold 计算) — 混合策略 (placeholder + redact 并存) 下 redact 条目照常 round-trip (RED-6/7), placeholder 条目原样保留.
- **检测面 = 该请求配置的全部 placeholder 策略 secrets** (`RedactionMap.leak_watch`, redact 入口从 secrets 快照预计算, 策略为 Placeholder 且 value 非空), **非仅请求命中者** — LLM 从未见过真值, 响应中出现即为异常, 覆盖 "模型凭空说出真值" 的最强蜜罐场景.
- **检测时点 = 响应 finalize** (事后扫全量文本, 不做在线滑窗): 流式复用 StreamScan 累积的 LLM 视角 blocks (resp_parsed 派生同源), 非流式 IR parse 后 restore 前同构; 收口在 `proxy::recorder::attach_finality` (`redact::detect_response_leaks`, 签名带 leak_watch — 流式/非流式/cross_proto 调用方单点全覆盖, 编译器暴露遗漏).
- **检测不干预转发** (透传 + 报警, 裁决 2026-10-11): 检测到真值时**不替换、不拦截** — 与 privacy_scan "永不拦截" 红线同型哲学. rationale: 真值出现在 LLM 响应意味着泄露已发生在模型侧/请求侧 (这正是报警要揭示的), 客户端看到真值 = 用户立即看到证据; 流式场景字节已流出, 替换会造成流式/非流式行为不一致.
- **best-effort 漏报面** (漏报可接受, 误报不可接受): StreamScan overflow / parse 失败 / 无 codec 路径 (finality.message 为 None) 跳过检测; JSON escape 盲区不存在 (扫描在 unescape 后的 IR 字符串叶子上, 与 redact 遍历同构).
- **报警数据不含真值** (SEC-1/SEC-3 同型): `leak_alerts` 只存 secret_id (排序去重); WARN 日志只含 record_id + secret_ids; 呈现 = record 打标 (`ResponseData.leak_alerts` → NodeView / TimelineRound / ForwardRecord 同名透传) + WebUI timeline 轮次警示徽章.

**遍历顺序边界** (同型引用 RED-9): ① 同值多 entry: `sort + dedup` 先者胜出, strategy 随先者; ② 嵌套子串: 长 secret 先行整体替换可遮蔽短 secret 的命中. 另登记 placeholder 特有边界 (登记不防护): 某 secret 真值恰为另一 secret 的 id (或其子串) 时, 短值后替换可能改写长值 placeholder 内的 id 文本 (形态变形, 不泄真值) — 概率极低.

**Properties** (✅ 实名对齐 T1 实现, 2026-10-11 合并时翻转):

- `prop_placeholder_for_deterministic_unique_no_real_substring`: 生成不变式 — `placeholder_for` 同 id 恒同值 (确定性) + 不同 id 不同值 (唯一性) + 不含真值子串. ✅ `src/redact.rs::prop_placeholder_for_deterministic_unique_no_real_substring`
- `prop_placeholder_strategy_replaces_real_with_marker` (单元) + `prop_placeholder_strategy_upstream_sees_marker_client_keeps_it` (集成): 请求侧替换 — 请求含真值 → 上游视角 body 含 `[REDACTED:{id}]` 且不含真值; 幂等 (IR 已含 placeholder 时再替换不变) 另由 `prop_placeholder_idempotent_when_marker_echoed_back` 锁定. ✅ `src/redact.rs` + `tests/integration.rs`
- `prop_placeholder_not_restored_in_response` + `prop_placeholder_and_redact_mixed_round_trip`: 不还原 — 响应中的 placeholder 原样到达客户端 (restore 投影跳过; LLM echo placeholder 场景 `leak_alerts` 为空); 混合策略下 redact 条目照常 round-trip (流式变体 `prop_placeholder_and_redact_mixed_stream_roundtrip`; hold 排除 `prop_streaming_restorer_excludes_placeholder_from_hold`). ✅ `src/redact.rs` + `tests/integration.rs`
- `prop_placeholder_honeypot_marks_record_nonstream_sec3_log` + `prop_placeholder_honeypot_marks_record_stream` (集成): 蜜罐触发 — 上游响应回显真值 → 客户端透传该真值 (不替换不拦截) + record `leak_alerts` 打标 secret_id + WARN 日志不含真值 (SEC-3 同型). ✅ `tests/integration.rs`
- `prop_leak_watch_covers_all_placeholder_secrets`: 检测面 — leak_watch 涵盖全部 placeholder 策略 secrets (含请求未命中者); 检测器命中/未命中/部分命中另由 `prop_detect_response_leaks_hit_miss_partial` 锁定. ✅ `src/redact.rs`
- `prop_redaction_map_serde_skips_plaintext_watch_fields`: RedactionMap 新字段 (placeholder_reals / leak_watch 含真值明文) serde skip — 序列化面永不携带. ✅ `src/redact.rs`

**timeline 呈现时序边界**: `leak_alerts` 随响应 finalize 填充 (晚于节点 push), 前端经下次 timeline 拉取 (loadTimeline / 换会话) 可见 — sync 增量不重发既有轮次, 与 usage 徽章同型的既有先例时序; live 轮次的即时呈现留待后续 (TimelineTail 携带 leak_alerts 通路), 不影响打标数据的完整性.

---

## 3. STR: 流式 SSE

> 信任域 A. SSE/chunked 流式响应的边界处理与累积.

### STR-1 chunk 边界透明

**陈述**: StreamTranslate 必须正确处理 TCP 切片 — 一个 SSE 帧可能被切成多个 chunk, 一个 chunk 也可能含多帧. 客户端最终看到的帧序列与上游发出的帧序列语义等价.

**Properties**:
- `prop_arbitrary_chunk_split_equivalence`: 对任意 chunk 切分 (含 1-byte 切分), StreamScan 累积结果 == 整体一次性 feed 结果. ✅
- `prop_stream_translate_chunk_split_equivalence`: 对任意 chunk 切分, StreamTranslate 输出 == 整体一次性 feed 结果. ✅
- `prop_crlf_lf_both_accepted`: SSE 帧终止符 CRLF 和 LF 都被正确识别. 🔁→`find_terminator_crlf_crlf` + `translate_handles_crlf_sse_frames` (`src/codec/stream/mod.rs`)
- `prop_responses_translate_chunk_split_equivalence` (2026-09-23, T5): Responses 同协议 restore 模式 (含 mock restore), 任意切分 feed 的累积输出 == 一次性 feed (writer 合成的 `resp_` id / `created_at` 归一化后字节级; 切分不变性机理 — reassembly 保证只有完整帧进 reader, IR 事件序列与切分无关). ✅
- `prop_responses_scan_chunk_split_equivalence` (2026-09-23, T5): StreamScan(Responses) 任意切分 snapshot == 整体一次性 feed snapshot (双行帧 `event:`+`data:` 的跨 chunk 重组). ✅
- `prop_cross_proto_stream_responses_combos` (2026-09-23, T5): Responses 任一侧的跨协议流式翻译 (r→o / o→r / r→a / a→r, 任意切分含 r→o 1-byte) chunk 边界透明 — 语义保真断言见 FWD-3 `prop_cross_proto_stream_content_fidelity` 的 Responses 锚点组. 🔁→`prop_cross_proto_stream_responses_to_openai` + `prop_cross_proto_stream_openai_to_responses` + `prop_cross_proto_stream_responses_to_anthropic` + `prop_cross_proto_stream_anthropic_to_responses` + `prop_cross_proto_stream_byte_by_byte_responses_to_openai`

### STR-2 StreamScan 累积正确

**陈述**: 流式 SSE 经 StreamScan 累积的 IrResponse 必须与非流式路径的 IrResponse 语义等价 (即: 流式累积是 resp_parsed 字段的真相来源).

**Properties**:
- `prop_stream_scan_equals_non_streaming_parse`: 对任意合法 SSE 流, StreamScan snapshot == reader.read_response(累积的完整 SSE 字节). ✅
- `prop_stream_scan_accumulates_text`: 文本 token 跨 chunk 累积正确. ✅
- `prop_stream_scan_accumulates_tool_use`: tool_use input JSON 部分片段跨 chunk 累积正确. ✅
- `prop_stream_scan_include_usage_chunk`: OpenAI include_usage chunk 正确更新 usage (terminal delta input_tokens=0 时 backfill). ✅
- `prop_stream_scan_ignores_post_stop_noise`: stop event 后的噪声 chunk 被忽略. ✅
- `prop_responses_stream_scan_matches_expected_ir` (2026-09-23, T5): Responses SSE 流 (reasoning summary / text / function_call args delta / 可选 usage) 经 StreamScan 累积的 snapshot == 生成器同步构造的预期 IrResponse. 字面 "scan ≡ 非流式 read_response" 在 Responses 侧不成立 — 一个已知建模分歧: reasoning 双变体 (流式 ReasoningContent vs 非流式 Reasoning{summary}) (历史另一分歧 stop_reason 推断不对称已于 2026-09-23 消除: 非流式 "completed" 统一为按 output 推断); 故取生成器预期形式 (与 OpenAI 实现同型, 见 `src/codec/fwd_streaming_property.rs` 头部 "已声明缺口"). ✅

### STR-3 流式错误降级 (best-effort, 不泄漏)

**陈述**: 上游流式响应出错 (non-2xx / 断连 / 超时) 时, secret-guard 必须保证 mock 字符串**不出现**在最终返回给客户端的响应 body 中.

> **理想 vs 现状**: 此契约是理想目标. 当前实现中 non-2xx SSE fallback 路径会原样返回上游字节 (含 mock), 是已知 gap. **危害定性**: 透传泄漏的是 mock 而非 real — RED-5 保证 mock 不含 real 的长连续子串 (阈值自适应, 不可反推), 机密性未破; 实际危害 = 客户端混淆 (客户端把 mock 当真实工具输出处理, 如持假 token 发起后续调用而失败), 属可用性问题而非机密性问题. 补齐设计勿按 real 泄漏级别对待.

**Properties**:
- `prop_non_2xx_sse_no_mock_to_client`: non-2xx SSE 响应的客户端可见 body 中不含任何 mock 字符串. ⏳
- `prop_upstream_disconnect_no_mock_leak`: 上游断连后, 客户端可见 body 中不含 mock. ✅ (断连场景需 chunk 间 gap 保证 head 先 flush — 见 `spawn_upstream_sse_then_disconnect` helper 注释; 双防线: `StreamingRestorer::flush` 对残留做 restore + mpsc 保序使 Err 后 tail 不可达)
- `prop_upstream_timeout_no_mock_leak`: 上游超时后, 客户端可见 body 中不含 mock. ✅

### STR-4 缓冲溢出 abort

**陈述**: reassembly 缓冲超过 MAX_BUF (16 MiB) 时, StreamTranslate 必须 abort 而非 OOM.

**Properties**:
- `prop_max_buf_overflow_aborts`: 上游发送无终止符字节流超过 MAX_BUF 时, StreamTranslate abort, 进程存活. 🔁→`prop_max_buf_overflow_aborts_openai_ingress` + `prop_max_buf_overflow_aborts_anthropic_ingress` (`src/codec/fwd_streaming_property.rs`)

### STR-5 流式 reader 多 tool_call 索引分配

**陈述**: OpenAI 流式响应中多个并行 tool_call 必须被 reader 分配独立的 IR block index (用于后续 writer 透传到 wire 的 `tool_calls[].index`, 保证客户端按 index 聚合时不合并).

**Properties**:
- `prop_stream_reader_assigns_distinct_block_index`: 流式响应中 N (≥2) 个并行 tool_call 经 reader 解析后, 每个 tool_call 在 IR 中有独立的 block index. ✅
- `prop_stream_reader_mixed_text_and_tool_call_indices_correct`: 文本 + 多 tool_call 混合流的 block index 不冲突. ✅

> **历史 bug**: 9712c52. 注意此契约只覆盖 reader 侧. writer 侧"把 IR block index 透传到 wire `tool_calls[].index`"由确定性单测 `openai_same_proto_multi_tool_call_preserves_distinct_indices` (`src/codec/stream/mod.rs` 端到端 reader→writer, N=2) 守卫 — FWD-1/FWD-2 的流式 property **不覆盖**此行为: 流式生成器 (`fwd_streaming_property.rs`) 只产单 tool_call, 流式 checker 只累积 arguments 不校验 index; 非流式 wire 的 tool_call 条目无 index 字段 (`src/codec/openai.rs` writer), 该行为只在流式存在.

### STR-6 流式 reasoning_content 建模与 restore

**陈述**: 思考型模型 (OpenAI 兼容 provider 的 `delta.reasoning_content` / `message.reasoning_content`) 的思考增量必须建模为 IR 流事件 (`IrDelta::ReasoningDelta` / `IrBlock::ReasoningContent`) 并流经与 text 完全相同的 redact/restore 路径. 客户端在思考阶段持续收到 reasoning 增量 (非零字节), 且 reasoning 中的 mock 被 restore 为 real.

> **历史 bug** (#176): reader 不解码 `delta.reasoning_content` → redact 流式路径 (IR 重建) 思考期零字节 → 客户端空闲看门狗超时断连 (Chatbox 30s, 生产 499 事故). 非流式路径的 `message.reasoning_content` 与请求侧 assistant 历史回传同因丢失 (违反 FWD-1: redact 路径除 real↔mock 外不得改 wire).

**跨协议处置** (T7 精确化, 2026-09-29 — 契约演进原则 §0.5 例外① "互译精确化消除信息损失", 同步改写 2026-09-23 裁决的分叉文本; o→a 扩展 = **2026-10-20 issue #2 用户裁决**, 取代 T7 初裁的 o-origin 丢弃): 思考上下文按 origin × 目标协议能力分派 —

- **a⇄r 双向搬运 (sg-envelope, cc-switch 模式)**: `IrBlock::ReasoningContent` (a thinking/redacted_thinking, 携 `opaque`) 跨到 Responses → reasoning item (summary 承载正文, `encrypted_content` = envelope); `IrBlock::Reasoning` (r reasoning item, 携 `encrypted_content`) 跨到 Anthropic → thinking block (`signature` = envelope)。envelope (`sg-thinking-v1:` + base64 版本化 JSON) **不合成只搬运** provider opaque; 解包在 reader (pre-redact — 解包文本成为叶子必然流经扫描), 打包在 writer (post-redact / post-restore — envelope 不含未脱敏文本)。回传识别前缀解包还原原生块, stateless tool loop 闭合 (流式 r→a 由 a writer 在 BlockStop 合成 envelope signature; 流式 a→r 由 r writer 在 done 族帧打包; a-origin 真 signature 经 `SignatureDelta` verbatim 直通不重打包)。
- **o-origin (reasoning_content, 无原生 opaque 容器)**: 跨到 Anthropic 经 **rc 形态 envelope 搬运** (issue #2, 2026-10-20 用户裁决 — thinking block 的 `signature` 字段作容器, 载荷 = `pack_reasoning_content(text, None)`; 正文以 thinking 原位展示, Claude Code 等客户端因此可见思考过程; 回传方向 a reader 见 sg- 前缀解包还原 `rc{text, None}`, o egress 原生恢复 `reasoning_content` — stateless loop 闭合; 流式由 a writer 在 BlockStart 注册 `rc_origin` + BlockStop 合成 envelope signature, 零信息块 (空 text) 不产出 — 与 unpack 退化丢弃规则对称); 跨到 Responses 保留 (summary 承载正文, 无 envelope — 消除 2026-09-23 "流式保留/非流式丢弃" 分叉)。
- **o 为目标**: thinking/opaque (signature / encrypted_content / redacted data) 丢弃 + WARN (o 无容器); 思考正文保留为 `reasoning_content` (既有 #176 行为)。

**Properties**:
- `prop_streaming_reasoning_restored_like_text`: 任意 chunk 切分下, 客户端 reasoning 拼接 == 上游拼接.replace(mock, real) + 无 mock 泄漏 + 思考期非零字节. ✅
- `prop_stream_scan_accumulates_reasoning`: StreamScan 把 reasoning delta 累积为 ReasoningContent block (与预期 IrResponse 一致). ✅
- `prop_stream_reader_reasoning_text_tool_indices_correct`: reasoning / text / tool 三类 block 的 IR index 互不冲突. ✅
- `prop_redact_thinking_scans_text_not_opaque` (T7): thinking **原文**含 secret 时被 redact mock 化 (文本叶子必须扫描); signature / redacted_thinking.data (签名/密文非明文) verbatim 透传不进扫描; block 类型保真 (thinking ≠ redacted_thinking). ✅
- `prop_envelope_packs_redacted_text_never_real` (T7): a→r 请求方向打包的 envelope 内文本是 mock 不是 real (打包点在 writer = post-redact); 恶意构造含 real 的 envelope 经 reader 解包 (pre-redact) 后再 redact, real 不泄漏到 egress. ✅

**生成器覆盖** (§0.3 第 3 条): reasoning delta (含 mock, 跨 chunk 累积) 已加入 `arb_openai_sse_with_expected` (stream/mod.rs, has_reasoning 分支) 与 `arb_openai_sse_stream_with_mock` (fwd_streaming_property.rs); Responses 侧的 reasoning summary delta (含 mock) 由 `arb_responses_sse_stream_with_mock` (fwd_streaming_property.rs, has_reasoning 分支) 覆盖, r→r 同协议 restore 的 reasoning fidelity 断言随共享断言集生效; 非流式 `message.reasoning_content` / 请求侧 assistant 历史回传由 openai.rs 单测覆盖。T7 增补 (修复轮含 L5 轴): Anthropic thinking/redacted_thinking block (signature/data 用 `[A-Z0-9]` charset — 结构上排除 sg-envelope 前缀, envelope 解包路径由专项 golden 测试覆盖; 可选 `cache_control` — T7 修复轮, FWD-2 round-trip 随之锁定 thinking 族 extra 收集/回写) 已加入 `arb_anthropic_message` assistant 臂 (FWD-2 round-trip property 随之覆盖); a⇄r envelope 四组 golden (非流式 a→r→a / r→a→r / r→a 响应 echo / 流式 r→a) 与 r 流式 encrypted_content round-trip 由确定性单测锁定 (`cross_proto_thinking_golden_a_to_r_to_a` 等)。issue #2 (2026-10-20) 增补: o→a envelope 搬运由 o→a→o 请求 loop golden + o→a 响应 golden + 流式生命周期单测 (anthropic.rs) + 流式配对/零空洞 e2e (`cross_protocol_streaming_translates_anthropic_ingress_from_openai_upstream_reasoning`) + 同协议 a→a envelope rc round-trip (`anthropic_envelope_rc_thinking_same_proto_roundtrip_normalize_equal`) 锁定。

---

## 4. CDAG: Conversation DAG

> 信任域 B. 内容寻址的对话历史存储. 来自原 DAG INV-1..5.

### CDAG-1 req_delta 与 response 独立存储

**陈述**: 一个 Node 的 request 增量 (req_delta) 与 response 必须独立存储, 不捏造等式. response 完成与否不影响 req_delta 的可用性.

**Properties**:
- `prop_node_has_req_delta_even_without_response`: 即使 response 未完成 / 失败, req_delta 仍可查询. 🔁→`nodeview_defaults_when_no_response_attached` (`src/dag/mod.rs`)
- `prop_response_attached_independently`: attach_response 不修改 req_delta. 🔁→`attach_response_populates_nodeview_and_response` + `attach_response_can_be_called_twice_overwrites` (`src/dag/mod.rs`)

### CDAG-2 Merkle prefix hash 只基于 req_delta

**陈述**: Node 的 own_hash 与 prefix_hash 只从 req_delta (MessageRef 序列) 计算, response 不参与 parent 查找.

**Properties**:
- `prop_prefix_hash_invariant_to_response`: 同一 req_delta + 不同 response → 同一 prefix_hash. ✅
- `prop_parent_found_by_prefix_hash`: push 时 Merkle prefix hash 找 parent 正确 (线性链 / 多跳链 / fork). 🔁→`dag_push_linear_extension_finds_parent` / `dag_push_single_node_no_parent` / `dag_push_unrelated_messages_creates_new_root` / `dag_multi_hop_parent_chain` (`src/dag/mod.rs`)

### CDAG-3 Block refcount 一致

**陈述**: BlockPool 的引用计数在 intern 时 ++, 淘汰时按 req_delta + response message 分别递减. 任何时刻 refcount ≥ 0.

**Properties**:
- `prop_refcount_positive_after_push_sequence`: 任意 push 序列后, 所有 block refcount ≥ 0. 🔁→`prop_dag_refcount_positive_after_push_sequence` (`src/dag/mod.rs`)
- `prop_refcount_zero_blocks_reclaimed`: refcount=0 的 block 被回收. 🔁→`dag_prefix_block_refcount_no_leak_after_evict` + `dag_fifo_eviction_releases_blocks` (`src/dag/mod.rs`)
- `prop_refcount_reconciles_with_live_references`: 任意 fork / split_at 释放 / evict 级联组合序列的末态, refcount 映射与存活 node 的 block 引用 (req_delta + system_refs + response.message) 逐键逐数相等 — 池键集合双向对账, 补既有单向 (仅 refcount>0) property 的泄漏盲区 (虚高 > 0 恒绿, #362). 🔁→`prop_dag_state_reconciles_after_fork_evict_sequence` (`src/dag/mod.rs`)

### CDAG-4 req_delta 不可变

**陈述**: Node 的 req_delta 入 DAG 后永不修改 (类型系统强制 `Arc<[MessageRef]>`).

**Properties**:
- `prop_req_delta_immutable_after_push`: push 后任意时刻查询 req_delta, 内容恒等于 push 时的内容. 🔁→`Arc<[MessageRef]>` 类型级保证 (无 mut API, 陈述自带); 运行时专项测试缺失

### CDAG-5 redact_seed 可重现

**陈述**: 给定 (req_delta, policy, seed) 三元组, RedactionMap 完全确定. seed=0 表示 passthrough (无 redact).

**Properties**:
- `prop_redact_map_reproducible_from_seed`: 给定三元组, derive_redact_map 产出同一 RedactionMap. ✅

### CDAG-6 hash collision 处置

**陈述**: BlockPool hash collision (概率 ~2^-64) 必须被检测且不静默覆盖. 检测方式可以是 panic (debug) / log+skip (release) / runtime Result, 但**绝不能**静默覆盖导致数据损坏.

> **实现**: `BlockPool::intern` 用 `assert!` (非 `debug_assert!`) 比对 hash 命中时的 block 内容, 不一致即 panic. 选择 panic 而非 log+skip: collision 属哈希函数 bug, 一旦真发生宁可暴露也不要静默继续 (静默会让两个不同 block 共享 hash, 引发难定位的数据损坏).

**Properties**:
- `prop_collision_detected_in_release`: release build 下 hash collision 也被检测 (不静默覆盖). 🔁→`block_pool_intern` 的 `assert!` (release 也运行, `src/dag/pool.rs`; 非 debug_assert)

### CDAG-7 孤儿节点可识别

**陈述**: 当 parent 被 LRU 淘汰后, child 节点必须能被识别为孤儿 (is_orphan), WebUI 据此降级展示而非显示残缺数据.

> **现状 (2026-10-20)**: `NodeView::is_orphan` 已实现 (dto 字段 + view 派生, 直查 parent 存活性, 不做链完整性 walk — 孙节点 parent 存活恒 false, delta 无损无需标记)。降级展示半边由 `full_request_messages → None` + preview fallback 承载; **wire 传播已接通** — 判定 SSOT = `DagInner::is_orphan_node` (view / timeline 两侧派生共用), `ForwardRecord` (`GET /api/records/{id}`, `#[serde(default)]` 兼容旧 JSON) 与 `TimelineRound` (timeline / sync) 携带同名字段, WebUI 渲染 "上文已截断" 徽章 (`updateRoundBadges` 对账, 与 leak 徽章同一循环) + 轮次详情概览横幅 (muted, 双源 meta record ∨ timeline round)。RoundBrief (sidebar 三级) 有意不携带 — 徽章仅 timeline 消费, 不在缺口登记范围。

**Properties**:
- `prop_orphan_node_identifiable`: parent 不存在的 node 被标记为 is_orphan. ✅
- `prop_orphan_node_degrades_gracefully`: 孤儿节点的 timeline 查询返回降级视图 (而非 panic / 残缺数据). ✅ (白盒构造孤儿态 — 公共 eviction 被 child_count 保护正常不可达; 断言 full_request_messages → None + timeline 截断到存活轮次, 不 panic)
- `prop_timeline_round_carries_orphan_flag`: TimelineRound 携带 is_orphan — 孤儿轮 true / 根轮与正常链上轮 false (wire 传播, 前端徽章数据源). 🔁→`timeline_round_carries_orphan_flag` (`src/dag/mod.rs`, 白盒 gc_cascade 构造同上)

### CDAG-8 session 聚类稳定

**陈述**: Session id 由根 node 的 prefix_hash 决定 (稳定标识). 同一会话的 N 轮请求, 其 leaf node 前移时 session id 不变.

**Properties**:
- `prop_session_id_stable_across_rounds`: 同一会话 N (≥3) 轮 push 后, session id 恒等于根 node 决定的 id. ✅
- `prop_session_fork_creates_new_session`: fork (前缀相同但后续不同) 创建新 session. 🔁→`prop_session_fork_creates_new_session_id` (`src/dag/mod.rs`)

### CDAG-9 在途节点终态收敛 (#364)

**陈述**: 任何 push 进 DAG 的 node, 其转发路径无论以何种方式终止 — 正常 attach /
上游失败 (502/504) / 流式 spawn task panic / handler push 后 panic / 客户端在响应
头返回前断开 (hyper/axum 取消 handler future) — 都必须收敛到**终态**
(`response` 存在且 `ResponseData::is_inflight() == false`). 唯一可接受的例外是
进程退出 (内存态随进程消失). 永停在途 = WebUI 永显 "等待中" + audit latest 档
`req_body_raw` 永久滞留 (上界仅 session LRU 淘汰), 违反 latest 档 "每会话仅保留
头部最新一次请求 raw" 的稳态不变式 (quant#307).

> **实现**: `proxy::recorder::InflightGuard` (Drop guard) — 随 push 创建
> (`push_event_and_wire_usage` choke point), 终态责任沿 fan_out 路径转移 (流式
> spawn task 经 FanoutStreamCtx move / buffered 路径 attach 后 disarm); armed
> 状态 Drop (panic unwind / handler 取消) 时若 node 尚未终态则 attach error 终态
> (`resp_status=0` + `error`, 幂等保护: 已终态不覆盖). panic 的日志可观测性由
> main 的 panic hook (tracing) 承担.

**Properties**:
- `prop_inflight_node_finalized_on_task_panic`: 流式 spawn task panic 后 node 收敛 error 终态. 🔁→`stream_task_panic_finalizes_record_with_error` (`src/proxy/fan_out.rs`)
- `prop_inflight_node_finalized_on_client_disconnect`: 客户端在响应头返回前断开后 node 收敛 error 终态. 🔁→`client_disconnect_before_response_headers_finalizes_record` (`tests/integration.rs`)
- `prop_inflight_guard_drop_semantics`: guard 四性质 (armed drop → error 终态 / disarmed drop → 零动作 / 流式 placeholder 在途态被替换 / 已终态不覆盖). 🔁→`inflight_guard_drop_attaches_error_terminal` + `inflight_guard_disarmed_drop_is_noop` + `inflight_guard_replaces_streaming_placeholder` + `inflight_guard_skips_already_finalized_node` (`src/proxy/recorder.rs`)
- `prop_never_attached_ancestor_raw_retention_documented`: 永不 attach 的在途祖先 raw 无年龄上限回收 (已接受限制, guard 收敛生产路径后仅存理论窗口). 🔁→`attach_latest_mode_never_attached_ancestor_keeps_raw_documented_limit` (`src/dag/mod.rs`; 钉住 known-limitations 登记行为)

### CDAG-10 parent 链防御守卫: prefix 命中内容复核 + walk 限位

**陈述**: (a) `find_parent` 的 prefix hash 命中必须通过**内容复核** (candidate 的完整祖先链与请求前缀 `msg_refs[..split_at]` 逐条 (role, blocks) 相等) 才可挂为 parent — 碰撞 / 链断裂 / 环一律 warn + 跳过 (按未命中处理: 试更旧 fork 兄弟 → 更浅前缀 → 新根), 绝不静默错挂. (b) 所有 parent 链回溯点必须**有界** (步数 ≤ nodes.len()+1): 超限 (无环不变式被打破) ⇒ warn + 截断/降级返回, 永不自旋 — 持写锁的 walk (`find_root_title` / `recycle_superseded_raws`) 尤其如此 (环 = 全 DAG 读写面冻结 + 烧 CPU, 比 panic 更糟).

> **实现** (#366, 与 CDAG-6 的分工): (a) `find_parent` + `prefix_chain_matches` (src/dag/mod.rs) — release 常开: 复核成本 O(prefix) 指针级比较, 与 cum_seq 计算同数量级无新渐进开销; BlockHash 相等即内容相等 (hash→block 双射由 CDAG-6 intern release assert 保证); wire 形态元数据 (content_form/extra) 不参与复核, 与 prefix hash 语义一致. (b) 限位落点: `find_root_title` (push 写临界区内) / `recycle_superseded_raws` (attach 写临界区) / `session_view` usage fold / `collect_req_delta_refs` / `walk_chain` (含 usize::MAX 全量回溯点的 clamp) + 复核 walk 自身; `gc_cascade` 先 remove 再递归 (visited-once) 天然环安全, 免限位. **降级语义取舍** (不 panic 的理由): 守卫对象是 "理论外的结构破损", 与 CDAG-6 不同 — block 碰撞会静默覆盖共享 hash 必须 panic, 而 prefix 层跳过即自愈 (u64→Vec 多值桶, 无存储覆盖); 让网关带着降级的数据面继续跑 (部分 title / 部分 usage / None delta / 新根 fork) 比崩溃更优, 各降级点注释已声明.

**Properties**:
- `prop_prefix_hit_content_verified`: prefix hash 命中但 candidate 内容不符 (白盒注入碰撞) → 跳过该 candidate, 同桶真 fork 被选中, 不静默错挂 parent. 🔁→`find_parent_skips_colliding_candidate_picks_real_fork` (`src/dag/mod.rs`)
- `prop_parent_walk_bounded_under_cycle`: 白盒构造 parent 环后, 全部读写路径 (find_root_title / push 复核 / session_view / full_request_messages / walk_chain / recycle) 有界返回, 不冻结不 panic. 🔁→`parent_cycle_walks_terminate_bounded` (`src/dag/mod.rs`)

### CDAG-11 结构对账: child_count / leaf tip / parent 连通 (任意组合序列末态)

**陈述**: 任意 push (含 fork 重放旧前缀 / retry 全前缀重发, 即 split_at 释放的两种形态) + evict 级联的**组合**序列结束后, DAG 结构簿记与真实存活集合精确对账:

1. 每个存活 node 的 `child_count` == 以它为 parent 的存活 node 数;
2. 每个 session 的 leaf 恒为链 tip (leaf 存活 + `node.session_id` 归属一致 + 无存活 node 以 leaf 为 parent);
3. 存活 node 的 parent (`Some`) 必存活 — 孤儿态经公共 API 流不可达 (CDAG-7 的孤儿仅由测试白盒直调 `gc_cascade` 构造, 见其测试注释).

> **落地 (2026-10-20, #362)**: 上述三者组合 (fork + split_at 释放 + evict 级联) 此前仅 3 个固定场景 `#[test]` 覆盖, 其中 `fork_and_lru_evict_preserves_shared_parent` 还绕过 `evict_if_needed` 走手动 `gc_cascade`; 既有 proptest (`prop_dag_refcount_positive_after_push_sequence`) 每 op 仅 push 单条消息, 无 fork 输入. 组合任意序列 proptest (`prop_dag_state_reconciles_after_fork_evict_sequence`: Extend / Fork / Retry 操作域 + 小容量强制 evict, 经真实 push_messages → evict_if_needed → gc_cascade 路径) 补齐, 50000 case 冲击零失败 — 末态不变式在当前实现下全部成立, 本条为覆盖缺口补齐而非行为修复.

**Properties**:
- `prop_child_count_equals_live_children`: 每个存活 node 的 child_count == 存活 child 数 (偏高 = 悬挂引用致 fork 共享 parent 误保护 / block 泄漏, 偏低 = 误删保护). 🔁→`prop_dag_state_reconciles_after_fork_evict_sequence` (`src/dag/mod.rs`)
- `prop_session_leaf_is_chain_tip`: 每个 session 的 leaf 存活 + 归属一致 + 无存活 child (有 node 以 leaf 为 parent 的 push 当时必然已前移 leaf). 🔁→`prop_dag_state_reconciles_after_fork_evict_sequence` (`src/dag/mod.rs`)
- `prop_live_node_parent_alive`: 存活 node 的 parent 必存活 (公共 API 流连通性, 任意 evict 组合下 child_count 级联保护成立). 🔁→`prop_dag_state_reconciles_after_fork_evict_sequence` (`src/dag/mod.rs`)

---

## 5. DTO: WebUI DTO 派生

> 信任域 B. proxy → DAG → webapi 派生字段的正确性.

### DTO-1 ForwardRecord JSON shape 稳定

**陈述**: ForwardRecord 的 JSON shape 必须稳定, 不随 DAG 内部结构变化漂移.

**Properties**:
- `prop_forward_record_json_shape_backward_compat`: 旧版序列化数据 (无 resp_parsed / redactions 字段) 仍能反序列化为合法 ForwardRecord. 🔁→`legacy_json_without_redactions_deserializes_to_empty_vec` (`src/record.rs`; 仅 redactions 字段, resp_parsed 缺省兼容由 serde default 承载无专测)
- `prop_forward_record_no_internal_leak`: ForwardRecord 不暴露 DAG 内部类型 (BlockHash / MessageRef 等). ✅ (marker 填充 + 序列化扫描禁词; 灵敏度由 `dto1_scanner_detects_internal_field_when_present` 守卫)

### DTO-2 redactions 字段 SSOT 派生

**陈述**: `redactions: Vec<(mock, secret_id)>` 必须从 RedactionMap SSOT 派生, 永不在前端 / API 层重新计算.

**Properties**:
- `prop_redactions_match_redaction_map`: redactions 字段的内容与 RedactionMap 一一对应 (consistency-check feature flag 守卫). 🔁→`redact_populates_record_redactions_field` (`tests/integration.rs`) + consistency-check 守卫 `assert_redactions_match_map` (`src/proxy/recorder.rs`, VIEW-2 表)
- `prop_redactions_no_real_secret_value`: redactions 字段不含真实 secret value, 仅 (mock, secret_id) tuple. 🔁→`redact_populates_record_redactions_field` 内嵌断言 "redactions must not leak real secret" (`tests/integration.rs`)

### DTO-3 resp_parsed 从 StreamScan 派生

**陈述**: 流式响应的 `resp_parsed` 必须从 StreamScan 累积派生. 非流式响应从 reader.read_response(raw_body) 计算. B1 起稳态 parsed 不再长期存 Value: finalize 时 intern `response.message` (LLM 视角) + 元字段 (usage/stop_reason/stop_sequence/id/created) 进 [`ResponseData`] 并清除 stored parsed; 渲染点 (timeline tail / NodeView / records view) 从 message + 元字段经 ingress writer 派生 (`derive::response_parsed_from_parts`). **流式进行中** (message 未写) 保留 stored 节流 parsed (前端实时进度).

**Properties**:
- `prop_streaming_resp_parsed_equals_stream_scan_snapshot`: 流式 resp_parsed == StreamScan snapshot. 🔁→`streaming_parsed_view_accumulates_text` (`tests/integration.rs`; 仅 text 累积维度)
- `prop_non_streaming_resp_parsed_equals_reader_parse`: 非流式 resp_parsed == reader.read_response(raw_resp_body). 🔁→`assert_resp_parsed_matches_source_nonstream` (`src/proxy/recorder.rs`, consistency-check) + `web_api_records_view_parsed_openai_returns_structured`
- `prop_resp_parsed_consistency_check`: resp_parsed 字段必须能通过 consistency-check 断言 (与原始数据视图一致). 🔁→`assert_resp_parsed_matches_source_nonstream` (`src/proxy/recorder.rs`, CI 全量档 `just check` 执行)
- `prop_resp_parsed_derived_matches_stored_pre_clear`: B1 派生 (message + 元字段 → writer) == 清除前 stored parsed (同 ir 直接 writer 序列化); finalize 处 "先断言后删除" (id/created 缺失时 writer 合成非确定, 归一化比对). 🔁→`assert_tail_parsed_matches_stored` (`src/proxy/recorder.rs`, consistency-check)

### DTO-4 preview 提取 best-effort

**陈述**: `preview` 字段从 req_body 提取 (sidebar 主标题). 必须满足 best-effort 永不 panic, 假设不成立时降级.

**Properties**:
- `prop_preview_extracts_last_user_message`: 优先取最后一条 user message (前 48 chars). 🔁→`extract_preview_picks_last_user_message` (`src/derive.rs`)
- `prop_preview_fallback_when_no_user`: 无 user 时回退到最后一条有文本的 message. 🔁→`extract_preview_no_user_falls_back_to_tool_result` (`src/derive.rs`)
- `prop_preview_fallback_compression_marker`: 压缩 marker ("What did we do so far?") 命中时回退到最后一条 assistant 摘要. 🔁→`extract_preview_compressed_session_falls_back_to_last_assistant` (`src/derive.rs`)
- `prop_preview_none_degrades_to_placeholder`: 提取失败 (非 JSON / 缺 messages) → preview=None; 前端降级到占位文本 (sidebar round-item `(no preview)` / sub-dot tooltip `?` / timeline 气泡 `(no content)`, session 级先试 `path`). ⏳
- `prop_preview_push_time_snapshot_matches_reextract`: push 时存的 preview 与之后从 req_body_raw 重新提取的结果一致 (consistency-check 守卫). 例外: `round_role = Tool` 的轮次, `push_messages` 会用 `extract_tool_use_name` 覆盖 preview 为 tool name, 覆盖后不再等于 req_body_raw 提取结果 — 此 drift 是预期的 (详见 VIEW-2 脚注 ¹). 🔁→`assert_preview_model_match_source` (`src/proxy/recorder.rs`, consistency-check, VIEW-2 表 ¹脚注)

### DTO-5 req_delta_messages 切片正确

**陈述**: timeline 路径的 `req_delta_messages` 从 **BlockPool 结构化派生** (B1): `req_delta` (MessageRef, real 视角) → resolve → real→mock 替换 (redactions 投影重建, `redact::rebuild_real_to_mock_pairs`) → ingress writer 序列化 → 尾 `count` 条 (+ 根节点 system 注入, 仅 OpenAI ingress 可达 — Anthropic writer 对 messages 1:1, 根节点恒 start==0). 与旧实现 (req_body_raw 末尾切片, 保留为 oracle) **逐字节等价** — `req_body_raw` 不再是 timeline 渲染的数据源 (B2 "详细日志" 开关的硬前置).

**Properties**:
- `prop_blocks_derivation_matches_raw`: blocks 派生 == 旧 raw 切片, 生成器矩阵覆盖 OpenAI/Anthropic × system 四形态 × delta 规模 × ToolUse/ToolResult/Image/content 形态 × secret 0..3 命中+未命中 × 根/非根. ✅
- `prop_delta_slice_correct_same_proto`: 同协议路径下, req_delta_messages 与 IR req_delta (resolve + ingress writer 重序列化) 一致. ✅ (即上条的语义陈述, 由 blocks 派生按构造成立)
- `prop_delta_includes_system_at_root`: 根节点 (start > 0) 的 delta 补回 system prompt. ✅
- `prop_delta_handles_non_json_body`: 非 JSON body 时返回空 vec (不 panic). ✅
- `prop_delta_handles_count_mismatch`: messages 数 < req_delta_count 时返回空 vec. ✅
- shadow 守卫 (渲染点, 每次 timeline 构造比对新旧两路径): `assert_delta_view_matches_raw` (`src/derive.rs`, consistency-check, VIEW-2 表). 🔁→`assert_delta_view_matches_raw`

### DTO-6 跨协议 delta 切片行为定义

**陈述**: 跨协议路径下, OpenAI writer 把 Anthropic 风格的混合 Text+ToolResult user 消息拆成 (1+N) 条 wire messages, 使 delta 的 wire 展开多于 IR message 数. B1 起生产切片是 BlockPool 派生 (`derive::extract_delta_messages_from_blocks`, 即本条原始 "理想目标" 的实现), 与旧 raw 切片逐字节等价.

> **B1 后的残留 gap**: 拆分场景下尾部对齐 (取尾 `count` 条, 与旧切片等价) 使 delta 可能**丢失本轮展开的头部** (user text 气泡与部分 tool 消息), 不混入前序轮消息 — 受 UI-1 (气泡数 == req_delta 长度) 约束, 不能直接输出全量展开; 修复需要前端渲染语义配合 (DTO-9/UI-1 演进), 见 `docs/known-limitations.md` derive 节.

**Properties**:
- `prop_cross_proto_delta_no_silent_misalignment`: 拆分场景下 delta 切片行为必须被定义且不静默错位 — B1 已把行为定义为 "尾部对齐, 丢失本轮头部" 并由 `prop_blocks_derivation_matches_raw` (DTO-5) 锁定与旧路径等价; 前端显式标记降级 (如拆分提示) 仍 ⏳.

### DTO-7 session title 取根 node

**陈述**: session title 必须取会话根 node (最早 round) 的首条 user msg preview. 多轮对话中 title 不随每轮新问题漂移.

**Properties**:
- `prop_session_title_from_root_node`: session.title == 根 node 的首条 user msg preview. 🔁→`assert_session_title_matches_root_preview` (`src/dag/mod.rs`, consistency-check, VIEW-2 表) + `需求 6+7` (`tests/webui/im-ui.spec.ts`)
- `prop_session_title_stable_across_rounds`: 同一 session N (≥3) 轮 push 后 title 不变. 🔁→`I3 守卫` (`tests/webui/im-ui.spec.ts`; 3 轮后仍按根 marker 定位会话 = title 不随轮次漂移)

### DTO-8 RecordSummary 轻量化 (**已作废**)

> **作废 (2026-08-15, #147)**: 引用的 `GET /records` 列表 API 与 property
> `prop_record_summary_excludes_body` 均已随 session-aware sync API (`POST /api/sync`)
> 取代删除而消亡 — 全仓 (src/ + tests/) 零同名实现, 条目长期未标作废属文档漂移.
> 按 §0.2 "编号作废不重用" 规则, DTO-8 编号永久作废, 不再分配.
> 现行轻量化语义由 NodeView (`src/dto.rs`) 承载.

### DTO-9 round_kind 三态派生

**陈述**: 轮次展示类别 `round_kind` 是 `(split_at, msgs)` 的纯函数, 在 `push_messages` 内一次性预计算 (与 round_role 同位置修正, SSOT), TimelineRound / RoundBrief / NodeView 零成本透传, 前端按其分发渲染 (UI-1). 三态:
- delta 非空 (`split_at < msgs.len()`) → `normal`
- msgs 非空但全前缀重复 (`split_at == msgs.len()`) → `retry` (客户端重发 IR 等价请求 — 判定在 IR 哈希层, 字节级相同是典型场景; session 归属: 重发对象是当前 leaf → 延续同 session (**重试合并**语义, 人工授权 2026-08-26); 重发较旧轮次 → 按 CDAG-8 fork 语义开新 session. retry 轮继承 parent 的 round_role + preview — parent 的完整 messages == 本请求 body, 工具轮重试呈 sub-dot 同型展示而非伪组首)
- msgs 为空 → `no_messages` (空 body / Responses ingress 的 `input[]`)

**Properties**:
- `prop_round_kind_retry_on_identical_repeat`: 字节级相同请求重复 push (leaf 场景) → 第二轮 `retry` 且延续同一 session. 🔁→`round_kind_retry_on_identical_repeat_request` (`src/dag/mod.rs`)
- `prop_round_kind_retry_on_stale_prefix_forks_new_session`: 重发非 leaf 前缀 → `retry` 且按 CDAG-8 fork 开新 session. 🔁→`round_kind_retry_on_stale_prefix_forks_new_session` (`src/dag/mod.rs`)
- `prop_round_kind_retry_inherits_parent_role_preview`: retry 轮继承 parent 的 round_role + preview (工具轮重试呈 Tool + tool name). 🔁→`round_kind_retry_inherits_parent_role_and_preview` (`src/dag/mod.rs`)
- `prop_round_kind_normal_on_superset`: 超集延续 (delta 非空) → `normal`. 🔁→`round_kind_normal_on_superset_extension` (`src/dag/mod.rs`)
- `prop_round_kind_no_messages_on_empty`: msgs 为空 → `no_messages`. 🔁→`round_kind_no_messages_on_empty_messages` (`src/dag/mod.rs`)
- `prop_round_kind_carried_by_dtos`: TimelineRound 与 RoundBrief 均携带 round_kind. 🔁→`timeline_and_brief_carry_round_kind` (`src/dag/mod.rs`)

### DTO-10 audit_capture_off 标记与未捕获 body 一致性 (B2)

**陈述**: `NodeView.audit_retained` (三态决策的最终结果: off 恒 false / full 恒 true / latest = 会话头部 true — 被同会话更新请求取代的为 false; 在途未定按 true — 暂存可看, 在途判定 = 无 response 或流式 placeholder (`ResponseData::is_inflight`: status=0 且无 error, SSOT)) 与 body 存储状态一致: `false` → `req_body_raw` 为空串且 `raw_resp_body` 为空串 (反向不必然 — 流式响应本就不保留 SSE 字节, 与开关正交). 已声明例外窗口: 新请求 push 已前移 leaf 而其 attach 尚未执行的一瞬, 旧头部 `audit_retained=false` 但 raw 仍在场 — latest 的回收统一发生在 attach, 窗口有界 (所有 proxy 路径含错误/断开均无条件 attach) 且错误方向安全 (提前显示占位而非泄露). `true` → `req_body_raw` 为完整快照 (半捕获撕裂被 CFG-7 的 per-request 原子性排除; latest 档在途窗口的暂存属例外 — attach 时裁定, 回收 walk 同按在途判定跳过未 finalize 祖先). 派生消费面: `ForwardRecord.audit_capture_off = !audit_retained` (WebUI 轮次详情弹窗完整数据 tab [quant#305 前为独立 raw 弹窗] 与 usage 审计溯源弹窗的 "未捕获" 占位判据, 优先级高于 streamed 空态提示); `GET /api/records/{id}?view=parsed` 对未保留请求恒 `parsed_request = null` + `parse_error = "req_body not captured (audit_capture not retained)"` (诚实呈现缺失, 不伪造空对象 — 尊重事实原则). timeline (req_delta_messages / tail) 内容不受档位影响 — B1 起从 BlockPool 派生 (DTO-5), raw body 不是其内容数据源 (唯一残留: `tail.length` 的末级 fallback 在 parsed 缺失场景读 `raw_resp_body.len()`, 未保留下为 0 — 仅影响 length 数字, 不影响内容渲染).

**Properties**:
- `prop_audit_capture_off_body_empty_and_marked`: off 请求 (同协议 / 跨协议 / 流式) 转发行为不受影响, record 两侧 body 为空 + `audit_capture_off = true`; on 请求 `audit_capture_off = false`. 🔁→`audit_capture_off_still_forwards_and_marks_uncaptured` + `audit_capture_off_streaming_still_forwards` + `audit_capture_off_cross_proto_marks_uncaptured` (`tests/integration.rs`)
- `prop_audit_capture_off_parsed_view_reports_uncaptured`: off 请求的 parsed view 恒 `parsed_request = null` + 显式 parse_error 未捕获文案. 🔁→`audit_capture_off_still_forwards_and_marks_uncaptured` (`tests/integration.rs`)
- `prop_audit_capture_off_ui_placeholder_shown`: WebUI 轮次详情弹窗完整数据 tab 与 usage 审计溯源弹窗对 off 请求显示未捕获占位 (判据统一为 `audit_capture_off` 结构化字段, 非空 body 探测). 🔁→`audit_capture off 时完整数据 tab 显示未捕获占位` + `audit_capture off 时 usage 审计溯源弹窗同样占位` (`tests/webui/im-ui.spec.ts`)

---

## 6. CFG: 双层配置

> 信任域 B. static + dynamic 双层配置的合并 / CRUD / 持久化正确性.

### CFG-1 OverrideMode 合并语义

**陈述**: 对每个 id, 实际生效值由 OverrideMode 决定:
- `Default`: dynamic 优先于 static.
- `PreferStatic`: 强制 static, 忽略 dynamic.
- `Disabled`: 从 effective view 完全排除.

**Properties**:
- `prop_default_dynamic_wins`: Default 模式下, static + dynamic 都有同 id → 用 dynamic. ✅
- `prop_default_static_fallback`: Default 模式下, 仅 static 有 → 用 static. ✅
- `prop_prefer_static_ignores_dynamic`: PreferStatic 模式下, 用 static 原值. ✅
- `prop_disabled_excluded`: Disabled 模式下, id 不出现在 effective view. ✅

### CFG-2 Effective source 4 种标签正确

**陈述**: 每个 effective item 的 source 标签必须正确反映其来源:
- `static`: 仅 static 有此 id.
- `dynamic`: 仅 dynamic 有此 id.
- `dynamic_override`: static + dynamic 都有, decision=Default → 用 dynamic.
- `static_preferred`: static + dynamic 都有, decision=PreferStatic → 用 static.

**Properties**:
- `prop_source_label_matches_actual_origin`: source 标签 == 实际生效值的来源. ✅
- `prop_runtime_assert_effective_value_matches_source`: 在 consistency-check 模式下, 断言 effective_view[i].value == 对应来源的 value. ✅

### CFG-3 CRUD 操作语义

**陈述**:
- POST 创建 dynamic-only item, id 与 static 冲突 → 409.
- PUT 编辑: id 在 static 中 → 自动 fork dynamic override (git-style).
- DELETE 仅作用于 dynamic-only item; **只要 static 基线存在 (无论有无 dynamic override), 一律 409** (#156: 旧 "删 override 露出 static 返回 204" 语义让用户误以为删除成功, 而 item 仍存活, 在"下线止血"场景下是安全事故; 撤销 override 的正道是 decision).
- PATCH `/{id}/decision` 切换对 static id 的决策.
- DELETE `/{id}/override` (#348 "重置为空态"): 撤销 static id 的 dynamic 覆盖 — 删除 dynamic override (若有) + 清除 decision (若有) 回 static-only 基线, 单次 state.toml RMW (一次 atomic_write 同时改写两段, 无中间态); **幂等** (基线上无可删痕迹仍 204); 非 static id (dynamic-only / 不存在) → 404 (纯动态条目的清空是 DELETE `/{id}` 的既有管辖).

**Properties**:
- `prop_post_conflict_with_static_returns_409`: POST 创建与 static 冲突的 id → 409. ✅
- `prop_put_forks_dynamic_when_id_in_static`: PUT 编辑 static id → 创建 dynamic override. ✅
- `prop_delete_static_baseline_rejected`: DELETE static 基线存在的 id (static-only / static+override) → 409; dynamic-only → 204 且从 effective 消失. ✅
- `prop_patch_decision_toggles_override_mode`: PATCH decision 正确切换 OverrideMode. ✅
- `prop_delete_override_resets_to_static_baseline`: DELETE `/{id}/override` — static+override (先 prefer_static) → 204 且 source 回 `static` + value 回 static 值 + decision 回 default (无残留); 幂等重放 → 204; dynamic-only id → 404 且条目不动. ✅ (#348, 存储层配套 `config::table_tests::reset_dynamic_clears_override_and_decision` / `reset_dynamic_idempotent_on_baseline`)

### CFG-4 持久化原子性

**陈述**: 先写 state.toml (atomic write + fsync), 再更新内存. 写失败时内存回滚. atomic write 的崩溃持久性闭环 (#365, 2026-10-20): tmp 文件 `sync_all` → `rename` → **父目录 best-effort fsync** (失败 WARN 不失败 — rename 已成功, 文件已可达; 此处失败只弱化崩溃窗口) — 目录项变更落盘, 崩溃后 rename 结果可持久 (ext4 auto_da_alloc 通常兜底但非保证); 崩溃注入测试不做 (文件系统级故障注入成本高于收益, 以 fsync 语义 + 设计论证保证).

**Properties**:
- `prop_persist_failure_rolls_back_memory`: state.toml 写失败时, 内存层不留下半提交状态. ✅
- `prop_atomic_write_no_corrupt_file`: atomic_write 用 tmp + rename, 中途崩溃不留下损坏的 state.toml. ✅
- `prop_persist_failure_rollback_under_concurrency`: 跨表并发写时, 一表 persist 失败回滚不影响另一表 in-flight 写入. ✅
- `prop_persist_failure_rollback_under_concurrency_cross_table`: 跨表完整覆盖 (装配 SecretTable + ProviderTable 共享 persist_lock + Decisions + 同一 state_path, 与 server.rs 一致): 只读窗口内双表并发写全失败 → 内存各自回滚互不污染 + 共享 Decisions 完全回滚且跨子表隔离 + state.toml 字节级不变; 窗口恢复后另一表写入成功提交, 终态内存/磁盘精确集合断言. ✅ (2026-09-17 补齐, 原 "单表降级 + 跨表作为后续工作" 注记关闭; 共享 state_path 下只读窗口对两表对称失败, "窗口内一表失败 + 另一表并发成功" 经锁序论证结构性不可达, 故按三确定性阶段覆盖)

### CFG-5 跨表并发安全

**陈述**: SecretTable 与 ProviderTable 共享 persist_lock (串行 RMW) 与 Decisions (同一份内存). 跨表并发写不丢更新.

**Properties**:
- `prop_concurrent_upserts_no_lost_update`: 单表 N 线程并发 upsert 不丢更新 (persist_lock 串行 RMW 基线). ✅
- `prop_concurrent_writes_serialized_via_persist_lock`: 跨表 (SecretTable + ProviderTable 共享 persist_lock + 同一 state_path + 同一 Decisions Arc, 与 server.rs 启动装配一致) 并发 upsert — 两表 effective 各含全部项 (跨表不丢更新) + 从磁盘 `load_or_empty` 重载得到的 DynamicState 同时含两表 dynamic 段 (persist_lock 串行 RMW, state.toml 不撕裂, 无跨表段覆盖). ✅
- `prop_cross_table_shared_decisions_isolation`: 共享 Decisions Arc 的跨表并发 `set_decision` (各改自己子表) 互不串扰 — secret id 的 decision 不误写到 providers 子表, 反之亦然; 合并后 state.toml 同时保留两子表 decision. ✅

> **覆盖现状**: CFG-5 的两个 property (`prop_concurrent_writes_serialized_via_persist_lock` + `prop_cross_table_shared_decisions_isolation`) 已实现跨表完整覆盖 — 装配方式与 `server.rs` 生产路径一致 (共享 `Arc<Mutex<()>>` persist_lock + 共享 `Arc<RwLock<Decisions>>` + 同一 state_path); CFG-4 的跨表失败回滚由 `prop_persist_failure_rollback_under_concurrency_cross_table` (CFG-4 节) 覆盖.

### CFG-6 悬空 decision 清理 (prune)

**陈述**: decision 仅作用于当前 static 层存在的 id. state.toml 中指向已不存在 static id 的悬空 decision 在启动时被清除 (内存 + 尽力持久化, 逐条 WARN), 防 "static id 删除后重新加入时静默继承旧 decision" (如 disabled → 条目从 WebUI 消失且无提示, 2026-09-13 排查).

**Properties**:
- `prop_prune_dangling_decisions`: 任意 (id 池 × static 存活子集 × 子表归属 × mode) 组合下, prune 清除的恰是全部悬空条目 (有非 Default decision 且不在对应 static 集合), 存活 id 的 decision (mode + 归属) 原样保留. ✅
- 场景回归: `prune_disabled_secret_id_revive_no_longer_shadowed` (`src/config/mod.rs`) — static id 复活后查询回退 Default (未被残留条目遮蔽). ✅

### CFG-7 audit_capture 持久化与恢复 (B2; 三态扩展 2026-09-24 #273; errors→latest + 默认开启 2026-10-12 quant#307)

**陈述**: 详细日志三态开关 `audit_capture` (`off`/`latest`/`full`) 是 DynamicState 顶层动态字段 (state.toml, serde default `latest`; 反序列化兼容旧 bool: `false`→off / `true`→full, 与旧 errors 档: `"errors"`→latest 显式迁移 — latest ⊇ errors, 错误请求必为会话头部而保留, 无排障能力损失; **非** `[server]` 静态段, WebUI 经 `PUT /api/settings` 即时切换):
- **写序**: `set_mode` 先持久化 state.toml (RMW, 与 provider/secret/apikey 表共享 persist_lock) 再更新内存 AtomicU8; 持久化失败时内存保持旧值 (回滚, 与 `DynamicTable::set_decision` 同型 — CFG-4 语义在动态标量字段上的实例).
- **重启恢复**: 启动时从 state.toml 加载初值; 旧版 state.toml 无此字段 → serde default `latest` (默认档翻转, quant#307: 用户出故障时至少有会话头部最新一次请求可查; 不存在 "缺字段启动失败").
- **per-request 原子**: push 路径读一次快照进 `CallEvent.capture_mode`, attach 决策统一收口在 `dag::attach_response` (调用方照填 raw; 不 retain 时清自身 raw; latest 档额外回收同会话祖先链 raw — 每会话稳态恰头部一份, fork 共享前缀一并回收, 其他会话的 leaf 永不在本链祖先位 (fork 仅发生于 parent≠leaf 且 leaf 只前进), 跨会话不误伤) — 请求在途时切换开关不产生 "req 存了 + resp 空" 或反向的半捕获撕裂. 决策 SSOT: `config::AuditCaptureMode::capture_req` (push) / `retain(is_session_head)` (attach + view, 头部判定 = node == session.leaf_id) / `recycle_superseded` (attach 祖先回收); latest 语义: 出错会话停滞 → 错误请求即头部保留; 重试延续同会话 (parent=errored leaf) → 新重试落地回收上次尝试 ("同一错误存 n 遍意义有限").

**Properties**:
- `prop_audit_capture_latest_mode_keeps_session_head_only`: latest 档每会话仅头部最新一次请求保留 raw — 会话前进 (次请求 attach) 后旧请求双侧回收 + 未保留标记; 错误请求 (停滞会话头部) 保留; timeline (B1 blocks 派生) 不受回收影响. 🔁→`audit_capture_latest_mode_keeps_session_head_only` (`tests/integration.rs`) + `attach_latest_mode_recycles_ancestors_keeps_head` / `attach_latest_mode_recycle_spares_timeline_b1` / `attach_latest_mode_error_head_retained` / `attach_latest_mode_retry_recycles_previous_attempt` (`src/dag/mod.rs`)
- `prop_audit_capture_latest_recycle_safety_edges`: 回收边界四件套 — fork 后 S2 前进不误伤 S1 leaf (共享前缀回收) / 迟到 attach (非头部) 自身回收 / 在途祖先 (无 response 或流式 placeholder, `ResponseData::is_inflight`) 跳过回收保持暂存可看. 🔁→`attach_latest_mode_fork_spares_other_session_head` + `attach_latest_mode_late_attach_and_inflight_ancestor` + `attach_latest_mode_streaming_placeholder_ancestor_spared` (`src/dag/mod.rs`)
- `prop_audit_capture_legacy_errors_migrates_latest`: 旧 errors 档 (state.toml 字符串 / PUT body) 显式迁移 latest, 不炸启动. 🔁→`audit_capture_legacy_errors_state_toml_migrates_latest` (`src/state.rs`) + `audit_capture_mode_serde_roundtrip_and_legacy_migration` (`src/config/mod.rs`)
- `prop_audit_capture_legacy_bool_migrates`: 旧 bool 形态的 state.toml 无损迁移 (false→off / true→full), 不炸启动. 🔁→`audit_capture_legacy_bool_state_toml_migrates` (`src/state.rs`)
- `prop_audit_capture_persist_failure_keeps_old_memory`: 持久化失败 (目录只读) 时内存保持旧值, 不留半提交状态. 🔁→`audit_capture_set_mode_failure_keeps_old_memory` (`src/state.rs`)
- `prop_audit_capture_restart_round_trip`: set_mode 落盘后, 重启路径 (`load_or_empty` → `new`) 读回同一档位; `PUT /api/settings` 后 state.toml 含新值 (string 三态), 非法 body (非 JSON / 未知档位 / 缺字段) 统一 400. 🔁→`audit_capture_set_mode_persists_and_round_trips` (`src/state.rs`) + `audit_capture_settings_api_shape_validation_and_persistence` (`tests/integration.rs`)
- `prop_audit_capture_legacy_state_defaults_latest`: 旧版 state.toml 无 audit_capture 字段 → 加载为 latest (默认档, quant#307). 🔁→`audit_capture_old_state_toml_without_field_defaults_latest` (`src/state.rs`)
- `prop_audit_capture_inflight_request_keeps_push_decision`: 在途请求的捕获行为由 push 时快照决定 — off→on 切换后, 已 push 的请求仍两侧不捕获; on→off 切换后, 已 push 的请求仍两侧完整捕获. 🔁→`audit_capture_toggle_inflight_request_keeps_push_decision` + `audit_capture_toggle_off_inflight_still_captures_both_sides` (`tests/integration.rs`)

### CFG-8 privacy_scan_groups 组开关持久化 (镜像 CFG-7 模式, #361 收编)

**陈述**: privacy scan pattern 语义分组 (cloud/ai/vcs/chat/crypto, 组名→bit 映射
SSOT = `src/privacy.rs::PatternGroup`) 的组开关 map 是 DynamicState 顶层动态字段
(state.toml `privacy_scan_groups`; **只存关掉的组** — 缺省/空 = 全组开, serde
default 兼容旧 state.toml). 语义镜像 CFG-7 audit_capture:
- **运行时态**: `src/state.rs::PrivacyScanGroups` (AtomicU32 位掩码); 扫描 task
  与 alerts 视图经共享 mask 读;
- **写序**: PUT 先持久化 state.toml (RMW, 共享 persist_lock) 再更新内存位掩码
  (持久化失败保持旧值, 同 CFG-4 语义);
- **API**: `GET/PUT /api/privacy-scan/settings` — PUT **全量替换** (非增量);
  未知组名 400; static `[privacy_scan] mode = off` 档下 PUT 拒绝 (组开关不能
  越过 static 总闸 — 只收窄 pattern 面, 不能开启扫描); alerts 响应内嵌 groups;
- **组开关只收窄**: mask 只能从 pattern 集合中扣除整组, 不新增 pattern, 不影响
  PRIV 红线.

**Properties**:
- `prop_privacy_groups_put_semantics`: PUT 全量替换 / 未知组名 400 / off 档拒绝; PUT 后经 reopen (state.toml 重载) 组开关保持生效. 🔁→`privacy_scan_settings_validation_and_reopen` (`tests/integration.rs`)
- `prop_privacy_groups_mask_gates_only_narrow`: 位掩码只门控扫描与视图 (组关 → 该组 pattern 零告警); 全组关→再开恢复扫描能力; 组开关端到端生效. 🔁→`group_mask_gates_scanning_and_view` + `all_groups_off_then_reopen_recovers_view` (`src/privacy.rs`) + `privacy_scan_group_toggles_gate_patterns_end_to_end` (`tests/integration.rs`)
- `prop_privacy_groups_off_mode_gated`: static off 档下 GET alerts/settings 返回 `enabled:false` / PUT 拒绝 400 — off 总闸优先于组开关 (与 PRIV-4 三态分发一致). 🔁→`privacy_scan_settings_off_mode_behavior` (`tests/integration.rs`)

---

## 7. SEC: 安全姿态

> 跨域. secret-guard 的安全不变量, 任何路径不得违反.

### SEC-1 GET 永不返回真实敏感值

**陈述**: GET API 永不返回 secret 的 `value` / provider 的 `api_key` 真实值, 用 mask_value 占位.

**Properties**:
- `prop_get_secret_masks_value`: GET /secrets 返回的 value 字段是 mask (如 `sk-****`), 非真实值. 🔁→`mask_value_hides_full_content` (`src/secrets.rs`) + `secrets_api_create_lists_update_delete` 内嵌 value_masked 断言 (`tests/integration.rs`)
- `prop_get_provider_masks_api_key`: GET /providers 返回的 api_key 字段是 mask. 🔁→`effective_snapshot_includes_provenance_and_masks_api_key` (`src/provider.rs`) + `providers_api_lists_existing` 内嵌 api_key_masked 断言 (`tests/integration.rs`)
- `prop_no_real_secret_in_any_json_response`: 任意 GET 响应 (含 ForwardRecord / EffectiveSnapshot / SessionSummary / ModelPreview 等) 不含真实 secret value. ✅ (穷举式扫描: 遍历全部读端点, 非 2xx 即断言失败; #358 起 needle 域含转义敏感字符 — `"` / `\` / 控制字符 — 且 raw + JSON 转义双形态匹配, 植入非 vacuous 由 redact 审计 by_secret 守卫)
- `prop_no_real_api_key_in_any_json_response`: 同上, 不含真实 api_key. ✅ (同上, api_key 维度; needle 为混合转义敏感字符单值)
- `prop_sec1_scan_covers_all_router_get_routes`: 扫描端点清单 ⊇ router 装配的实际 GET `/api/*` 路由 (机械对账, #358: axum 0.8 无路由遍历 API, 从 `web::router()` + `build_router` 装配源码 include_str! 编译期锁定提取; 新增 GET 端点未同步扫描清单即红). ✅

**已登记例外与边界注记** (2026-10-23 #361 收编, §99):
- **privacy scan alerts 疑似明文回显** (`GET /api/privacy-scan/alerts`, #257): 告警条目回显 pattern 命中的**未登记** token 疑似明文 — 产品设计意图 (引导用户核对后登记, 人回路), 信任域与 `req_body_raw` 相同 (本地单用户进程, WebUI 本已可见原文). 先例授权 = PR #303 (R3); 本条为其正文化登记 (旧状态: 裁决仅挂 PR 描述, 读者按契约字面会误判违约).
- **显式 `fail_open` opt-in 的回显边界 — 已裁决不登记为例外** (#383 方案 D, 裁决 2026-10-21): 被跳过脱敏的 secret 随 record `req_body_raw` / preview 回显的冲突面, 触发前提已被配置期 fail-fast 拒绝 (弱 gen_spec / 过短 real, RED-9) 消灭至仅剩 adversarial 构造形态 (默认 Auto 模式概率天文级). 边界事实记录 = `docs/known-limitations.md` "redact" 节; 安全敏感部署保持默认 `fail_closed` (SEC-10). 本档扫描测试 (`prop_no_real_secret_in_any_json_response`) 只覆盖 redact 成功路径 — 读者不应据其推断 fail_open 路径受守卫.

### SEC-2 RedactError 不携带 secret 明文

**陈述**: RedactError 只携带 secret_id + reason, 类型系统级保证不含 secret value.

**Properties**:
- `prop_redact_error_struct_has_no_value_field`: RedactError struct 字段集合不含 value. 🔁→`RedactError` 类型级保证 (enum 无 value 变体, 陈述自带); 运行时专项测试缺失
- `prop_redact_error_debug_no_secret_leak`: RedactError 的 Debug 输出不含 secret 明文. ✅

### SEC-3 assert/panic/log 不泄漏 secret

**陈述**: 任何 assert / panic / log 消息不得包含 secret 明文.

**Properties**:
- `prop_assert_messages_no_secret`: assert/panic 消息中不含 secret.value (即使用于诊断). ✅ (consistency-check feature gate, CI 全量档 `just check` 执行)
- `prop_log_messages_no_secret`: tracing log 不输出 secret.value. ✅
- `prop_trace_span_no_query_string`: HTTP trace span 只记 path 不记 query — query 可能携带 key/token 类敏感参数 (曾用名 SEC-C4a, 2026-10-23 #361 收编). 🔁→`trace_span_no_query_string` + `trace_span_omits_query_string` (`src/server.rs` / `tests/integration.rs`)
- `prop_safe_url_log_strips_sensitive_components`: 字符串 URL 落 debug 日志前经 `safe_url_for_log` 剥离 userinfo / query / fragment (query 可能携带 `?key=...` 类客户端凭证, 如 Gemini); URL 解析失败的 fallback 分支也至少剥 query (曾用名 SEC-C4 / SEC-C4b, 2026-10-23 #361 收编). 🔁→`safe_url_for_log_strips_query_and_fallback_strips_query` + `safe_url_strips_userinfo_query_fragment` + `safe_url_keeps_scheme_host_port_path` (`src/proxy/recorder.rs`)

### SEC-4 headers 脱敏

**陈述**: 记录存储的 HTTP headers 中, auth/cookie 类敏感 header 必须脱敏为 `<redacted>`. 名单 = 硬编码黑名单 ∪ `[redact] redacted_headers` (用户追加, 归一化后精确匹配, 默认空 = 行为不变).

**Properties**:
- `prop_auth_headers_redacted_in_record`: Authorization / x-api-key / x-goog-api-key / cookie 类 header 在 record 中为 `<redacted>`. 🔁→`redact_headers_masks_secrets` (`src/proxy/helpers.rs`; authorization / x-api-key / x-goog-api-key)
- `prop_set_cookie_redacted`: 上游 Set-Cookie header 在 record 中脱敏. ✅ (`prop_set_cookie_redacted` + `prop_set_cookie_redacted_multi_value`, `src/proxy/helpers.rs`)
- `prop_custom_token_headers_redacted`: 含 "token" / "secret" 关键词的自定义 header 也脱敏. ✅
- `prop_configured_headers_redacted`: `[redact] redacted_headers` 配置的 header (归一化: trim + lowercase) 在 record 的 req_headers / resp_headers 中为 `<redacted>`; 未配置的无关 header 不受影响; 匹配为精确匹配非子串. 🔁→`redact_headers_extra_config_hits_custom_header` + `redact_headers_extra_is_exact_match_not_substring` (`src/proxy/helpers.rs`) + `normalize_trims_lowercases_and_skips_empty` (`src/state.rs`) + `redacted_headers_config_masks_custom_header_in_record` (`tests/integration.rs`, 端到端)

  注: "key" 关键词过于宽泛 (会误伤 `x-request-key-hash` 等正常 header), 故不纳入关键词匹配; 已知 key 类 header (如 `x-api-key` / `x-goog-api-key` / `api-key` / `x-anthropic-api-key`) 由 `prop_auth_headers_redacted_in_record` 的显式黑名单覆盖.

### SEC-5 PolicySnapshot 不进 WebUI DTO

**陈述**: DAG Node 持有的 PolicySnapshot (含 secret value) 仅后端用, 永不序列化进 WebUI DTO.

**Properties**:
- `prop_policy_snapshot_not_in_forward_record`: ForwardRecord JSON 不含 PolicySnapshot 字段. ✅
- `prop_policy_snapshot_not_in_session_summary`: SessionSummary JSON 不含 PolicySnapshot. ✅

### SEC-6 本地监听 + 内部 URL 不外泄

**陈述**: 默认监听 127.0.0.1. `/api/*` 未匹配子路径返回 404, 绝不进入 forward.

**Properties**:
- `prop_default_host_localhost`: 默认 host=127.0.0.1. ✅
- `prop_internal_url_404_no_forward`: `/api/unknown` → 404, 不发送到上游. 🔁→`web_namespace_not_forwarded_to_upstream` + `unmatched_path_returns_404` (`tests/integration.rs`)

### SEC-7 Host 白名单 + Origin/Sec-Fetch-Site 校验 (防 DNS rebinding)

**陈述**: server 层最外层 middleware 对所有请求校验 Host 白名单 (防 DNS rebinding
— 单用户模式下 "同源策略兜底" 的假设被 rebinding 击穿); 对 `/api/*` 非安全方法
校验 Origin / Sec-Fetch-Site (CSRF 纵深). Host 校验为**全值** (多值 Host 的每个值,
2026-10-20 #356 加强 — hyper 会把规范上非法的多值 Host 传递到应用层) 且覆盖
absolute-form target 的 URI authority (权威混淆拒绝). 白名单语义 SSOT 见
`src/server_host_guard.rs` 头部: 显式 port 必须匹配; **未声明**的域名 Host 一律
拒绝; loopback IP 字面量 / 配置 host / `localhost` / 空 host 放行; 配置 host 非
loopback 时任意 IP 字面量放行; `[server] allowed_domains` 声明的信任域名按名字
精确匹配且端口宽松 (反代 + 域名部署形态).

**Properties**:
- `prop_host_whitelist_rejects_domain_host`: 域名形式 Host (rebinding 载体) 对任意路由 (`/`, `/api/*`) 返回 403; port 不匹配 / 畸形 Host 同样 403. 🔁→`host_guard_rejects_domain_host_on_all_routes` (`tests/integration.rs`) + `loopback_config_rejects_domain_and_foreign_ip` (`src/server_host_guard.rs`)
- `prop_host_whitelist_allows_loopback`: loopback IP / localhost / 配置 host / 空 host (port 匹配) 放行; 配置 host 非 loopback (0.0.0.0 / LAN IP) 时任意 IP 字面量放行、域名仍拒. 🔁→`host_guard_allows_loopback_host` + `non_loopback_config_allows_any_ip_literal` + `portless_host_only_allowed_on_default_port`
- `prop_allowed_domains_declared_pass_undeclared_reject`: 声明域名 (含无端口/$http_host 端口形态/大小写) 放行且 Origin 同享; 未声明域名 / 后缀拼接 / 前缀拼接仍拒; IP 字面量条目跳过 ≠ 放行. 🔁→`allowed_domains_lets_declared_domain_pass_and_others_reject` (`tests/integration.rs`) + `declared_domain_ignores_port_and_case` + `undeclared_domain_still_rejected_even_with_allowlist` + `allow_domains_skips_ip_literals_and_noise` + `origin_with_declared_domain_allowed` (`src/server_host_guard.rs`)
- `prop_api_write_requires_browser_same_origin`: 非安全方法的 `/api/*` 请求带恶意 Origin / `Origin: null` / `Sec-Fetch-Site: cross-site` → 403; 两 header 缺席 (SDK 场景) 或同源值 (same-origin / same-site / none) 放行; GET 豁免. 🔁→`api_post_rejects_cross_origin` + `api_post_allows_missing_or_same_origin_headers` (`tests/integration.rs`)
- `prop_host_whitelist_all_values_and_absolute_form` (#356, 2026-10-20 加强): 多值 Host (HTTP/1.1 规范上非法, hyper 仍传递) **全值校验** — 任一值不在白名单 (含非 UTF-8 畸形值) 即 403 (修复前 `HeaderMap::get` 只检首值, 第二值免检实测可 200); absolute-form target 的 URI authority 同过白名单 (与 Host 分裂的权威混淆拒绝). 任意串判定永不 panic + 未声明域名形态恒拒由 proptest 守卫. 🔁→`host_guard_duplicate_host_and_absolute_form_edges` (`tests/integration.rs`) + `prop_authority_allowed_never_panics` + `prop_undeclared_domain_form_always_rejected` (`src/server_host_guard.rs`)

### SEC-8 敏感落盘文件 owner-only (0600)

**陈述**: state 目录内的敏感工件 (state.toml 明文 secret/api_key, #157;
usage.sqlite3 redact 审计 **及其 `-wal`/`-shm` 侧车**; pricing.json) 在 unix 下权限
owner-only (0600): 新建即 0600 (`util::create_owner_only` / 写后收紧), 启动加载时
对旧版本残留文件 best-effort chmod 收紧 (失败 WARN 不阻塞; 设备文件跳过).
sqlite 侧车在首个写事务时才创建 (open 处收紧追不上), 由 writer 线程在每批
落库后收紧 (`tighten_wal_sidecars`, 幂等). 非 unix 平台无 POSIX mode, no-op.

**Properties**:
- `prop_state_file_owner_only`: `atomic_write` 写出的文件 mode & 0o777 == 0o600 (rename 重写后不回退); 0644 残留在 `load_or_empty` 时被收紧. 🔁→`atomic_write_creates_owner_only_mode` + `load_or_empty_tightens_loose_permissions` (`src/config/mod.rs`)
- `prop_usage_sqlite_owner_only`: `open_file_db` 创建/打开的 usage 库文件 0600 (含新建即收紧); `-wal`/`-shm` 侧车在首批写入后 0600. 🔁→`open_file_db_creates_owner_only_mode` + `wal_sidecars_tightened_after_first_write` (`src/usage/store.rs`)
- `prop_pricing_cache_owner_only`: `write_disk` 落盘的 pricing 缓存 0600. 🔁→`write_disk_owner_only_mode` (`src/usage/pricing.rs`)

### SEC-9 API/WebUI 响应携带 nosniff

**陈述**: 所有 WebUI / JSON API / auth 响应带 `x-content-type-options: nosniff`
(`crate::state::NO_STORE` header 组成员, SEC-S1) — 阻止浏览器 MIME sniffing, 对
`escapeHtml` 纪律的纵深兜底。转发链响应**不带** — FWD-1 byte-exact 禁止网关向上游
响应追加 header, 由 fwd_* property 族隐式守卫。

**Properties**:
- `prop_response_nosniff_header`: `/` (HTML) / `/api/*` (JSON) / `/api/*` 404 兜底响应均含 `x-content-type-options: nosniff`. 🔁→`webui_and_api_responses_carry_nosniff` (`tests/integration.rs`)

### SEC-10 降级偏安全 (fail-safe degradation)

**陈述**: 在 secret-guard 无法维持核心保证 (real secret 不出现在未授权位置) 的降级
路径上, 默认策略必须**不扩散 real secret** — 请求侧降级 (mock probing 耗尽 /
codec-less 协议 + secrets) 默认拒绝转发 (503, 上游零请求); 响应侧降级 (codec parse
失败 fallback) 默认保留 Mock 透传 (Mock 按 RED-5 设计为可安全暴露). real 进入更大
暴露面 (上游 / 易被日志采集的失败响应体) 必须显式 opt-in (`on_probe_exhausted =
"fail_open"` / `on_unsupported_protocol = "fail_open"` / `on_fallback_restore =
"restore"`). 三个开关: `[redact] on_probe_exhausted` / `[redact]
on_unsupported_protocol` / `[redact] on_fallback_restore`. 注: probing 耗尽的弱配置
触发面自 2026-10-21 起在配置期被 fail-fast 拒绝 (RED-9 "配置期弱配置拒绝", #383
方案 D) — fail_open 的 record 真值回显冲突面 (SEC-1) 收敛至仅 adversarial 形态.

**Rationale (不对称性)**: 可用性损失 (请求被拒 / 客户端看到 Mock) 可重试恢复 —
重试 / 换协议路径 / opt-in; 机密性损失 (real 随上游请求或客户端日志扩散) 不可逆.
失败/降级响应体是最高概率被客户端日志系统 / 错误追踪 / 会话记录采集的内容, 把
real 还原进去等于精准投放泄露. 故默认"偏安全", 暴露侧行为一律显式 opt-in.

**Properties**:
- `prop_degradation_defaults_are_safe_side`: 三个降级开关 (`OnProbeExhausted` / `OnUnsupportedProtocol` / `OnFallbackRestore`) 的 `Default::default()` 均为安全侧 (FailClosed / FailClosed / Withhold), 且 `RedactConfig::default()` ([redact] 段缺字段时的 serde 回退) 与之一致 — 任一默认翻回暴露侧都是安全姿态回归. ✅ `src/config/mod.rs::prop_degradation_defaults_are_safe_side`
- `prop_degradation_request_side_refused_by_default`: 默认配置下, 请求侧降级路径出站无 real secret — codec-less 协议 (gemini) + secrets → 503 + 上游零请求; probing 耗尽 → 503 + 上游零请求 (后者测试显式配 fail_closed, 默认值等价由 `prop_degradation_defaults_are_safe_side` 锁定). 🔁→`gemini_secrets_fail_closed_returns_503_zero_upstream_hits` (默认路径) + `fail_closed_mode_returns_503_when_probing_exhausted` (显式 fail_closed 行为) (`tests/integration.rs`)
- `prop_degradation_response_side_withholds_real_by_default`: 默认配置 (withhold) 下, 响应侧降级路径 (reader-拒绝 fallback) 的客户端 body 含 Mock 不含 real (原字节透传) + mock-not-restored WARN (detail 含 opt-in 提示; WARN 仅在降级体实存 mock 时打 — 零命中 (eg 429 error envelope) 降 debug, #395 降噪 gate, 数据流不变), 同协议 / 跨协议两路径对称. 🔁→`reader_reject_withholds_real_secret_by_default_same_proto` + `reader_reject_withholds_real_secret_by_default_cross_proto` + `stream_non_sse_error_body_without_mock_skips_mock_not_restored_warn` (降噪面: 零 mock → 无 WARN + 判型 WARN 保留) (`tests/integration.rs`)

### SEC-11 SG 自有凭证自动保护 (auto-protect overlay)

**陈述**: secret-guard 自身持有的两类凭证 — ① sg API token (WebUI 动态签发 `sg_*` +
静态 `[[auth.api_keys]]`), ② 登记的 provider key (`api_key` / `api_key_file`) —
**免配置**自动纳入出站保护: 凭证明文出现在请求 body 的任意位置 (含非 chat 形状) 时,
转发到上游的 body 中该明文被替换为确定性等长 mock (`protect::mock_for`, 强制 Plain
shape). 机制是 **dispatch 层的字节层替换** (body 收集后 / 路径分叉前), 与 user-secret
IR 机制正交:

- **不参与路径选择判据**: 透传快捷分支 / `on_unsupported_protocol` 停损的判据仍是
  *user* SecretTable 是否为空 — 自动保护对任意协议 (含 codec 未覆盖的 gemini/ollama)
  与任意 body 形状一致生效, 不把透传路径升级成 IR 解析 (BadBody/503 回归源), 也不触发
  codec-less 503 (保护面扩大不改变路径选择).
- **sg token 生命周期** (注册表内存态, 磁盘仍 hash-only): 签发 (`issue`, 创建即生效) /
  静态装载 (`new`, 含 disabled) / 呈现 (`lookup` 命中 — "呈现 ⇒ 保护", 覆盖重启后动态
  key 明文不可恢复的缺口) 注册; 撤销 (`revoke`) 移除 (鉴权面已死, 明文保留无保护价值);
  disable/enable 不动 (保护面跟随 "已知明文" 而非鉴权态).
- **provider key per-request 派生** (无第二份簿记, SSOT = provider 表): 在役 Direct
  条目的内联 `api_key` 全集 + 本次选中 provider 的 `effective_api_key` (覆盖 file-mode).
  短于 `protect::MIN_PROTECTED_CHARS` (16) 的值不保护 (宁漏保不误替换; 真实 key 均远长).
- **user-secret 优先 (精确重合让位)**: overlay 值与 effective user secret 真值
  **精确相等**时排除出保护集 — 用户显式登记的凭证由 user-secret IR 机制全链接管
  (redact + RED-6 restore 往返; 字节层让位, 否则先替换会导致 IR 层零命中 + restore
  被静默抢占). 让位后的**策略终点跟随该 secret 的用户配置** (#410): 配 monitor 时
  终点 = 真值放行 + 审计 (RED-9) — AutoProtect 对该值让位于显式授权, 这是
  "用户登记即知情" 的配置语义而非保护漏洞; 配 reject/placeholder 则终点同 #305 族.
  残留: **子串形态** (overlay 值是 user secret 真值的真子串) 仍被字节层
  抢占 — 方向安全 (真值不外流), 但该 secret 的 restore 不成立 (known-limitations).
- **auth 关闭 + keyless provider 时**: 客户端 `Authorization: Bearer` 若是**注册表
  已知明文**的 sg token (判据 = lookup 命中 ∨ `known_plaintext`, 含 disabled — 与
  保护面同口径 "跟随已知明文而非鉴权态") → 剥离该 header (sg token 对任何上游都
  不是合法凭证, 转发无正当用途); 未命中原样保留 (BYO-key 透传语义不受影响). auth
  启用时 middleware 已同型剥离.
- **只进不出**: 响应侧不还原 (这些凭证无 "本地工具从 LLM 响应读回真值" 的正当用例);
  mock 是跨请求/跨进程确定的 (C3 前缀缓存友好同型).
- **fail-open**: 替换永不失败 (非 UTF-8 body 跳过), 保护动作绝不阻塞转发 (best-effort
  防护层, 与 RED 域 "用户显式登记" 的 fail-closed 语义有意不同).
- **privacy-scan 零干扰**: mock 强制 Plain shape (无已知前缀/结构分段) ⇒ 不命中任何
  内置 pattern (前缀/形状驱动, 无通用 high-entropy 规则) — 无排除集接线即无 "疑似
  未登记" 误报 (由 `prop_auto_protect_mock_privacy_invisible` 守卫).

**明文驻留 trade-off** (有意放宽, 见 `src/auth/apikey.rs` 头注): 内存中保留明文注册表
(磁盘不变, 永不经 API 返回). 能读进程内存者本就有更高权限; 换取 body 泄露面 (进上游
日志/训练语料) 的实质收窄.

**Properties**:
- `prop_auto_protect_replaces_provider_key_in_body`: 空 SecretTable (透传快捷分支) + keyed provider, body 含 ≥ 地板长度的 provider key → 上游收到的 body 含 mock 不含真值 (PartialJson 锁定); codec-less 协议 (gemini) 同型成立且不触发 503. 🔁→`auto_protect_replaces_provider_key_in_request_body` + `auto_protect_covers_codec_less_protocol_gemini` (`tests/integration.rs`)
- `prop_auto_protect_sg_token_immediate_and_lifecycle`: WebUI 签发返回后**下一个请求**即受保护 (创建即生效); 生命周期语义 (issue 注册 / revoke 移除 / disable 保留 / 静态装载注册 / lookup 呈现注册含重启恢复) 由单元测试族锁定; header 剥离判据含 disabled 已知明文 (与保护面同口径). 🔁→`auto_protect_sg_token_effective_immediately_after_issue` (完整 body 等值断言: 真值不出现在上游) + `auto_protect_strips_sg_token_bearer_header_when_auth_disabled` + `auto_protect_strips_disabled_static_key_header_when_auth_disabled` (`tests/integration.rs`) + `issue_registers_plaintext_immediately` / `revoke_removes_registration` / `disable_keeps_registration` / `static_load_registers_plaintext` / `lookup_registers_presented_plaintext_across_restart` / `known_plaintext_covers_disabled_static_key` (`src/auth/apikey.rs`)
- `prop_auto_protect_user_secret_precedence`: overlay 值与 effective user secret 真值**精确相等**时被排除 — 用户显式登记的 sg 凭证走 user-secret IR 机制全链 (上游看到 user mock, 响应回传 RED-6 restore 成立, 字节层零命中); 子串形态仍被字节层抢占 (残留边界, 方向安全). 🔁→`auto_protect_registered_credential_defers_to_user_secret` (`tests/integration.rs`) + `collect_excludes_user_secret_exact_values` (`src/protect.rs`)
- `prop_auto_protect_byte_layer_semantics`: 字节层替换的性质族 — 任意位置全量替换后 body 不含真值且幂等 (proptest); mock 确定性 + 等长 + 永不等于真值; 非 UTF-8 body 跳过 (fail-open); 多字节字符环绕不受扰动; 保护集地板 / 按值去重 / 长度降序. 🔁→`prop_redact_removes_real_and_is_idempotent` + `mock_is_deterministic_and_equal_length` + `redact_non_utf8_body_is_skipped` + `redact_unicode_body_untouched_around_hit` + `collect_enforces_floor_and_dedups` (`src/protect.rs`)
- `prop_auto_protect_mock_privacy_invisible`: 对各已知前缀/结构形状的真值 (AKIA/ghp_/sk-ant-/AIza/xoxb-/JWT), 强制 Plain 的确定性 mock 永不命中 privacy-scan 的任一内置 pattern (pattern 引擎端到端断言, 防 pattern 集加入通用形状规则时静默破坏前提). 🔁→`mock_is_plain_shape_no_known_prefix` (`src/protect.rs`)

### SEC-12 OIDC 登录链攻击面拒绝 (原 SEC-AUTH-1/2/3, #361 收编)

**陈述**: OIDC 登录链 (cargo feature `oidc` 门控, 默认档不编译; 测试载体
`tests/auth_oidc.rs` 同门控) 对三类攻击输入必须拒绝/防御:
- **(a) 伪造/篡改的回调与验证输入** — CSRF state 不匹配 / id_token 缺失 /
  签名错误 / PKCE 校验失败 / IdP error 参数 → 一律拒绝, 不建立会话;
- **(b) open redirect** — `next` 参数必须是站内相对路径 (外部 URL 消毒为默认页);
- **(c) 签名密钥轮换存活** — IdP 轮换签名密钥后, 运行中的 secret-guard 无需
  重启仍能完成验证 (JWKS 刷新, #198); 刷新失败时返回原始验证错误 (不吞错).

**Properties**:
- `prop_oidc_callback_rejects_attack_inputs`: (a) 族 — state mismatch / idp error 参数 / 缺 session 凭证 / PKCE 失败各自被拒. 🔁→`exchange_and_verify_csrf_mismatch` + `oauth_callback_rejects_idp_error_param` + `oauth_callback_rejects_missing_session_credentials` + `oauth_callback_rejects_pkce_verification_failure` (`tests/auth_oidc.rs`)
- `prop_oidc_next_sanitized`: (b) `next` 消毒为站内相对路径, 防 open redirect. 🔁→`login_start_sanitizes_next_url` (`tests/auth_oidc.rs`)
- `prop_oidc_survives_jwks_rotation`: (c) 轮换免重启完成验证 + 刷新失败返回原始错误. 🔁→`exchange_and_verify_survives_jwks_rotation` + `exchange_and_verify_rotation_refresh_failure_returns_original_error` (`tests/auth_oidc.rs`)

## 8. ROB: 鲁棒性 (best-effort 永不 panic)

> 跨域. 对"尝试性解析"功能的鲁棒性要求.

### ROB-1 解析路径永不 panic

**陈述**: 对 preview / delta / tool_name 等尝试性解析, 缺字段 / 类型不符 / 空数组 / 越界 都返回 None 或空, 由调用方走 fallback.

**Properties**:
- `prop_preview_never_panics`: extract_preview_and_model 对任意字节输入 (含非 JSON / 空 / 损坏) 不 panic. 🔁→`prop_preview_never_panics_arbitrary_bytes` + `prop_preview_never_panics_perturbed_json` (`src/derive.rs`)
- `prop_delta_never_panics`: extract_delta_messages_from_raw 同上. 🔁→`prop_delta_never_panics_arbitrary` + `prop_delta_never_panics_chat_json_edge_slice` (`src/derive.rs`)
- `prop_tool_name_never_panics`: toolNameOfRound 对任意输入返回合法字符串 (含 '?'). 🔁→`extract_tool_use_name_empty_returns_none` / `extract_tool_use_name_no_tool_use_returns_none` (`src/derive.rs`; 纯 find_map 无 panic 路径)

> **理想 vs 现状**: tool name 推断由后端 `extract_preview_and_model` 承担,
> 其永不 panic 由 `prop_preview_never_panics` 守卫. 原 property 文本保留以维持编号稳定 (§0.5).

### ROB-2 假设声明注释必备

**陈述**: 每个尝试性解析点必须在函数级注释显式写出:
1. 对输入的假设 (如 "假设 messages 数组中 user 在 assistant 之前").
2. 假设不成立时的降级行为.

**Properties** (人工审查项):
- `prop_extract_delta_messages_has_assumption_comment`: extract_delta_messages_from_raw 函数级注释含假设声明. 🔁→人工审查项: `extract_delta_messages_from_raw` 函数级注释含假设声明与降级行为 (`src/derive.rs`)
- `prop_extract_preview_has_assumption_comment`: 同上. 🔁→人工审查项: `extract_preview_and_model` doc 含失败容错声明 (`src/derive.rs`)
- `prop_tool_name_has_assumption_comment`: 同上. 🔁→人工审查项: `extract_tool_use_name` doc 含降级声明 (`src/derive.rs`)

> **理想 vs 现状**: 假设声明载体是 `extract_preview_and_model` 的函数级注释,
> 由 `prop_extract_preview_has_assumption_comment` 覆盖. 原 property 文本保留以维持编号稳定 (§0.5).

---

## 9. VIEW: 视图正确性机制

> 跨域. 当用视图/引用/派生字段替代原始数据存储时的纪律.

### VIEW-1 先断言后删除

**陈述**: 删除原始数据前, 必须用 `assert_eq!(derived_view, original_data)` 断言两者相等, 或写专项测试覆盖. 禁止仅凭"视图逻辑应该对"就删除原始数据.

**Properties** (人工审查项 + feature flag):
- `prop_view_deletion_has_assertion`: 任何"删除原始数据改用派生视图"的重构 commit 必须含 consistency-check 断言. 🔁→人工审查项 + 既有断言 `assert_redactions_match_map` 等 (`src/proxy/recorder.rs`, VIEW-2 表)
- `prop_consistency_check_feature_runs_in_ci`: consistency-check 断言在 CI 主链全量档 (oidc,consistency-check 合并) 中执行 (tier-collapse, 见 docs/ci.md "双宿主验证分工"). 🔁→CI step `Quality gate (just ci-merge)` (`.forgejo/workflows/ci-merge.yml`) + `FULL_TIER`

### VIEW-2 派生字段 consistency-check 覆盖

**陈述**: 所有从原始数据派生的字段必须有 consistency-check 守卫. 当前已知派生字段:

| 派生字段 | 来源 | 守卫状态 |
|---|---|---|
| `redactions` | RedactionMap | ✅ `proxy/recorder.rs::assert_redactions_match_map` |
| `preview` / `model` | extract_preview_and_model | ✅ `proxy/recorder.rs::assert_preview_model_match_source` ¹ |
| `resp_parsed` (非流式) | reader.read_response | ✅ `proxy/recorder.rs::assert_resp_parsed_matches_source_nonstream` |
| `resp_parsed` (流式) | StreamScan snapshot | ⏳ Phase A 已删除原始 SSE 字节, 派生与源物理分离, 暂无法守卫 |
| `resp_parsed` (B1 渲染派生) | response.message + 元字段 → writer | ✅ `proxy/recorder.rs::assert_tail_parsed_matches_stored` (finalize 处, 先断言后删除) |
| `req_delta_messages` | BlockPool 派生 (B1): resolve + 投影替换 + writer | ✅ `derive.rs::prop_blocks_derivation_matches_raw` (常驻) + `assert_delta_view_matches_raw` (shadow, consistency-check) |
| `session.title` | find_root_title | ✅ `dag/mod.rs::assert_session_title_matches_root_preview` |

> ¹ `preview` 守卫只覆盖 `build_call_event` 阶段 (event 构造时). `push_messages` 在
> `round_role = Tool` 时会用 `extract_tool_use_name` 覆盖 preview 为首个 ToolUse 的 name
> (前端 sidebar 三级菜单 tooltip + 颜色哈希依赖 tool name). 覆盖后的 preview 不等于
> `extract_preview_and_model(req_body_raw)` 的结果 — 此 drift 是预期的修正, 不属于守卫失败.
> 另: AuditCapture off 的请求 (`capture_mode = off` (现为三态 `CallEvent.capture_mode`), B2) `req_body_raw` 未存储为空串,
> 无对照物可比 — `assert_preview_model_match_source` 与 `assert_delta_view_matches_raw`
> (表中 req_delta_messages 的 shadow) 对其跳过, on 的请求守卫行为不变 (CFG-7 / DTO-10).

**Properties**:
- `prop_each_derived_field_has_consistency_check`: 上表中每个"待补"字段最终都有 consistency-check 断言. 🔁→`assert_redactions_match_map` 守卫状态表 (本节 VIEW-2 表格即 SSOT, 派生字段增删走表)

### VIEW-3 原始数据是核心功能真相

**陈述**: secret-guard 核心职责 (转发 + Redact) 的字节准确性是最高优先级. 任何"派生视图更优雅"的诱惑不得凌驾于数据准确性之上.

---

## 10. UI: WebUI 渲染

> 信任域 C. 跨 web/dag/index.html 的强不变量.

### UI-1 气泡数 == req_delta messages 长度 (空 delta 轮按 round_kind 分发)

**陈述**: 会话详情页 (timeline) 渲染的 Bubble 数量必须等于该 Node 的 req_delta messages 数组长度. 空 delta 轮的渲染语义按 `round_kind` (DTO-9, 后端 push 时预计算) 分发, 前端不做推断:
- `normal` → 渲染 delta 气泡 (气泡数 == delta messages 长度)
- `retry` → **0 个消息气泡** + retry 徽章 (重试轮用户没有发新消息, 渲染气泡会捏造 "用户把同一句话说了一遍")
- `no_messages` → preview fallback 单气泡 (空 body 等真无消息可渲染场景)

**Properties**:
- `prop_bubble_count_equals_ir_messages_length`: 对 N (≥1) 条 IR messages, timeline 渲染 N 个 Bubble. 🔁→`I1 守卫` (`tests/webui/im-ui.spec.ts`, 参数化 N=1/3/5)
- `prop_retry_round_renders_badge_not_bubble`: 字节级相同请求重发 → 同 session 2 轮, 仅 1 个 user 气泡 + retry 徽章 + sidebar retry 条目带 ↻ 前缀. 🔁→`UI-1 retry 守卫` (`tests/webui/im-ui.spec.ts`)

### UI-2 sidebar 条目数 == HTTP 请求数

**陈述**: 左边栏每个一级条目 (Session) 下, 二级 + 三级条目总数必须等于归属该 Session 的 HTTP 请求数 (DAG 中以该 Session 叶子为终点的链上 Node 数).

**Properties**:
- `prop_sidebar_item_count_equals_http_request_count`: 对 M (≥1) 个 HTTP 请求的 Session, sidebar 二级+三级条目总数 == M. 🔁→`I2 守卫` (`tests/webui/im-ui.spec.ts`)

### UI-3 timeline 轮次 DOM 顺序 == 数据顺序 (oldest-first)

**陈述**: timeline 中 `.tl-round` 在 DOM 里的出现顺序必须与 `state.timelineRecords` 完全一致 (oldest-first: 顶部最老, 底部最新).

**Properties**:
- `prop_timeline_dom_order_append`: append 模式 (新轮次追加) 下 DOM 顺序正确. 🔁→`I3 守卫` (`tests/webui/im-ui.spec.ts`, append 路径)
- `prop_timeline_dom_order_prepend`: prepend 模式 (滚到顶加载更早轮次) 下 DOM 顺序正确. ⏳
- `prop_timeline_dom_order_replace`: replace 模式 (切换会话) 下 DOM 顺序正确. ⏳
- `prop_timeline_dom_order_concurrent_fingerprint_mismatch`: 并发请求导致 fingerprint 错配时 DOM 顺序仍正确. ⏳

### UI-4 keyed reconciliation 不破坏 DOM 状态

**陈述**: 自动刷新触发 timeline 更新时, 公共节点的 DOM 完全保留 (scrollTop + 气泡展开状态), 仅新节点插入 / 消失节点删除.

**Properties**:
- `prop_reconcile_preserves_scrolltop`: 自动刷新前后 scrollTop Δ < 10px. 🔁→`自动刷新期间 scrollTop 保持` (`tests/webui/im-ui.spec.ts` "需求 1 (B1/B2 根治)")
- `prop_reconcile_preserves_bubble_expand_state`: 已展开的气泡在 reconcile 后仍展开. ✅ `im-ui.spec.ts` "UI-4 prop_reconcile_preserves_bubble_expand_state".
- `prop_reconcile_correct_for_all_change_modes`: keyed reconciliation 对 append/prepend/replace/完全不同 四种变动模式都正确. ✅ append (I3 守卫) + replace (切换会话, "需求 4") + 完全不同 ("UI-4 prop_reconcile_correct_for_all_change_modes"); prepend (滚到顶 lazy load) 待补.

### UI-5 末轮 response 独立 drawer

**陈述**: response 以独立 overlay drawer (`.response-drawer`) 呈现, DOM 不在 `.tl-round` 子树内; 其开合不挤占 timeline 轮次与 `#detail` 的布局几何 — `#detail` 的可视高度恒等于 wrapH (与 drawer 状态无关). (措辞外部化 2026-10-23 #361: 契约只锁外部可观察断言; 布局实现机制 — flex 与否等 — 不进契约.)

**Properties**:
- `prop_detail_height_fixed`: `#detail` height == wrapH, 不依赖 drawerH. ✅ `im-ui.spec.ts` "UI-5 prop_detail_height_fixed".
- `prop_drawer_overlay_not_in_round`: response drawer DOM 不在 `.tl-round` 子树内. 🔁→`需求 3: response 抽屉固定底部` (`tests/webui/im-ui.spec.ts`, 间接覆盖)

### UI-6 timeline 滚动状态机: followMode 是视口位置的纯派生 (↔ AGENTS.md I5)

**陈述**: timeline 的 follow/pinned 状态由 "视口距底部距离" 机械推导 (SSOT), 不由 "最近点了什么" 显式动作决定. `selectedRound` 与 followMode 解耦 (方案 X): selected 不随 follow 自动推进, 仅 "进入 follow 的显式动作" (点 Session / 点 unread badge / 初次 loadTimeline) 才重置.

**核心不变量**: `state.timelineFollow == isNearBottom()`, 即 `scrollHeight - scrollTop - clientHeight <= NEAR_BOTTOM_PX` (≈ 100px). 此判定在每次 scroll 事件 (RAF 合并) + 每次新 round 追加后由 `syncFollowMode()` 重算.

**follow 闭合不变量** (UI-6 强化): follow 状态在新 round 插入下必须保持. 形式化: 若插入前 `state.timelineFollow == true`, 则 `scrollTimelineToBottomForce()` 执行 + RAF 合并的 `syncFollowMode()` 重算后, `state.timelineFollow` 仍为 `true`. 这要求 `bottomScrollTarget` 的计算结果必须把末轮真正送到视口底附近 (`isNearBottom()` 成立), 而不是被 clamp / drawerH 错误时序带回 pinned 区. 进一步, 末轮 request 底部必须出现在 drawer 上边缘之上 (不被遮挡), 让用户能看见刚插入的 round.

**已知限制 (几何失效区间)**: `contentEnd > wrapH - DRAWER_GAP - DRAWER_MIN_RATIO * wrapH` (短内容 + drawer 已显示) 时, drawer 压到 `minH` 仍遮挡末轮 ≤ `minH + GAP` (≈81px) — 几何上 contentEnd + minH + GAP > wrapH 不可兼得. 由 ROB-* best-effort 兜底, drawer 仍压到 minH 让遮挡最小化.

**Properties**:
- `prop_follow_initial_on_session_click`: 点 Session → follow + selected 在最新轮. 🔁→`UI-6: 点 Session → follow (滚到底), 无 unread badge` (`tests/webui/im-ui.spec.ts`)
- `prop_pinned_on_manual_scroll_up`: follow 状态下手动向上滚 → pinned. 🔁→`UI-6: 手动向上滚 → pinned (距底部 > NEAR_BOTTOM_PX)` (`tests/webui/im-ui.spec.ts`)
- `prop_pinned_new_round_no_scroll`: pinned 期间新 round 到达 → scrollTop 不变 + unread badge 显示. 🔁→`UI-6: pinned 状态下新 round 到达 → unread badge 显示 + selected 不变` (`tests/webui/im-ui.spec.ts`)
- `prop_unread_badge_resets_selected`: 点 unread badge → follow + selected 重置到最新轮 + badge 消失. 🔁→`UI-6: 点 unread badge → follow + selected 重置到最新轮 + badge 消失` (`tests/webui/im-ui.spec.ts`)
- `prop_follow_new_round_auto_scroll`: follow 期间新 round 到达 → 自动滚到底, 无 badge. 🔁→`UI-6: follow 状态下新 round 到达 → 自动滚到底, 无 badge` (`tests/webui/im-ui.spec.ts`)
- `prop_selected_stable_during_pinned`: pinned 期间点历史轮, 新 round 到达时 selected 不变. 🔁→`UI-6: pinned 期间点历史轮 → selected 停在该轮; 新 round 到达时 selected 不变` (`tests/webui/im-ui.spec.ts`)
- `prop_follow_invariant_under_new_round`: follow 状态在任意新 round 插入后必须保持 (不被翻转、末轮 request 不被 drawer 遮挡). 🔁→`UI-6: follow 状态在新 round 插入下不变` (`tests/webui/im-ui.spec.ts`, 短内容 + 长内容稳态双用例)

### UI-7 sidebar rounds 回填时序 + timeline 并发一致性 (gen)

**陈述**: 两个子性质:
1. **回填时延**: 点击 sidebar 会话头 (toggleSession 展开) 后, 三级菜单的 "Loading rounds…" 占位符必须在点击触发的主动 sync 返回时被覆盖, 不得依赖 3s 轮询 tick (否则占位符存活 0~3s; auto-refresh 关闭时无限期).
2. **timeline 世界一致性**: 以 `state.timelineGen` (代数, 只增不减) 划分 "timeline 世界". 核心不变量: **一个响应能写 `timelineRecords` / `state.tail` / `timelineReachedTop`, 当且仅当它描述的世界与当前世界同代**. 换世界者 bump (loadTimeline / clearTimeline); 写入者捕获出发时代数并在落地前对账 (sync 的 timeline 段 / loadOlder 全部落地路径含 !ok / loadTimeline 自身).

**矛盾游标守卫** (UI-7 前置): sync 构造 `selected` 游标前必须校验 `timelineSession === selectedSession` (records 归属与选中一致). 不一致 (loadTimeline 在途) 时发 null 游标 — 否则矛盾游标触发后端 `build_timeline_diff_inner` 的 "after 不属于本 session → 全链重放" 契约, 把整条链 append 进旧 records. `timelineSession` 由 loadTimeline 在**落地对账通过后**认领 (入口只 bump gen, 不预置归属, 否则守卫失效).

**幂等去重** (UI-7 补充): sync 的 `new_rounds` append 前按 round id 过滤已存在条目 (双 sync 并发时各自可能带回相同增量; node id 全局唯一, 去重安全).

**Properties**:
- `prop_rounds_immediate_fill_on_toggle`: auto-refresh 关闭时点击会话头, sidebar 三级菜单在 1s 内渲染实际条目 (非 loading 占位). 🔁→`UI-7: 点击会话后 sidebar rounds 立即回填 (不等 3s 轮询)` (`tests/webui/im-ui.spec.ts`)
- `prop_sync_no_contradictory_cursor`: loadTimeline 在途时触发的 sync 不携带矛盾游标 (发 null); 落地后 records 纯净无跨会话 round. 🔁→`UI-7: 点击会话后 sync 不发矛盾游标 (timelineGen 守卫)` (`tests/webui/im-ui.spec.ts`)
- `prop_stale_sync_diff_dropped`: 出发合法但迟到的 sync diff, 在世界切换后落地, timeline 段被丢弃, records 不被污染. 🔁→`UI-7: 在途 sync 的迟到 diff 不污染已切换的 timeline (gen 对账)` (`tests/webui/im-ui.spec.ts`)
- `prop_rounds_append_idempotent`: 相同 new_rounds 重复 append 后 records 无重复 id. ⏳ (由 gen 对账 + Set 去重共同保证, 专项 e2e 待补)

### UI-8 SSE 失效通知消费 (poke → sync, /api/sync 为 SSOT)

**陈述**: SSE 事件 (`GET /api/events`, 未命名事件, data = DAG 变更计数, wire 契约见 `src/web/api/events.rs`) 是**纯触发器**: 前端 `es.onmessage` 不解析事件体, 只在 timeline 世界可刷新时 (`currentRefreshAction() === 'sync'` — records tab + auto-refresh 开启 + 无 #164-3 暂停) 经 200ms trailing debounce 触发既有 `sync()`. 数据以 `POST /api/sync` 为唯一事实来源; 事件丢失无害 — 兜底轮询吸收 (间隔随 SSE 健康度动态切换: 健康 30s / 断开 3s, 每次 tick 重读 `sseHealthy`). #164-3 暂停语义 (弹窗开启 / 表格焦点 / auto 关闭) 对 poke 与兜底 tick 同一份决策 SSOT (`currentRefreshAction`), 不存在 "poke 绕过暂停" 的旁路. auto-refresh 关闭 → 断开 SSE 订阅 (`es.close()`), 重新开启 → 重建 (EventSource 原生自动重连, 无需手动重建).

**Properties**:
- `prop_sse_poke_triggers_sync`: records tab + 无暂停时, SSE 事件到达后 200ms debounce 内触发 sync — 快于首条兜底 tick (bootstrap+3s), 事件只触发不携带数据. 🔁→`SSE poke 触发 sync (debounce 后, 3s 兜底 tick 前)` (`tests/webui/im-ui.spec.ts`)
- `prop_sse_unavailable_degrades_to_polling`: SSE 连接持续失败 (sseHealthy 恒 false) 时兜底轮询维持 ~3s 节奏持续拉 sync (只断言 "仍在轮询", 不断言精确间隔). 🔁→`SSE 不可用时退化为轮询 (兜底 tick 持续拉 sync)` (`tests/webui/im-ui.spec.ts`)
- `prop_sse_poke_skipped_while_dialog_open`: 弹窗开启期间到达的 poke 不触发 sync (计数冻结), 关闭后下一个 poke 恢复触发 — 证明跳过源于暂停语义而非事件流失效. 🔁→`弹窗开启时 SSE poke 不触发 sync, 关闭后恢复 (#164-3)` (`tests/webui/im-ui.spec.ts`)

### UI-9 轮次详情弹窗: 概览默认 + 大数据按需 (quant#305)

**陈述**: timeline 每轮的详情入口是**单一按钮** (原 info / raw 两按钮合并), 弹窗以双 tab 组织:
- **概览 tab (打开即默认)**: 只含元数据小字段。数据面 = 本地 (TimelineRound + 末轮 tail) + `GET /api/records/{id}?view=meta` (bodies 清空的小响应, wire 保证见 `web/api/records.rs` 的 `build_forward_record`)。概览路径**禁止**发起大数据请求 (拉完整 record 即违反)。
- **完整数据 tab**: 原 raw 弹窗内容 (req/resp headers + bodies)。**按需懒拉**: 首次激活该 tab (针对当前轮) 才 fetch 完整 `GET /api/records/{id}`; 已加载复用不重拉 (分段虚拟化行为由 quant#308 的既有钉子守卫)。
- **"感叹号" 入口**: 轮次 header 的失败状态文本 (`.status-err`) 与 ⚠ 泄露徽章 (`.leak-badge`) 点击 → 打开同一弹窗的概览 tab (失败详情按内容归属落在概览: error 横幅 + status 行)。限定: 状态文本仅末轮 header 存在 (DTO-5 既有约束 — 非末轮 response 字段不随 timeline 传输, header 状态 span 为空), 历史失败轮经 ℹ 按钮进入; leak 徽章全轮可用。

**Properties**:
- `prop_round_dialog_merged_entry_overview_default`: 每轮仅一个详情按钮; 打开默认落概览 tab, 概览 pane 可见 / 完整数据 pane 隐藏, 且元数据 (model 等) 经 view=meta 补全. 🔁→`合并入口 + 概览默认 + 完整数据按需` (`tests/webui/im-ui.spec.ts`)
- `prop_round_dialog_full_data_lazy_fetch`: 概览阶段只发 view=meta 请求; 完整数据 tab 首次激活才拉完整 record, 反复切换不重复拉取. 🔁→`合并入口 + 概览默认 + 完整数据按需` (`tests/webui/im-ui.spec.ts`, 网络审计断言)
- `prop_round_dialog_err_status_click_path`: 失败轮的 header 状态文本 (status-err) 点击打开轮次详情概览, 失败状态可见. 🔁→`失败轮 ERR 状态点击 → 轮次详情概览` (`tests/webui/im-ui.spec.ts`)
- `prop_round_dialog_meta_fail_explicit`: 概览的 meta 依赖字段在 meta 拉取失败时显示失败文案, 不停留 "(loading…)" 占位 (关闭重开可重试). 🔁→`meta 拉取失败: 概览 meta 依赖字段显示失败文案` (`tests/webui/im-ui.spec.ts`)

### UI-10 Detect 协议探测非阻塞 (手动填写永远是逃生口)

**陈述**: provider 表单的 Detect 协议探测是**体验增强, 不是使用门槛** (2026-10-18 用户裁决的设计意图, 契约化 — 起因: 小米 MiMo 等 Anthropic 兼容网关无 models 端点, 检测结构性失明 + 失败文案误导用户改本来正确的 base_url, 构成使用路径上的绊脚石; #332 创建流程重设计后交互形态升级 — 检测台 URL+Key → Detect → per 协议面结果行 → 结果行快速 "添加" / 手动 "添加协议" → 端点行二次检测 Verify → 保存; 2026-10-19 融合: 检测台接线 probe-origin 全景矩阵, 详见 UI-11):

- **非阻塞不变量**: Detect 失败 / 无 ok 面 / 未探测时, 表单全部字段 (端点行 protocol select / common_uri URI 输入 / base_url / 条目级 api_key / 构造与路由字段) 始终可手动填写并**保存成功** — 探测与校验结果都不参与保存前置校验; 协议选择是**用户显式决策** (#332 强形态: recommended 自动改写输入的旧行为不存在, 用户在检测结果行显式点击「添加」或手动 "添加协议" 才落表)。端点行 Verify (二次检测) 的 ✓/✗ 同样仅是行内提示, ✗ 不阻塞保存。转发路径 (同协议透传 / 跨协议翻译) 不依赖探测产物: `common_uri` 仅承载真实探测证据 (ok 面的布局断言 — v1 族面路径 / verify 被验证 cu), 未探测端点由 fetch 候选序列 (`V1_COMMON_URIS`) 与翻译侧尾段启发式 (`effective_common_uri`) 现场兜底.
- **失败呈现给逃生口**: 无 ok 面时的结果区文案必须**肯定式**引导手动填写 (告知部分供应商不提供 models 端点、手动添加协议保存即可、转发不依赖检测), **不得**把检测失败呈现为配置无效或暗示用户修改本来正确的 base_url.
- **检测覆盖是渐进过程, 不承诺全覆盖**: 已知盲区按性价比渐进补救. 首批补救 (2026-10-18, 原 `/anthropic` 尾段启发式推荐) 已随 #332 融合**升级为实证探测** — probe-origin 的存在性梯 (POST 面端点 + 对照路径严格 404) 让无 models 端点的 Anthropic 兼容面以 ok/existence **真实证据**呈现 (证据 > 形状推断的同款原则: 有 models 证据时永不降级到存在性推断), 原 "URL 尾段推断协议" 的启发式随全景探测收敛 (`probe_provider_upstream`) 移除; 运行时布局兜底 `heuristic_common_uri` (尾段版本号判 `""`) 不受影响. 仍存的已知盲区与被否决的改进候选 (GET /v1/messages 单信号实测 405|401|404 混杂, 不采用 — POST+对照形态已被存在性梯采纳, 见 UI-11) 见 `docs/known-limitations.md` routing 节.
- **配套呈现修复 (入口 URL 镜像)**: endpoints 弹窗的入口 URL 对 openai 族 short (`/o/` `/r/`) 追加 effective common_uri (显式值或尾段启发式的 JS 镜像 `effectiveCommonUriOf` — 与 `provider.rs::heuristic_common_uri` 同步维护的镜像契约), 复制即用为 SDK base_url, 消灭 v1 布局上游 "粘贴后 404 缺 /v1" 的落差; `a`/`g`/`l` short 不追加 (对应 SDK 自带版本段, 保持尾斜杠现状).

**Properties**:

- `prop_detect_failure_never_blocks_manual_save`: all-404 上游 Detect → 全 absent 无任何添加入口 + 肯定式逃生口 hint 可见; 随后手动 "添加协议" + 选 protocol + 填 id/key 保存成功 (对话框关闭, 列表出现该行). 🔁→`Detect 全 404 (全 absent): 肯定式逃生口 + 手动添加协议保存不被阻塞 (UI-10)` (`tests/webui/im-ui.spec.ts`)
- `prop_verify_result_never_blocks_save` (#332): 端点行 Verify ✓ 后改 URI 再 Verify → ✗ + 非阻塞声明可见; 随后保存成功 (对话框关闭) — 校验仅提示, 绝不阻塞保存. 🔁→`Verify: 行内二次检测 ✓ → 改 URI 后 ✗, 但保存不被阻塞` (`tests/webui/im-ui.spec.ts`)
- `prop_detect_quick_add_carries_layout_evidence` (#332 融合): openai ok/models 结果行快速添加 → 端点行 protocol/base_url(=origin)/URI(=面路径 common_uri) + verify ✓ (models 证据直填, 不重发请求) + 结果行按钮转 "已添加"; 保存后重开编辑知识回读; versioned 上游 (bare 面) → `""` 断言 (徽标 `✓ included`, dataset `data-common-uri=""`). 🔁→`Detect 主径: URL+Key → 检测 → 结果行 → 快速添加 → 保存 (规格①-⑤)` + `Detect: versioned 上游 → bare 面命中 + 已含断言落盘 + 入口 URL 镜像` (`tests/webui/im-ui.spec.ts`)
- `prop_entry_url_mirrors_effective_common_uri`: direct 端点 common_uri="/v1" → 弹窗入口 URL = `origin/o/{id}/v1`; common_uri="" (版本已含) → `origin/o/{id}` 无重复前缀 (镜像 `effectiveCommonUriOf`). 🔁→`Detect: versioned 上游 → bare 面命中 + 已含断言落盘 + 入口 URL 镜像` (`tests/webui/im-ui.spec.ts`)
- `prop_verify_endpoint_family_and_cu_semantics` (#332): verify ok outcome 携带被验证的 cu, 家族不匹配 → absent + "endpoint speaks X family shape"; cu 缺省按运行时同款尾段启发拼接 — 校验 URL == egress URL; **verify ok → cu 转正回填** (前端 `renderVerifyResult` 把 ok outcome 的 common_uri 固化进行暂存 — 启发式经证实转 `Endpoint.common_uri` 落盘, fetch fast path). 🔁→`verify_openai_explicit_cu_ok` + `verify_anthropic_on_openai_shape_absent` + `verify_missing_cu_uses_tail_heuristic` (`src/proxy/models.rs`) + `Verify: 行内二次检测 ✓ → 改 URI 后 ✗, 但保存不被阻塞` (`tests/webui/im-ui.spec.ts`)

### UI-11 端点发现 — 检测台 (origin 先行, 协议作为被发现的面, #332)

**陈述**: Direct provider 表单的端点获取主入口是 **origin 先行**的检测台 (2026-10-18 #332 用户裁决 — 起因: 协议先行 + 面 URL 先行的旧交互把知识税转嫁给用户, MiMo 类多面网关的 anthropic 面结构性不可见; **2026-10-19 融合**: master 侧先行落地的独立 `#p-discovery` 面板已被 PR #344 的检测台 `.detect-stage` **取代/吸收** — 编号保留, 交互终态 = 检测台): 用户填 URL (origin 或含面尾段的 base) + key, 检测产出各协议面的**证据矩阵**, 协议由"用户的先验"变为"系统的发现物"。

- **检测矩阵 (恒 200, 失败是数据)**: 检测台 Detect → `POST /api/providers/probe-origin {origin, api_key, extra_faces?}` (全景探测 SSOT — 原 `POST /api/providers/probe` 的全景形态已随 `probe_provider_upstream` 删除收敛, probe 端点专职 verify) → 按固定协议序 (openai/anthropic/gemini/ollama/responses) 每族一行: `ok` (evidence ∈ models|auth|existence) / `absent` / `error`; 证据强度如实分层呈现 — models 带模型清单 N, auth 提示检查 key, existence 注明 POST+对照探测; responses 镜像 openai 证据 + 共用注记 (探测无法区分)。判定梯: ① models 2xx+shape → models; ② 401/403 → auth; ③ models 全阴时 POST 面端点固定最小 JSON body (per-族常量, 见 `origin.rs` 探测体) → 状态码在路由存在枚举集 (400/401/403/405/422, SSOT = `proxy/origin.rs::route_exists`) 且**对照路径严格 404** → existence (wildcard/SPA 软-200/软-404 宿主由对照消解; 2026-10-18 mimo/bigmodel curl 校准三结论见 `src/proxy/origin.rs` 头注)。
- **ok 行端点知识 (快速添加的知识源)**: ok 行携带 `base_url` + `common_uri` 端点预填值 — **v1 族** (openai/responses) base_url = 归一化 origin, 面路径经 `common_uri` (`"/v1"` / `""` / 深面前缀) 直填 `Endpoint.common_uri` 布局断言; **anthropic/ollama** base_url = origin + uri (面路径是 base 段), common_uri null; **gemini** 的 `/v1beta` 是运行时自拼版本段 (fetch/verify 恒 `GET {base}/v1beta/models`), 折叠进 models_path — 面恒 `""`, base_url = origin, common_uri null (映射目标是物化端点的 verify/fetch 复现被探测 URL, 回归钉 `probe_origin_ok_rows_materialize_to_verify_consistent_endpoints`)。verify ✓ 直填仅限 evidence=models (模型清单证据即校验证据; auth/existence 不冒充)。
- **一键添加 = 建议非命令**: ok 行 [添加] 物化 endpoint 行 (protocol 预填可改, base_url/cu 按上条映射); 同协议已存在 → 添加禁用 (已添加), 删行恢复; 添加永不改写既有行。
- **非阻塞 (UI-10 延伸)**: "添加协议" 手动按钮恒可用 (默认选未配置协议 + 预填检测台 URL); 不检测直接手填可保存; 端点行二次检测 Verify = ✓/✗ 图标仅提示。
- **归一化容错**: origin 含已知面尾段 (anthropic/v1/v1beta/api/anthropic) → 服务端剥离探测 + 前端回显 `typed_face_stripped` 提示。
- **知识库扩展面 (前端持有, 后端通用)**: ENDPOINT_PRESETS 条目 `{label, origin, faces[]}` 两个消费面 — ① origin **精确命中** → extra_faces 随请求发出 (厂商专属路径如 GLM `/api/coding/paas/v4` 不依赖猜测); ② base_url 建议按 faces 扁平展开 + 检测台 URL 输入的知识库 origin 直出建议 (点选回填 bare origin)。auth-before-router 网关 (一切路径 401) 的存在性梯结构性无信号, 知识库是唯一覆盖面 — 后端不内置厂商清单 (SSOT 单点)。
- **检测台 URL 记忆 (#347 ①)**: 用户显式探测过 (编辑态 Detect 点击) / 保存时的检测台值 per-provider 记忆在 localStorage (`sg-detect-url:<id>` — UI 层辅助不进 state.toml; create 态经保存成功钩子以生成 id 补写; 读写带长度 cap 防御 — localStorage 是外部输入面, 值只进 input.value 无注入面)。二次编辑预填优先级: **记忆 > 首端点 base_url > 空**; 重新探测改写记忆 (last-wins); 已删除条目的记忆键残留是已接受限制 (数十字节无清理面)。字段名即 "URL" + hover 问号 tooltip ("该 URL 用于探测各具体协议端点, 并不直接请求" — 原 "端点发现 (origin 探测)" 术语废弃)。
- **存量 key 探测引用 (#347 ②, 修二次编辑探测 401)**: 编辑态 key 输入留空 = "保留旧值" (PUT `api_key=null`) 的表单语义**延伸到探测** — 两路探测 (检测台 Detect + 端点行 Verify) 统一经 `use_provider_key: <id>` **引用** (而非传值): 服务端查 effective provider 表注入该 id Direct 条目的 `effective_api_key` (api_key/api_key_file, 与转发路径同源), key 不过 wire 二次落日志 (GET DTO 只有 masked + `api_key_file_configured` 布尔 — file 形态 masked 为空串, 前端判据 = masked 非空 ∨ 该布尔; 明文永不下发, 服务端引用是唯一通路)。优先级: 显式 `api_key` > 引用; 未知 id / 非 Direct 构造 / 条目无 key → 按无 key 探测 (失败是数据不是 HTTP 错误, Ollama 本地场景合法)。响应体永不回显 key (SEC)。前端 key 来源消歧提示: stored (正向确认) / keyless (编辑态且无存量 key, 消歧 auth_failed) / null (显式 key 或新建未填, 不提示)。

**Properties**:

- `prop_origin_probe_matrix_mi_mo_shape`: MiMo 形状上游 (v1/models 200 + anthropic 面 models 404 / POST 400 / 对照 404) → openai 行 ok/models + anthropic 行 ok/existence + 其余 absent (**#332 回归钉**). 🔁→`mimo 形态: anthropic 面存在性证据行可快速添加 (#332 回归钉)` (`tests/webui/im-ui.spec.ts`) + `probe_origin_mimo_shape_regression` (`src/proxy/origin.rs`)
- `prop_origin_add_materializes_endpoint`: ok 行 [添加] → endpoint 行 (protocol + base_url/cu 按映射预填) → 保存成功; 同协议重复添加被禁用, 删行恢复. 🔁→`mimo 形态: anthropic 面存在性证据行可快速添加` + `[添加] 后按钮禁用「已添加」; 删行恢复` (`tests/webui/im-ui.spec.ts`)
- `prop_origin_manual_add_unblocked`: 不检测直接"添加协议"手填 + 保存成功 (UI-10 延伸). 🔁→`Detect 全 404 (全 absent): 肯定式逃生口 + 手动添加协议保存不被阻塞 (UI-10)` (`tests/webui/im-ui.spec.ts`)
- `prop_origin_normalization_and_extra_faces`: 面 URL 输入归一探测 + typed_face_stripped 提示渲染 + preset 命中随请求发 extra_faces (未命中省略). 🔁→`typed_face_stripped 归一化提示渲染` + `preset origin 精确命中 → extra_faces 随请求发出; 未命中省略` (`tests/webui/im-ui.spec.ts`) + `probe_origin_normalization_strips_typed_face` + `probe_origin_extra_faces_glm_shape` (`src/proxy/origin.rs`)
- `prop_origin_v1_family_common_uri` (#332 融合): v1 族 ok 行 base_url = origin + common_uri = 面路径 (含 ""/深面), 其余族 base_url = origin+uri 且 common_uri null; responses 镜像行同源. 🔁→`probe_origin_mimo_shape_regression` + `probe_origin_tier1_happy_all_families` + `probe_origin_extra_faces_glm_shape` (`src/proxy/origin.rs`) + `providers_probe_origin_api_end_to_end_mimo` (`tests/integration.rs`)
- `prop_detect_url_memory_prefill` (#347 ①): 显式探测过的 URL 在二次编辑时预填且优先于首端点 base_url (与端点 base_url 可区分), 跨 dialog 周期持久, 重新探测改写; 字段名 "URL" + 问号 tooltip (en/zh 词条齐备). 🔁→`探测 URL 记忆: 显式探测过的 URL 预填, 优先于首端点 base_url (#347 ①)` + `字段名 URL + hover 问号 tooltip (术语优化, #347 ③)` (`tests/webui/im-ui.spec.ts`)
- `prop_probe_uses_provider_key_reference` (#347 ②): 编辑态 key 留空 → 探测携带条目存量 key 抵达上游 (鉴权墙上游: 仅精确存量 key 200 → ok/models; keyless → 401), Detect 与 Verify 两入口一致, stored/keyless 消歧提示按 key 来源出现; API 级: 显式 api_key 优先, 未知 id → keyless (数据非错误), 响应不回显 key. 🔁→`编辑态 Detect 携带存量 key (修 401) + 正向提示 (#347 ②)` + `无存量 key 的编辑态探测: keyless 消歧提示 (不再误称 key 未复用)` (`tests/webui/im-ui.spec.ts`) + `providers_probe_uses_provider_key_reference_verify_and_origin` + `providers_probe_provider_key_reference_fallbacks` (`tests/integration.rs`)

### UI-12 会话搜索 — 服务端扫描 + Block 级 memoize (#317)

**陈述**: WebUI sidebar 顶部提供会话文本搜索: `GET /api/search?q=<text>` 由**服务端**扫描
DAG 定位 (会话, 轮次), 前端零全文索引. 性能是 issue #317 的显式需求 ("需要保证性能,
不能因此引入性能问题"), 实现遵循"服务端扫描 + Block 级 memoize (零索引冷启动)"方案
(issue 评论草案推荐项; 暂不做倒排索引 — 数据量用不上, "滞后是稳态"):

- **匹配语义** (三决策点的默认取值, PR 中显著标注待用户 review): ① 搜索范围 = 仅请求侧
  文本 (`req_delta` messages 的文本叶子: Text / ToolUse name + input 的 JSON 字符串值 /
  ToolResult 嵌套 content / Reasoning summary / ReasoningContent; **不含** response 与
  根 system_refs; Image 不参与 — base64 是无语义大 blob); ② 交互 = 命中点击跳转该会话
  timeline + 目标轮高亮; ③ 匹配 = 大小写不敏感子串 (`to_lowercase` 后 `find`),
  **匹配必须落在单个文本叶子内** — 跨叶子/跨 block 不拼接 (query "foobar" 不命中叶子
  "foo"+"bar").
- **双层去重 + memoize**: BlockPool 内容寻址 (相同 block 物理一份) ×
  `BlockPool.search_cache` (BlockHash → lowercase 叶子, 惰性填充, **与池条目同生命周期**
  — release 到 0 时同步清除, 防 hash 复用后陈旧命中) — 稳态下每个唯一 block 只付一次
  lowercase 成本, 对话前缀复用 (增量会话的主体) 免付; 查询期纯内存子串扫描.
  per-query `scanned` 记忆复用**命中信息**而非跳过 — fork 共享祖先链场景每个 walked
  session 各得 hit (跳转语义正确).
- **cap + 预算双红线** (`dag::search` SSOT): 结果 cap = 200 (达到即停, `truncated=true`);
  扫描预算 = 50ms deadline (逐 block 检查, 超时返回部分结果 + `truncated=true`).
  `truncated` = "未扫描完, 可能还有更多", 不是精确计数声明. 整个扫描持 DagInner 读锁,
  预算同时是写锁 starving 的上界 (parking_lot task-fair) — 搜索是增强 (ROB 纪律),
  永不拖垮转发与 `/api/sync` (独立 GET 端点, 不进轮询路径).
- **排序/去重**: 会话 latest-first (与 sync_snapshot 同序) + 会话内轮次 newest-first;
  一个 Node 至多一条 hit (定位轮次, 不穷举位置). snippet = 命中叶子原文前后各 ~40
  chars ("…" 标记截断, 原文大小写保留; case-folding 变长时退化为叶子头部, 永不 panic).
- **query 集中预处理** (web 层, `api/search.rs`): 缺失 / trim 后空 / >512 chars → 400.
- **出站脱敏 (SEC-1, 集成验证修复 2026-10-20)**: BlockPool 持 **real 侧明文** (view.rs
  "内存明文存量面" 红线) — 匹配在 real 侧进行 (hit 定位/计数是服务端内部行为, 不泄漏
  字节), 但 **snippet/preview 等一切回传文本在 DTO 边界 apply real→mock** (与 timeline
  delta 同款机制: `node.event` per-request 快照经 `redact::rebuild_real_to_mock_pairs`
  重建映射 + `apply_real_to_mock_str` 替换, 不另写替换逻辑); 映射漂移降级偏安全
  (SEC-10, 同 timeline delta 先例): snippet 抑制为占位 + preview 摘除。响应**不回显 q**
  (搜 secret 子串本身也不得把 secret 带回)。已知语义: 搜 **mock 字节** (UI 里的替身)
  不命中 — 匹配锚定用户记忆的真实内容。

**Properties**:

- `prop_search_finds_case_flipped_substring`: 大小写翻转子串必命中其所属 node (匹配语义 = to_lowercase 域内子串). ✅
- `prop_search_no_hit_for_absent_needle`: query 字符取自叶子生成字母表之外 (结构性不可命中) → 零命中 + 不 truncated (无假阳性). ✅
- `prop_search_no_cross_leaf_join`: 叶子 "foo" + "bar" (同 message 两 Text block) → "foobar"/"obar" 不命中, "foo"/"bar" 命中 (匹配不跨叶子拼接). 🔁→`search_no_cross_leaf_join` (`src/dag/search.rs`)
- `prop_search_hits_capped`: 205 个命中会话 → hits 恰为 cap (200) + truncated=true, 且 cap 序 = recency 序 (最新 200 条). 🔁→`search_hits_capped_at_max_with_truncated` (`src/dag/search.rs`)
- `prop_search_budget_bounded`: 已过期 deadline + 非空 DAG → 首个未扫描 block 即停, truncated=true + 部分结果返回 (预算红线的确定性测试形态); 空 DAG → 不 truncated. 🔁→`search_expired_deadline_truncated_partial` (`src/dag/search.rs`)
- `prop_search_shared_block_fork_attribution`: fork 共享祖先 node 在两个 session 的链上 → 两 session 各得一条 hit (同 node_id, 不同 session_id) — 扫描记忆复用命中而非跳过. 🔁→`search_shared_block_attributed_to_both_fork_sessions` (`src/dag/search.rs`)
- `prop_search_cache_lifecycle`: block 被 LRU 释放 → search_cache 同步清除 (hash 复用不得命中陈旧 lowercase 文本). 🔁→`search_cache_purged_when_block_released` (`src/dag/search.rs`)
- `prop_search_concurrent_with_push`: 搜索与 push 并行 (共享 DagInner 读锁) 无死锁/panic, 并发结束后终态可搜索 ("搜索不阻塞写入路径" 的并发形态). 🔁→`search_concurrent_with_push_completes` (`src/dag/search.rs`)
- `prop_search_api_e2e_case_insensitive`: 经转发链 (IR 路径) 的请求文本可被搜索命中 (大小写不敏感, snippet 保留原文大小写, preview/role 元数据齐全); 无命中 = 200 空列表; 缺 q/空 q/超长 q → 400. 🔁→`web_api_search_finds_forwarded_text_case_insensitive` (`tests/integration.rs`)
- `prop_search_no_real_secret_in_response` (SEC-1, 集成验证修复): 注册 secret + 请求体携带 real (IR redact 路径) → 搜 secret 子串与搜同叶 marker, 响应**字节面**均不含 real secret (snippet 呈现等长 mock); 单元面: snippet apply real→mock + 漂移 (SEC-10) 抑制为占位且 preview 摘除; 搜 mock 自身不命中 (匹配锚定 real 侧). 🔁→`web_api_search_never_leaks_real_secret_sec1` (`tests/integration.rs`) + `search_snippet_applies_real_to_mock_sec1` + `search_drift_suppresses_snippet_sec10` (`src/dag/search.rs`)
- `prop_search_hit_jump_highlight` (前端): 搜索框输入 (大小写不敏感) → 结果面板只含命中会话 (无关会话不出现, snippet 含原文); 点击命中 → sidebar active 切到目标会话 + 目标轮 `.tl-round.selected` 持续高亮 + 面板关闭. 🔁→`搜索框存在 + 输入过滤出命中会话 (不含无关会话)` + `点击命中 → 跳转该会话 timeline + 目标轮 .selected 高亮` (`tests/webui/im-ui.spec.ts`)
- `prop_search_truncated_hint_rendered` (前端): truncated 响应 → 面板渲染 "Showing first {n} matches" hint (route 拦截假响应钉住渲染契约; cap/预算的后端红线见上). 🔁→`truncated 标志 → '仅显示前 N 条' 提示 (route 拦截假响应)` (`tests/webui/im-ui.spec.ts`)

### UI-13 sidebar keyed reconcile — 元素重建最小化 (issue #413)

**陈述**: sidebar 渲染分两级决策. 第一级**整体指纹** (与既有行为相同: 会话 id 序列 + 关键字段 + selected/expanded/filterMode) 决定"要不要动 DOM" — 指纹相等直接短路, 语义与刷新时机**零变化**. 第二级决定"动多少": 指纹不等时不再整个 `#record-list` 全量 `innerHTML` 替换, 而是 keyed reconcile — 按 `data-sid` 对账期望序列 (后端 latest_at 倒序):

- **未变条目** (条目级指纹 `data-fp`: path / record_count / latest_resp_status / latest_error / redactions.length / preview / model / latest_at / created_at / usage_total — 覆盖 sidebarPairHtml 消费的全部 server 数据字段, 客户端态不进; 整体指纹的会话字段部分复用本函数, 字段清单 SSOT) → DOM 节点与事件绑定**原样保留**, 仅 `classList.toggle` 同步 active/expanded 客户端态 (展开/折叠零重建)
- **内容变化条目** → 只替换该 `.session-item` 单节点 (`.round-list` 兄弟节点保留, 内容归 renderRounds 管)
- **结构变化** (会话增删/顺序) → 新建/移除/`insertBefore` 移动节点对, 不重建. **归位判定不变量**: 条目 `.session-item` 的 `previousElementSibling` 必须等于前一个期望条目的 `.round-list` (首条目为 null) — 严禁以游标指针 (cursor = 上一个条目的 nextSibling) 做 ref: 替换路径 `replaceWith` 会把游标指向的旧节点移出 DOM, 失效 ref 传入 `insertBefore` 抛 `NotFoundError` 且中断调用链 (async 函数 reject 静默, issue #413 首版实测教训).
- **全量重建路径** (首渲染 / 空态恢复 / 主题切换旁路 `__onThemeChange` / 语言切换旁路 `rerenderDynamicForLang` — 后两者置 keyed=false): 重建 keyed 形态基础. 旁路原因: provider icon 颜色是条目内联样式、条目 title/徽章文案烙进 HTML, 均为纯客户端态无指纹覆盖, 切换时必须整体重画 (既有语义保留; timeline 侧同型先例见其语言切换注释). 全量路径重填所有展开会话的 rounds; reconcile 路径不动 rounds 子树 — 其更新由 sync() 对 `roundsChanged` 集合显式调 renderRounds 覆盖 (展开会话的 rounds 重建面以"rounds 内容真变了"为准, 与条目粒度对齐).

动机 (issue #413): 活跃流式会话期间整体指纹每轮都会变 (latest_at/preview/record_count), 全量替换使 MutationObserver 类扩展 (如沉浸式翻译) 以 round 级节奏处理整个列表子树, 主线程雪崩致页面假死; keyed 后重建面收敛到"变化的单个条目" (~两个数量级削减). 事件监听语义: 未变条目的 handler 不重绑 (旧节点保持), 替换/新建条目即时绑定.

**Properties**:
- `prop_sidebar_unchanged_items_not_rebuilt`: 新会话到达 (插到列表头部) 后, 既有未变会话的 `.session-item` DOM 节点保持 (探针 attribute 存活 = 未被重建), 新会话条目正常渲染. 🔁→`UI-13: 新会话到达时既有条目 DOM 节点保持 (keyed reconcile)` (`tests/webui/im-ui.spec.ts`)
- `prop_sidebar_changed_item_rebuilt_in_place`: 会话内容变化 (新 round → record_count/preview/latest_at 变) → 仅该条目被替换 (探针消失), 其余条目保持. 🔁→`UI-13: 内容变化仅重建该条目, 其余保持` (`tests/webui/im-ui.spec.ts`)
- `prop_sidebar_theme_switch_full_rebuild`: 主题切换 → keyed 旁路触发全量重建 (探针属性消失但内容仍在, provider icon 以新主题重画). 🔁→`UI-13: 主题切换 → keyed 旁路全量重建 (icon 重画)` (`tests/webui/im-ui.spec.ts`)
- `prop_sidebar_lang_switch_full_rebuild`: 语言切换 → keyed 旁路全量重建, 条目烙进 HTML 的动态文案 (title 词条) 跟随新语言 (复用分支残留旧语言 = 回归, review M1). 🔁→`UI-13: 语言切换 → keyed 旁路全量重建 (条目 i18n 文案跟随)` (`tests/webui/im-ui.spec.ts`)

---

## 11. USAGE: 模型用量统计
### USAGE-1 聚合一致性 (hour 粒度 + rounds 三态)

**陈述**: 对任意查询窗口, `summary.totals` == 窗口内明细行 fold; `by_bucket` /
`by_model` / `by_provider` 各自分项之和 == totals. 聚合键是**本地时区 hour**
(`YYYY-MM-DDTHH`); 窗口 ≤14 天按 hour 粒度, 更长按 day 折叠 (bucket 前缀). rounds
三态满足 `requests == Σ(normal + retry + no_messages)`; `round_kind` 存储值 ==
dag `push_messages` 判定值的真值透传 (proxy 经 `round_kind_of` 回读刚 push 节点).

**Properties**:
- `prop_usage_aggregation_consistency`: 三向相等 (totals / by_bucket / by_model / by_provider) + 窗口过滤 (bucket >= cutoff). 🔁→`summary_sums_match_totals_across_all_views` (`src/usage/summary.rs`) + `open_reuses_existing_db_and_restores_aggregation` (`src/usage/store.rs`; 持久维度)
- `prop_usage_by_model_key_unique`: by_model 的 (model, provider) 键唯一 — 跨 bucket 折叠 (时间维度只在 by_bucket, 设计 §8 DTO 无 bucket 字段). 🔁→`by_model_folds_buckets_into_one_row_per_model_provider` (`src/usage/summary.rs`)
- `prop_usage_zero_filled_buckets`: by_bucket 是窗口内连续 bucket 序列 (无数据补零), 粒度随窗口自适应. 🔁→`empty_store_yields_zeroed_buckets_and_none_rates` + `long_window_folds_to_day_granularity` (`src/usage/summary.rs`)
- `prop_usage_hour_bucket_separation`: 相互间隔整小时的事件落入不同 hour bucket; day 折叠求和守恒. 🔁→`hour_granularity_separates_buckets_within_one_day` (`src/usage/store.rs`)
- `prop_usage_round_dimensions`: round_kind 三态 (retries / no_messages) + status 分类 (429 / 4xx / 5xx) 独立计数, 总和关系成立. 🔁→`record_response_counts_retry_and_429_dimensions` (`src/usage/mod.rs`)

### USAGE-2 回显保真 (presence + 归一化)

**陈述**: 存储的 usage 四元组 == 上游回显经 codec reader 归一化的值 (OpenAI
`prompt_tokens` 含 cached 总和, reader `checked_sub` — 下溢回退全额 prompt; cr/cw 的
`None` 按 `unwrap_or(0)` 落盘). DeepSeek 系方言字段双读 (A4, 2026-10-01, cc-switch MIT
@846de29c 语义对照): 标准 `prompt_tokens_details.cached_tokens` 缺席时
`prompt_cache_hit_tokens` 兜底为 cache_read (presence 权威 — 标准字段同现时
标准优先, 含显式 0), 映射与标准字段完全同型 (prompt 已含 hit+miss, input =
prompt - hit), 总和收敛 `openai_prompt_tokens` SSOT 不变; `prompt_cache_miss_tokens`
仅是 miss 计数 (隐含于 input), IrUsage 无独立承载, 读侧忽略. presence 位忠实区分
"wire 无 usage 对象" 与 "显式全零回显" (P-3 缺失显式): 非流式由 reader 判定,
流式由 MessageDelta.usage_present 位精确传递 (与 STR-2 scan ≡ 非流式 parse 的
等价性联动).

**Properties**:
- `prop_usage_presence_distinguishes_absent_and_zero`: 三 reader (openai/anthropic/responses) 非流式 + anthropic 流式 message_delta: usage 对象缺席 → present=false; 显式全零 → present=true. 🔁→`read_response_usage_present_true_when_usage_object_in_wire` (`src/codec/openai.rs` + `src/codec/anthropic.rs`; 同名两处) + `stream_message_delta_usage_presence_distinguishes_absent_and_zero` (`src/codec/anthropic.rs`)
- `prop_usage_echo_fidelity_openai_normalization`: 端到端: 上游回显 prompt_tokens=100 + cached=30 → 存储与聚合 input=70 / cr=30 / output=50; 回显 model 优先于请求 model 作为聚合键. 🔁→`usage_stats_end_to_end_records_replayed_and_served` (`tests/integration.rs`)
- `prop_usage_echo_fidelity_deepseek_dual_read` (A4): DeepSeek 方言字段双读语义 — hit 兜底填 cache_read / 标准字段 presence 优先 (含显式 0, 不可解析 null 按缺席回退 hit) / null 或非数值按缺席 / writer 收敛到 canonical 方言 (DeepSeek 字段不上 wire, 有效 hit 经标准 details 写回); 生成器覆盖 hit/miss/标准字段的 presence × 真值正交 (缺席/null/0/n>0) + 标准字段共存分支; 流式路径经共享 read_usage 接线 (chunk example 锁定). 流式 cache pair 累积策略现状 (terminal delta 非零值全胜, 仅缺失字段从 message_start backfill) 由探针锁定 — 与 cc-switch 的 "delta 更大时保留 start" (min 语义) 分歧是已记录的后续项, 行为未改. 🔁→`read_response_deepseek_hit_fills_cache_read` + `read_response_prefers_standard_cached_tokens_over_deepseek_hit` + `read_response_deepseek_null_or_missing_hit_treated_as_absent` + `read_response_standard_null_cached_falls_back_to_deepseek_hit` + `stream_chunk_deepseek_usage_extracts_hit` + `openai_deepseek_usage_dual_read_converges_to_canonical` + `cross_proto_stream_usage_pair_accumulation_probe` (`src/codec/openai.rs` / `src/codec/fwd_property.rs` / `src/codec/fwd_streaming_property.rs`)
- `prop_usage_quanta_none_cache_normalized`: IrUsage 的 cr/cw None 落盘归一为 0. 🔁→`quanta_from_ir_normalizes_none_cache_fields` (`src/usage/store.rs`)

### USAGE-3 成本纯函数与可复算

**陈述**: `cost(event, price)` 是确定性纯函数 (同明细 + 同价目表 ⇒ 同 cost; 无价 ⇒
None, UI 显示 "—" 而非 $0.00, P-4); 对聚合线性 (逐事件算再求和 == fold 后再算).
明细行不存 cost, 查询时按当前价目表实时重算 (历史随价目漂移, UI 明示 — 设计 §7 快照语义).

**Properties**:
- `prop_usage_cost_linear_in_aggregation`: fold 后算 == 逐事件算再求和. 🔁→`cost_is_linear_in_aggregation` (`src/usage/summary.rs`)
- `prop_usage_pricing_match_rule`: 匹配规则 SSOT: override 精确 > remote 精确 (多 vendor 消歧: hint host 的 vendor 集与候选集交集非空则收缩到交集; 池内确定性偏好序 = 无 `-plan` 段 > 名短 > 字母序; 结果与上游数据键序无关, #202) > 剥 `-YYYY-MM-DD` 后缀重试 > None. 🔁→`match_override_wins_over_remote` (`src/usage/pricing.rs`) + `match_strips_date_suffix` (`src/usage/pricing.rs`) + `match_host_collision_prefers_non_plan_vendor` (`src/usage/pricing.rs`) + `match_host_pool_shrinks_to_own_host_vendors` (`src/usage/pricing.rs`) + `match_length_tiebreak_prefers_shorter_name` (`src/usage/pricing.rs`) + `plan_vendor_detection_uses_segment_match` (`src/usage/pricing.rs`) + `match_ambiguous_hint_miss_falls_back_to_preference_order` (`src/usage/pricing.rs`)
- `prop_usage_pricing_schema_snapshot`: models.dev api.json 解析: cost 四价 + vendor api 域名提取; 无 cost 条目跳过; 解析成功但零价 (schema 漂移) 拒绝采信. 🔁→`parse_extracts_prices_and_vendor_domains` (`src/usage/pricing.rs`)

### USAGE-4 缺失显式

**陈述**: `requests == Σ(有 usage 行) + requests_without_usage`; usage 为空的行对
token / cost 贡献恒 0; `cost_coverage` 只以有 usage 的请求为分母; 无价 model 进
`unpriced_models` 清单; 有价但四价全零的 model (免费档 / 套餐 vendor 计量口径, 含
override 显式置零) 进 `zero_priced_models` 清单 —— "$0 已知价"与"无价"分开显式,
零价仍计入 coverage 分子 (零价是已知的价), 但单独列出防 cost=0 + coverage=1.0
掩盖 (#202).

**Properties**:
- `prop_usage_missing_explicit_accounting`: without_usage 计数独立 + token 贡献为零 + coverage 分母口径. 🔁→`record_accumulates_per_key_and_counts_missing_usage` (`src/usage/store.rs`) + `summary_sums_match_totals_across_all_views` (`src/usage/summary.rs`; coverage=0.5 断言内嵌)
- `prop_usage_unpriced_models_listed`: 无价 model 显示在 unpriced_models (提示配 override), 不产生 cost. 🔁→`summary_sums_match_totals_across_all_views` (`src/usage/summary.rs`; unpriced 断言内嵌) + `match_unpriced_returns_none` (`src/usage/pricing.rs`)
- `prop_usage_zero_priced_models_listed`: 全零价 model 显示在 zero_priced_models (提示按量估算口径可能失真), coverage 口径不变. 🔁→`zero_priced_models_listed_without_breaking_coverage` (`src/usage/summary.rs`)

### USAGE-5 计入判据 + status 原始事实

**陈述**: 仅 **POST 且收到上游响应** 的转发请求产生 UsageEvent:
- GET 请求被方法过滤 (GET /models 透传不计; router /models 本地终结无转发, 天然不计);
- dispatch 前置拒绝 (404/503/501) 与上游 send 失败 (502/504, 无响应) 不计 —
  "requests" 语义 = "上游实际返回了响应的 POST 请求数";
- 流式中断 (响应头已到达) 计入, complete=false + usage=None;
- `status` 存**原始 HTTP 状态码** (SSOT: 一列原始事实, 2xx/429/其余 4xx/5xx 的分类
  在 summary 派生层完成 — 回答所有 "某类错误多不多" 的问题, 不落 per-class flag).

**Properties**:
- `prop_usage_inclusion_post_only`: 非 POST → 零事件; 端到端 GET /models 透传不进 summary. 🔁→`record_response_filters_non_post` (`src/usage/mod.rs`) + `usage_stats_end_to_end_records_replayed_and_served` (`tests/integration.rs`; GET 不计入断言内嵌)
- `prop_usage_disabled_store_zero_overhead`: `[usage] enabled = false` → record no-op, 聚合恒空. 🔁→`disabled_store_is_noop` (`src/usage/store.rs`)
- `prop_usage_retention_expiry`: retention_days 过期行启动时清理 (SQL DELETE, 聚合不含). 🔁→`open_drops_expired_by_retention` (`src/usage/store.rs`)

### USAGE-6 SEC 边界: 自由字符串扫描 (关联 SEC 域)

**陈述**: `model` / `model_req` / redact 的 `mock` 是自由字符串 (非受控 id) —
fail_open passthrough 场景下 secret 理论可出现在 model 中 (mock 虽由 C5 保证不含
secret 子串, 仍做防御纵深), 且 SQLite 会**持久化** (比内存 DAG 更严重). 落账前
必须过 active secrets 扫描 (命中 → `<redacted:...>` 整体替换 + WARN) 并截断 256
chars (char boundary 安全); 其余事件字段为受控类型, 天然无 secret.

**Properties**:
- `prop_usage_model_secret_scan`: 含 secret 的 model → 整体替换 + 无残留; 干净 model 保留 + 超长截断在 char boundary. 🔁→`sanitize_redacts_model_containing_secret` (`src/usage/mod.rs`) + `sanitize_keeps_clean_model_and_truncates_at_char_boundary` (`src/usage/mod.rs`)

### USAGE-7 redact 审计持久化 (B 级 + 治理三问)

**陈述**: 每次请求侧 redact 持久化审计事件, 粒度 = 每请求 × 每命中 secret × 每
非零位置分类, 列集: ts / secret_id / mock / **category** / **count** / **node** /
**api_key_label** / provider / model_req / proto — 治理三问齐备:
- "何时何地泄了什么": ts / secret_id / mock / provider / model (B 级基线);
- "哪个环节塞进来的": category = 结构化位置分类 (system / tools / user /
  history / other, 语义与判定 SSOT 见 `codec::ir::HitLocations`; **C 级位置元数据
  的结构化落地 — 只存位置不存内容**), count = 该分类出现次数;
- "谁": node = DAG node 关联 (溯源到 mock 化请求原文, **悬空容忍** — restart /
  淘汰后 GET 404, UI 降级提示) + api_key_label = auth 归因 (API key 人类可读名,
  单用户模式 null).

**红线**: **永不**持久化 real secret 明文或上下文文本片段 (片段可能含未声明的
敏感信息, 持久化它们 = 泄露放大器; 事后取证走 node 关联的内存态 record 或显式
手动导出, 不做静默全量落盘). 落账点在请求侧 (redact 已实际发生, 即使响应失败也
不丢); 不过滤 method (redact 只发生在 body 改写路径, 审计语义与 method 无关).

**一致性**: `map.hits` 的分类计数 == 替换遍历覆盖的叶子集 (`StringLeafOps` 单一
实现), 统计于替换前的只读遍历.

> **monitor 通道 (#410)**: monitor 策略命中 (真值放行, 无替换发生) 经
> `RedactionMap.monitor_hits` 并入同一落账管线 (`derive_redact_hits`, mock 列 =
> 常量 "(passthrough)"), 行为契约登记在 **RED-9** — 本节既有 property 的
> "替换遍历" 限定不受影响.

**Properties**:
- `prop_usage_redact_persist_no_secret`: 持久化行 (含 mock) 过 active secrets 扫描永不命中 — 命中 secret 子串的 mock 整体替换为 `<redacted:mock>` (C5 防御纵深). 🔁→`record_redactions_expands_categories_and_sanitizes_mock` (`src/usage/mod.rs`)
- `prop_usage_redact_category_expansion`: per (secret, category) 展开保真 — hits 之和 == 分类计数之和, categories 聚合 == 明细 fold, 全零 locations → 零行. 🔁→`record_redactions_expands_categories_and_sanitizes_mock` + `record_redactions_noop_on_disabled_or_zero_locations` (`src/usage/mod.rs`)
- `prop_usage_redact_governance_attribution`: node / api_key_label 透传落列 (悬空容忍不 panic). 🔁→`record_redactions_carries_node_and_api_key_label` (`src/usage/mod.rs`)
- `prop_usage_hit_locations_classification`: 位置分类 (system/tools/user/history/other) 与 contains_user_text 联动; 分类总和 == 替换前 needle 总出现数. 🔁→`hit_locations_classifies_system_tools_user_history_other` + `hit_locations_matches_actual_replacement_total` (`src/redact.rs`)
- `prop_usage_redact_governance_e2e`: 端到端: secret 在 user message → summary.redactions 的 categories.user 计数 + node 非空 + mock 不泄漏. 🔁→`usage_stats_redact_audit_and_retry_round_recorded` (`tests/integration.rs`)

### USAGE-8 graceful shutdown 尾批落库屏障 (#365, 2026-10-20)

**陈述**: graceful shutdown drain 完成后 (FWD-8 — 在途请求的 usage / redact 事件已全部 record 进 writer channel), serve 返回前经 `UsageStore::flush` Flush 屏障等待 writer 线程把队列残余全部落库 — **进程退出不丢尾部 usage / redact 审计事件** (修复前: detached writer 线程与进程退出竞态, 尾批可丢 — 窗口窄但真实)。屏障有界 (5s) 且 best-effort: 超时 / writer 已退出 → WARN 后照常退出 (usage 是增强功能, 不阻塞关停)。无 writer 形态 (`:memory:` / spawn 失败同步直写降级) 屏障平凡满足。writer 线程 channel 关闭时的 drain 残余 (`writer_loop` Err 分支) 是防御纵深, 非主屏障。

**Properties**:
- `prop_shutdown_flushes_tail_usage_batch`: 慢上游在途请求 + SIGTERM → 客户端收到响应 (usage 事件**此刻才 record**, 即 SIGTERM 之后) → 进程 exit 0 后 SQLite `usage_events` 含该请求行 (尾批未丢) + drain 屏障日志存在 (接线证据 — "落库 vs 退出" 竞态窄, DB 断言单独可能偶绿, 日志断言对接线缺失确定性红灯)。🔁→`sigterm_flushes_tail_usage_events_before_exit` (`tests/shutdown_drain.rs`)
- `prop_flush_ack_after_batch_persisted`: Flush 命令在批次落库后 ack (屏障语义本体, WAL 侧车收紧先于 ack — `wal_sidecars_tightened_after_first_write` 经 ack 屏障断言 flush 返回时落库已发生, 间接锁定). 🔁→`wal_sidecars_tightened_after_first_write` (`src/usage/store.rs`)

---

## 12. POOL: 套餐池 failover (Pool Provider)

> 信任域 A (转发链的路由面). Pool provider (`ProviderKind::Pool`) = 编码订阅套餐的
> 窗口限额轮换端点: 有序成员列表 (每成员 = 一份独立凭证的 Direct provider), 检测到
> "窗口限额耗尽"信号后自动 failover, 耗尽成员按恢复闹钟自动回归.
>
> **状态: 已授权** (2026-10-21, issue #361 用户裁决 — §99) — 本段为 Pool Provider 的
> 规范契约; `src/pool.rs` 头部契约是模块级细化 (与 §0.2 其余域同构, 冲突时以本档为准).

### POOL-1 顺序 failover (无游标列表序)

**陈述**: pick 无游标 — `members` 配置列表序即优先级, 每次请求解析 (`resolve_route` 的 Pool 跳, per-request) 选第一个 Active 成员。

- **闹钟回归**: 闹钟到期成员被解析顺带清除, 自然回归**列表头** (前缀缓存最大化命中, 无游标状态); 全部成员在闹钟期内 → `AllMembersExhausted` (含最早到期闹钟)。
- **配置对齐重建**: 配置随时可改 (WebUI) — 同位置同 id 保留耗尽状态, id 变化 (含长度/顺序变化导致的错位) 视为新成员 (Active)。
- **missing/disabled 成员**: 解析时**跳过但不标记** (配置可用性不进状态机 — 无持久副作用: GET /models 的可解析性探针复用同一解析路径亦安全); 重新 enable / 补上实体后下一次解析即自动回归列表头。
- **持久化**: 运行时状态仅存内存不持久化 (真相在上游, 重启重新探测)。
- **嵌套与环**: Router→Pool / Pool→Router 天然支持; pool members 构成新图边 — `would_cycle` / `find_cycles` 边集含**全部** members (与 route target 的 "仅启用路由构成边" 不同, members 无禁用等价物), `resolve_route` visited-set 运行时兜底。

**Properties**:
- `prop_pool_pick_first_active_list_order`: 解析恒取候选列表 (列表序) 的第一个配置可用成员 (重复解析稳定 — 无游标, 状态不变则结果不变); 闹钟过期成员回归列表头. 🔁→`active_members_returns_in_list_order` + `active_members_skips_exhausted_until_alarm_expires_then_head_returns` + `resolve_route_pool_skips_missing_and_disabled_members` (`src/pool.rs` / `src/provider.rs`)
- `prop_pool_all_exhausted_earliest_alarm`: 全部成员在闹钟期内 → Err 携带最早到期闹钟 + pool_id 回显; 候选全为配置不可用 (missing/disabled) → 同 Err 但 earliest = None (无闹钟可期 — 配置可用性不进状态机, 重新 enable 即时回归). 🔁→`active_members_all_exhausted_reports_earliest_alarm` + `resolve_route_pool_all_unavailable_sanitized_message` (`src/pool.rs` / `src/provider.rs`)
- `prop_pool_config_realignment_positional`: 配置对齐 — 完全一致保留 / 同位置同 id 保留耗尽状态 / id 变化视为新成员 (长度变化 / 顺序变化). 🔁→`align_rebuilds_on_member_changes_preserving_same_position_same_id` + `member_status_aligns_with_current_config_members` (`src/pool.rs`)
- `prop_pool_missing_disabled_skip_no_persistent_mark`: missing/disabled 成员被跳过 (取下一候选, 不报错, **无持久标记** — 补上实体后回归列表头). 🔁→`resolve_route_pool_skips_missing_and_disabled_members` + `resolve_route_pool_picks_first_member` (`src/provider.rs`)
- `prop_pool_nesting_and_cycle_edges`: Router→Pool 嵌套解析; pool 成员边参与三层环检测 (visited-set 运行时 / would_cycle upsert / find_cycles 启动诊断). 🔁→`resolve_route_router_to_pool_nesting` + `resolve_route_pool_cycle_detected` + `would_cycle_covers_pool_member_edges` + `find_cycles_detects_pool_edges` (`src/provider.rs`)
- `prop_pool_states_arbitrary_sequences_never_panic`: 任意耗尽/恢复/配置变更序列下解析永不 panic 且返回值 sound (Ok ⇒ 非空下标列表 + 全部 < members.len() + 按 members 序严格递增; Err ⇒ pool_id 回显 + earliest_resume == 当前对齐态最小闹钟且仍在未来; mark 后下一步 pick 闹钟期内排除/过期清除回归; reconfig 后同位置同 id slot 保留 ∘ 过期清除) — 状态机全态空间鲁棒性, 随机交错组合态断言 (#360 补强); 生成器覆盖 mark 闹钟与配置重组 (长度/顺序/重复成员); 并发交错冒烟 (N 线程 pick/mark/异构配置快照 + 末态收敛) 见 `concurrent_pick_mark_reconfig_do_not_corrupt_or_deadlock`. ✅
- `prop_pool_failover_end_to_end`: 端到端 — 成员 1 收到耗尽信号 (智谱码形态 / Claude header 形态) 后, 下一请求打到成员 2 上游; 闹钟到期后成员 1 回归列表头. 🔁→`zhipu_window_exhaust_switches_to_second_member` + `claude_subscription_header_exhaust_switches_member` + `exhausted_member_returns_to_head_after_cooldown_alarm` (`tests/pool_failover.rs`)

### POOL-2 三通道信号判定纯函数性

**陈述**: `detect_exhaustion` 是纯函数 (无副作用, 状态更新由调用方做), 匹配语义 = 三通道 OR:

- **status 通道**: 上游 HTTP status ∈ `exhaust.statuses` (默认空 = 关闭);
- **header 通道**: 任一 `exhaust.headers` 条目 `"name=value"` 精确匹配 (name 大小写不敏感 — HeaderName 规范化; value 精确匹配, 双侧容忍周边空白; 畸形条目静默跳过);
- **code 通道**: `status.is_error()` 且 body JSON parse 成功, 且四候选位置 (`error.code` / `error.type` / `error.status` / 顶层 `code` — 宽松收集, 覆盖 OpenAI/智谱/Anthropic/Gemini/DashScope 包装形态) 提取的**字符串**码 ∩ `exhaust.codes` ≠ ∅ (非字符串值跳过 — Gemini 的数字 `error.code` 天然过滤).

**提取宽 + 判别严** (设计依据, 勿 "修复"): 各家码值命名空间正交, 并集默认表在每家身上的投影恰好等于该家专属表, 无跨家歧义. 对任意输入 (非 JSON body / 畸形 UTF-8 / 非法 header 规则 / 越界时间值) 零 panic (ROB 族), 失败走 None/跳过.

**Properties**:
- `prop_pool_three_channel_or_semantics`: 三通道各自命中 (智谱码 / Claude header / 用户 opt-in 的 status 通道 / DashScope 顶层 code 位置) + resume_at 解析源正确. 🔁→`detect_zhipu_window_exhaust_hits_with_next_flush_time` + `detect_claude_subscription_header_channel_hits` + `detect_deepseek_status_channel` + `detect_dashscope_top_level_code_position` (`src/pool.rs`; 六家真实 fixture 表)
- `prop_pool_default_table_negative_cases`: 默认表不命中清单 — 瞬态码 (智谱 1302) / 付费语义 (OpenAI insufficient_quota) / Gemini 数字码与 SCREAMING status / 2xx 闸门 (200 + body 含 "1308" 不命中); 用户 opt-in 配置后命中. 🔁→`detect_zhipu_transient_code_not_in_default_table` + `detect_openai_paid_signal_default_off_configurable_on` + `detect_gemini_numeric_code_skipped_string_status_optional` + `detect_2xx_never_hits_even_with_matching_code` (`src/pool.rs`)
- `prop_pool_detection_never_panics`: 任意字节 body (空 / 非 UTF-8 / 畸形 JSON / error 非对象 / code 非字符串) + 畸形 header 规则 (无 `=` / 非法 name) 零 panic, 不命中即 None. 🔁→`detect_arbitrary_bytes_never_panics` + `detect_malformed_header_rules_skipped` (`src/pool.rs`)

### POOL-3 闹钟自愈 (精确信号优先, cooldown 兜底)

**陈述**: 命中耗尽信号后, 恢复时刻按优先序取第一个可解析的: ① `Retry-After` header (非负整数秒 / HTTP-date) → ② body `next_flush_time` (智谱; `error` 对象内 / 顶层两位置; RFC3339 或 naive 本地时区) → ③ `anthropic-ratelimit-*-reset` header 族 (RFC3339 / unix 秒均尝试, 多个可解析值取**最晚** — 5h 与 weekly 同时 blocked 按晚者). 全部失败 → `resume_at = None`, 调用方挂 `now + cooldown_secs` 兜底闹钟. 解析出的时刻 clamp 到 `[now + cooldown_secs, now + 7d]`, 且 **cap 优先于下限** (cooldown > 7d 时下限折叠到 7d 封顶; 下限防 `Retry-After: 0` 探测风暴; 封顶防天文数字 → 成员永久休眠); 兜底闹钟的 cooldown 溢出 (超单调钟表示域) 同按 7d 封顶. 全部解析 best-effort (ROB, 失败回落下一来源).

**Properties**:
- `prop_pool_resume_priority_order`: Retry-After (秒数 / HTTP-date 两形态) 优先于 body 恢复源. 🔁→`resume_retry_after_seconds_wins_over_body_sources` + `resume_retry_after_http_date` (`src/pool.rs`)
- `prop_pool_resume_next_flush_time_forms`: next_flush_time 两位置 (顶层 / error 对象内) × 两格式 (RFC3339 / naive 本地时区). 🔁→`resume_next_flush_time_naive_local_and_error_position` (`src/pool.rs`)
- `prop_pool_resume_clamp_bounds`: 封顶 7d / 下限 cooldown / 过去时刻折叠到下限 / cap 优先于越界下限 (cooldown > 7d 折叠) / 兜底闹钟极端 cooldown 溢出封顶不 panic. 🔁→`resume_capped_at_seven_days` + `resume_floored_at_cooldown` + `resume_cap_wins_when_cooldown_exceeds_cap` + `watch_fallback_alarm_with_absurd_cooldown_caps_at_7d_no_panic` (`src/pool.rs`)
- `prop_pool_resume_anthropic_reset_latest_wins`: anthropic reset 族 RFC3339 / unix 秒两格式, 多值取最晚. 🔁→`resume_anthropic_reset_headers_rfc3339_unix_and_latest_wins` (`src/pool.rs`)
- `prop_pool_watch_alarm_precise_or_fallback`: PoolWatch 命中时 mark 的闹钟 = 精确信号 (可解析) 或 now+cooldown (不可解析兜底). 🔁→`watch_marks_member_with_parsed_resume_at` + `watch_marks_member_on_exhaust_signal_with_cooldown_fallback` (`src/pool.rs`)

### POOL-4 全耗尽快速失败 (本地 503, SEC-2)

**陈述**: 全部成员不可用 (耗尽 / missing / disabled) 时, dispatch 在路由解析阶段本地返回 503 `unavailable` — **零上游请求** (停损; sg 不做内部重发). message (`RouteError::AllMembersExhausted`) 只含 pool id + reason 枚举 + 最早恢复剩余秒 (或 "无计划恢复"), 绝不含上游 body 原文 (SEC-2 同型). 触发切换的那个请求**原样透传上游错误** (FWD-1 不破坏 — 靠客户端 SDK 对 429 的自动重试落到新成员).

**Properties**:
- `prop_pool_all_exhausted_local_503_zero_upstream`: 全耗尽 → 本地 503 + 上游 mock 零命中. 🔁→`all_members_exhausted_returns_local_503_without_upstream_request` (`tests/pool_failover.rs`)
- `prop_pool_exhausted_message_sanitized`: AllMembersExhausted 的 Display 只含 pool id + reason + 恢复时刻, 无 body 原文. 🔁→`resolve_route_pool_all_unavailable_sanitized_message` (`src/provider.rs`)

### POOL-5 检测旁路性 (FWD-1 附属)

**陈述**: 耗尽检测是**旁路动作** — 挂载点 (same_proto 字节透传 / same_proto IR redact 路径 / cross_proto; 流式请求的错误响应 (4xx/5xx) body 已缓冲) 调用 `PoolWatch::detect_and_mark` 不修改转发响应的**任何字节** (FWD-1: 客户端收到的错误 body 与上游返回逐字节一致); 非 pool 流量 (`PoolWatch` = None) 检测点零开销短路. 检测/切换日志与 WebUI member_status 只含 pool id / 成员 id / 时刻秒数 (SEC-2 / SEC-1: 无 body 原文, 无 secret). 已知不覆盖: 流式 2xx mid-stream SSE 错误事件 (假设: 智谱/Claude 撞限在 HTTP 层拒绝, 见根 AGENTS.md 已知限制).

**Properties**:
- `prop_pool_detection_side_effect_free_bytes`: 检测命中时客户端收到的错误 body 与上游返回逐字节一致 (刻意用非常规空白/键序形态锁定字节级, 而非语义级). 🔁→`detection_does_not_alter_response_bytes` (`tests/pool_failover.rs`)
- `prop_pool_detection_covers_all_forward_paths`: 三挂载点全覆盖 — IR redact 路径 / 跨协议路径 / 流式请求收到非 2xx. 🔁→`exhaust_detection_covers_ir_redact_path` + `exhaust_detection_covers_cross_proto_path` + `streaming_request_receiving_429_triggers_switch` (`tests/pool_failover.rs`)
- `prop_pool_watch_short_circuit`: 2xx (含 mid-stream SSE 语义) 与非信号错误 (瞬态码 / 5xx html) 不动状态. 🔁→`watch_short_circuits_on_success_and_non_signal_errors` (`src/pool.rs`)

### POOL-6 默认表语义域 (窗口限额) + 配置语义

**陈述**: 内置默认信号表 (常量 SSOT: `DEFAULT_WINDOW_EXHAUST_CODES` / `DEFAULT_WINDOW_EXHAUST_HEADERS`, serde default 与之共享) 的语义域 = **订阅窗口限额耗尽** (5h 滚动窗 / 周限 / 月限 — 会自动恢复): codes = 智谱 GLM Coding Plan `["1308","1310"]`, headers = Claude Pro/Max 订阅 unified 两项, statuses = 空 (关闭 — 无一家窗口限额可用纯 status 判别, 429 混杂瞬态限速). 付费/账单/瞬态类信号一律不进默认 (误切风险由用户 opt-in 自担, 姿势清单见 `docs/configuration.md`). 配置语义: `[providers.exhaust]` **字段级替换** — 显式配某字段 = 替换该字段默认值 (空数组 = 显式关闭该通道), "删默认表某个码" = 重抄剩余; 省略整段 = 内置默认表 (serde 字段级 default 与 `ExhaustConfig::default` 产出一致, 单一事实). 配置校验: 空 members / 自环 (member 含自身 id) / 非法成员 id 拒绝 (`Provider::validate`); 畸形 header 规则写入时 lint WARN (检测器对这类条目静默跳过, lint 前置暴露 — WARN 不 reject).

**Properties**:
- `prop_pool_exhaust_config_field_replacement`: ExhaustConfig toml roundtrip 三态 — 省略段 = 内置默认表 / 部分字段 override (字段级替换, 空数组关闭通道) / 全量显式. 🔁→`toml_pool_roundtrip_full_and_defaults` (`src/provider.rs`)
- `prop_pool_config_validation`: validate 拒绝空 members / 自环 / 非法成员 id. 🔁→`validate_pool_rejects_empty_members_self_ref_and_bad_ids` (`src/provider.rs`)
- `prop_pool_malformed_header_rules_linted`: 畸形 header 规则被 lint 捕获 (干净条目不报, 空白条目跳过). 🔁→`exhaust_lint_flags_malformed_header_rules_only` (`src/provider.rs`)

### POOL-7 成员配额遥测 + 瓶颈窗口 FEFO (v2)

> 状态: **待人工授权** (2026-11-06 登记, 同 POOL-1..6 的 2026-09-19 起草先例). 语义 SSOT
> = `src/pool_telemetry.rs` 头部; 配置面见 `docs/configuration.md` "池调度 v2" 节.

**陈述**: `policy = "fefo"` (默认 `sequential`, 现状兼容 — 零行为变化) 的 pool 在
`active_members` 候选 (列表序) 上按遥测重排: eligible 成员按 **"仍有余额的最长周期
窗口" (瓶颈窗) 的重置时刻升序** (易腐库存先出, 一条规则覆盖 lite FEFO / 周限储备 /
临周重置收割三形态). 分桶序 (Ord): `Keyed(重置时刻ms)` < `FrozenUsable` (新鲜但零窗口)
< `NoData` (无遥测且无有效锚点 — sequential 列表序兜底) < `Blocked` (任一窗口
remaining ≤ 0 — 垫底但**保留候选**, 防陈旧遥测误 503); 平手 = 列表序 (稳定排序).
**闹钟语义恒优先** (POOL-1 不变): 重排只作用于无闹钟候选的相对次序.

遥测来源 (内存态不持久化, 真相在上游): 后台 worker 周期逐成员调 monitor API —
错峰顺序发起, 连败指数退避 `interval × 2^min(streak, 4)` (上限 16×), 新鲜度界
`TELEMETRY_STALE_AFTER = 600s` 固定 (排序消费点不持 interval 配置). 信封解析
(ROB-* 零 panic): `success == true` 权威; `data.limits[]` 只取 `TOKENS_LIMIT` /
`CREDIT_LIMIT`; `unit` 毫秒表 3=小时 / 6=周 (1=天防御项); `limit = usage + remaining`;
判不出 → None (轮询失败, 不当冻结证据 — 网络抖动不触发 kick 误判); success + 空
limits → `Some(vec![])` (冻结证据). 鉴权口径: 成员裸 api key 直传 Authorization 头
**无 Bearer 前缀** (monitor 与 chat 端点口径不同是上游实证事实).

**Properties**:
- `prop_pool_monitor_envelope_parse`: 信封解析 golden 形态 (双窗 + MCP 忽略 + limit 派生 + 冻结空集 + 判不出 None + 条目级防御跳过) 与任意字节零 panic. 🔁→`monitor_envelope_golden_shapes` + `monitor_parse_arbitrary_bytes_never_panics` (`src/pool_telemetry.rs`)
- `prop_pool_fefo_bottleneck_order`: 排序矩阵 — 瓶颈窗重置升序 (周/时混合取最长窗键) / 平手列表序 / 遥测缺失 sequential 兜底 / blocked 垫底保留 (负 remaining 同) / frozen 介于 keyed 与 nodata / 陈旧遥测锚点降级 (见 POOL-8). 🔁→`fefo_rank_by_longest_window_reset_asc` + `fefo_tie_list_order` + `fefo_missing_telemetry_falls_back_sequential` + `fefo_blocked_members_sort_last` + `fefo_frozen_member_between_keyed_and_nodata` + `fefo_stale_telemetry_degrades_to_anchor_estimate` (`src/pool_telemetry.rs`)
- `prop_pool_fefo_end_to_end`: dispatch 集成 — fefo 路由到最早重置成员 / 遥测 blocked 头部成员被跳过 (不 503) / sequential 忽略遥测序 (现状兼容). 🔁→`fefo_policy_routes_to_earliest_reset_member` + `fefo_policy_skips_telemetry_blocked_member` + `sequential_policy_ignores_telemetry_order` (`tests/pool_fefo.rs`)
- `prop_pool_poll_backoff`: 连败退避 (streak 0=base, 3=8×, 10 封顶 16×) + 成功清零. 🔁→`poll_backoff_on_consecutive_failures` (`src/pool_telemetry.rs`)

### POOL-8 本地锚点降级 + 续窗 keep-alive (v2)

> 状态: **待人工授权** (2026-11-06 登记, 同上). 语义 SSOT = `src/pool_telemetry.rs` 头部
> "降级链" 节.

**陈述**: 遥测不可用 (过期/从未成功) 时 FEFO 键退化为**本地锚点估计** = 窗口锚定时刻 +
窗口时长, 且估计仍在未来才有效 (已过 = 窗口已滚动且无观察点, 键不可信 → NoData).
锚点来源三点: ① 遥测成功 → 瓶颈窗 `nextReset − len` (最精确); ② 1308/1310 耗尽事件的
`next_flush_time` 精确闹钟 (POOL-3) → flush 墙钟 (兜底闹钟近似同 — documented
approximation); ③ 成员被解析为出口 (`note_member_used` dispatch 挂接) → 无锚点/锚点
过期时以本次出口时刻重锚. **闹钟恒精确优先** (状态机一等公民, POOL-3 不变).

续窗 keep-alive (`keep_alive.enabled`, 默认关): 使用锚定 (tumbling) 窗口下, 非活跃
出口的成员窗口重置后无流量重开即冻结 (补货节奏停摆且永不补偿). worker 在 flush + ε
(`delay_secs`, 默认 30s) 后判定并 kick (chat completions 1-token 请求, 成员自身的
OpenAI 协议端点, 默认 `glm-5.3-flash`). **判定序** (决策纯函数): 窗口已运行 (新鲜遥测
有未来重置) > 自然流量已重开 (`last_used ≥ from_reset`) / 头部候选 > 峰时推迟 > 发送;
判不出偏 kick (误 kick 无害 — 1-token flash 请求; 漏 kick 损失补货节奏). 峰时规避
(本地时区, 默认 mon-fri `[14, 18)` 小时窗): 峰内 kick 推迟到下一个峰外时刻 (逐小时
前进, 全峰病态配置退化为 +168h 上界); kick 失败随下一轮重试 (`KICK_RETRY = 60s`),
永不 crash (ROB-*).

**Properties**:
- `prop_pool_anchor_estimate`: 锚点三点派生 — 遥测 (nextReset−len, 学习 len) / 精确闹钟 (权威覆盖, len 保留) / note_used (冷启动锚定 + 未过期保留 + 过期重锚). 🔁→`anchor_estimate_from_telemetry_and_flush_and_use` (`src/pool_telemetry.rs`)
- `prop_pool_keepalive_peak`: 峰时边界 (13:59 峰外 / 14:00 峰内 / 17:59 峰内 / 18:00 峰外 / 周末不峰 / 关闭与空 days 恒峰外) + next_non_peak (峰内逐小时前进, 全峰病态上界). 🔁→`keepalive_peak_boundaries_and_next_non_peak` (`src/pool_telemetry.rs`)
- `prop_pool_keepalive_decision`: 判定矩阵 — SkipWindowRunning > SkipTraffic (自然流量 / head) > DeferPeak (全峰 cfg 恒峰内) > Fire (无遥测偏 kick); 冻结形态 (新鲜且零未来窗口) 不触发 SkipWindowRunning. 🔁→`keepalive_decision_matrix` (`src/pool_telemetry.rs`)
- `prop_pool_member_view`: WebUI 观察面 — 四态 (eligible/blocked/frozen/no_telemetry) + 瓶颈窗标记 + used% 派生. 🔁→`member_view_states_and_bottleneck_flag` + `member_status_telemetry_view_and_head_under_fefo` (`src/pool_telemetry.rs` / `src/pool.rs`)

---

## 13. PRIV: 隐私旁路扫描 (PrivacyScan)

> 状态: 已授权 (2026-10-23, issue #361 用户裁决 — §99). 模块实现契约 (pattern 表 /
> 排除规则 / 观察面细节) 的 SSOT 是 `src/privacy.rs` 头部; 本段收录其**五条红线**
> (#257), 是旁路扫描器存在的合法性边界 — 任何演进不得越过.

### PRIV-1 旁路不进转发链 (wire 零修改)

**陈述**: PrivacyScan 对 wire 的修改恒为零 — 捕获是 pre-redact IR 的只读遍历
(clone 字符串叶子), 提交是 `try_send` (满则丢弃); FWD-1 透明中继的字节流不经过
本模块的任何写路径. batch 档启用时, 转发行为与 off 档逐字节一致.

**Properties**:
- `prop_privacy_scan_wire_unchanged`: batch 档下含未登记 token 形状的请求原样到达上游 (mockito Exact 全文匹配), 响应正常回传. 🔁→`privacy_scan_batch_alerts_unregistered_key_in_passthrough` (`tests/integration.rs`)

### PRIV-2 永不拦截

**陈述**: 扫描永不 filter/拦截/改写请求 — 唯一产物是内存告警 + WARN 日志;
误判的 worst case = 一条告警行, 可用性损失为零.

**Properties**:
- `prop_privacy_scan_never_blocks`: 触发告警的请求本身正常完成 (非 2xx 即断言失败), 与 PRIV-1 共用 e2e 载体联合守卫. 🔁→`privacy_scan_batch_alerts_unregistered_key_in_passthrough` (`tests/integration.rs`)

### PRIV-3 零新依赖

**陈述**: pattern 匹配为手写字节扫描 (literal prefix + charset run), 不引入
regex 等生产依赖 (regex 仅存在于 dev-dependency 树). 结构性事实, 由
`Cargo.toml` + `cargo deny` sources/bans 门禁守卫, 无运行时 property.

### PRIV-4 默认关闭, off 零开销

**陈述**: `[privacy_scan] mode = "off"` 默认; off 时扫描器是 `None` 内壳,
capture/submit 均为 no-op, 转发热路径与无本模块时逐字节一致. off 档 API 语义:
`GET alerts` / `GET settings` 返回 200 + `enabled:false` (alerts 恒空 / 组态照常
回显, 前端据此隐藏面板); `PUT settings` 拒绝 (400, 组开关不能越过 static 总闸);
动作端点 (rotated/ignored) 404.

**Properties**:
- `prop_privacy_scan_default_off`: 默认配置 enabled=false 且转发行为不变; off 档 API 语义按上述三态分发. 🔁→`privacy_scan_off_default_enabled_false_and_hot_path_unchanged` + `privacy_scan_ignored_endpoint_and_off_mode_404` (`tests/integration.rs`)

### PRIV-5 告警永不自动登记

**陈述**: 本模块无任何写 SecretTable 的路径; 登记只能由用户在 WebUI 预填表单
确认提交 (人回路). 可观察面: 用户登记告警值后, 该值从 alerts 视图消失.

**Properties**:
- `prop_privacy_scan_no_auto_register`: 用户登记告警值 → 该值从 alerts 视图清除 (登记是显式人回路动作, 告警自身不产生登记副作用). 🔁→`privacy_scan_registering_alert_value_clears_it_from_view` (`tests/integration.rs`)

> 观察面细节 (告警 cap 256 FIFO / 已登记值双层排除 / 捕获字节预算 / pattern
> 分组) 属模块实现契约, SSOT = `src/privacy.rs` 头部; 其中已登记排除与 cap 有
> 常驻单测 (`scanner_end_to_end_excludes_registered_values` /
> `store_evicts_fifo_beyond_cap`), 需要时可升格编号.

---

## 99. 变更日志

记录契约的重大语义调整 (编号永不变更/重用, 仅作废).

| 日期 | 契约 ID | 调整 | 原因 |
|---|---|---|---|
| 2026-11-06 | POOL-7 + POOL-8 (新增, 待人工授权) | 新增池调度 v2 契约: POOL-7 成员配额遥测 + 瓶颈窗口 FEFO (policy="fefo" — eligible 成员按 "仍有余额的最长周期窗口" 重置时刻升序, 分桶 Keyed < FrozenUsable < NoData < Blocked, 闹钟恒优先, sequential 默认零行为变化; monitor 信封解析 + 错峰轮询 + 连败退避, 内存态) / POOL-8 本地锚点降级 + 续窗 keep-alive (锚点三点: 遥测 nextReset−len / 精确闹钟 flush / 出口重锚; kick 判定序 窗口运行 > 自然流量/head > 峰时 > 发送, 判不出偏 kick; 峰时规避默认 mon-fri 14-18; 默认全关). 全部 property 挂新测试 (`src/pool_telemetry.rs` 13 条 / `src/pool.rs` 2 条 / `tests/pool_fefo.rs` 3 条), 标注 🔁. **待人工授权** (登记后实施, 同 POOL-1..6 的 2026-09-19 起草先例) | 池调度 v2 特性 (设计 SSOT = nixos 仓 `docs/llm-plan-scheduling.md` Phase 2 规格草图; monitor API 信封/鉴权口径实证 = zhipu-plan-keeper / zhipu-quota 插件): 多套餐池在 lite 5h 窗与周限并存时, 列表序 failover 会把流量持续打向窗口结构最差的成员 (周限重置前整段浪费 lite 补货) — FEFO 用遥测把 "最易腐" 的窗口优先用掉; tumbling 窗口冻结 (重置后无流量重开永不补偿) 需要主动续窗 |
| 2026-09-23 | FWD-4 | **超时职责分工重构 (默认值变更, 用户授权)**: 应用层超时三档 (响应头流式档 60s / 响应头非流式档 300s / stream_idle 120s) 默认统一放宽为 **3600s 防挂兜底** — 角色从 "正常时长上界" 归位为 "保证 record 最终有终态"; 连接活性的精确检测归 TCP keepalive (`build_upstream_client` 显式钉住 reqwest 0.12.28 默认参数, 亚分钟级 ~45s 判死 → 502; 注: reqwest 0.12.x 默认已开启 keepalive, 钉住是防升级漂移), 应用层超时只兜 "进程活但死锁" 残余. 分档语义与 Properties 清单零变更. FWD-4 正文新增 "超时职责分工" 段 | 用户授权裁决 (会话 2026-09-23): 误杀合法慢请求 (深度思考 / 大上下文 prefill / relay 伪流式 / 思考期静默) 代价 = 3 倍账单 (上游已付 + 零产出 + 重试重付), 远大于晚报 504; "连接活着但无数据" 不构成 hang 证据. 事故记录: 流式档 60s (2026-09-23 会话), 非流式档 300s (#175, agent-service#130 重试风暴) |
| 2026-09-20 | FWD-5 + FWD-7 | **multi-endpoint 契约增补** (Direct Provider 多协议端点特性, T2): FWD-5 陈述新增端点选择语义 — Direct 条目 `endpoints` 有序数组 (每协议至多一条, validate 强制), dispatch 经 `select_endpoint(ingress)` 选端点 (精确匹配 → 同协议; 无匹配 → 首端点跨协议翻译 D2; 空 → 503), egress 协议 = 选定端点协议; 新增 property `prop_endpoint_selection_membership_and_exactness`. FWD-7 上游清单缓存键控 per-Direct-provider → **per-(provider, 选定端点 egress 协议)** (不同 ingress 入口各自缓存各自清单), fetch 措辞 "按目标 provider 自身 protocol" → "与 dispatch 同一 `select_endpoint(ingress)` 语义, 按选定端点的 egress 协议" (单端点配置下两者等价, 行为零变化); 新增 2 条 property (`prop_router_models_cache_keyed_by_egress_protocol` / `prop_router_models_fetch_selects_endpoint_by_ingress`) | 特性设计已获用户确认 (D1-D3 裁决, 2026-09-20, 特性设计文档 §8 增补点清单): 同一上游多协议兼容端点已是行业标配 (智谱/Kimi/DeepSeek); 裸 id 键控会让 /a 入口串台 /o 入口的清单 — 广告的模型未必能被该入口的服务端点提供 |
| 2026-09-19 | FWD-7 (N3/N4) | 上游清单 fetch 路径从固定 `/v1/models` 改为 **common_uri 候选序懒回退**: `GET {base_url}{common_uri}/models`, 候选序 = `DirectProvider.common_uri` (detect 固化的布局断言, 新增字段: `"/v1"` 裸根 / `""` 版本前缀已含 / 任意 `/` 开头自定义前缀 / None 未探测) > 缓存条目新增字段 `common_uri_hit` (运行时发现) > 默认序 `["/v1", ""]`; **仅 404|405 触发下一候选** (鉴权/连通/parse 失败立即终止), 命中值记进 `common_uri_hit` 供下轮 fast path. **待人工授权** (登记后实施, 同 POOL-1..6 先例) | 智谱 GLM coding plan 实测: base=`.../api/coding/paas/v4` 时 `base + /v1/models` 404 而 `base + /models` 200 — 固定路径假设对 "版本前缀已含" 布局 (智谱/DeepSeek/Moonshot 等国产系) 不成立, router /models 合并清单对这类 provider 恒空. common_uri 不影响转发 (FWD-1: 转发 rest 原样流过), 仅作用于 secret-guard 自建请求 |
| 2026-09-15 | SEC-10 (新增) + RED-4 | 新增 **SEC-10 降级偏安全 (fail-safe degradation)**: 请求侧降级 (probing 耗尽 / codec-less 协议 + secrets) 默认拒绝转发 (503), 响应侧降级 (codec parse 失败 fallback) 默认保留 Mock 透传, real 进入更大暴露面必须显式 opt-in. 配套默认值翻转 ×2 (用户授权): `[redact] on_probe_exhausted` / `on_unsupported_protocol` 默认 fail_open → fail_closed (RED-4 陈述同步: fail_closed 为默认, fail_open 显式 opt-in); 新增开关 `[redact] on_fallback_restore` (默认 withhold). 三开关默认值 + 默认配置下降级路径出站无 real 由 SEC-10 property 锁定 | 用户授权的安全裁决 (PR #222 增量反馈): 失败/降级响应体是最高概率被客户端日志系统 / 错误追踪 / 会话记录采集的内容, 把 real 还原进去等于精准投放泄露; 可用性损失可重试恢复, 机密性损失不可逆 — 一切降级路径默认偏安全; 自用项目无兼容负担 |
| 2026-09-15 | RED-8 | 陈述改写为条件式: JSON 叶子级兜底 restore 仅在 `[redact] on_fallback_restore = "restore"` (显式 opt-in) 时生效; 默认 (withhold) 行为移交 SEC-10 (保留 Mock 原字节透传 + mock-not-restored WARN 含 opt-in 提示, real 不进入降级响应体). 5 条 property 标注不变 (对应测试改为显式 restore 配置后仍成立); 非 JSON 分支两模式行为一致 (恒透传 + WARN). 编号不变 | 同上 (SEC-10 裁决): RED-8 的兜底 restore 把 real 还原进降级响应体, 与降级偏安全默认相悖, 转为 opt-in; 默认行为归 SEC-10 统一陈述 |
| 2026-09-14 | RED-8 | 新增 JSON 叶子级兜底 restore 契约 (C8): codec parse 失败的 fallback 分支 (fan_out_buffered_ir / cross_proto_forward) 先尝试 JSON 树叶子级 restore, 尽力不让 mock 逃逸到客户端; 未命中/parse 失败返回 None 保持原字节透传. 同步补齐 cross_proto 非 JSON fallback 的 mock-not-restored WARN (#158 遗留). | parse-失败 fallback 透传含 mock 字节是已知逃逸路径; body 仍是合法 JSON (eg 字段类型错配) 时叶子级替换可堵住, byte-exact 仅在确有替换时让位 |
| 2026-07-26 | (initial) | 建立本文档, 收纳 C1-C7 / INV-1..5 / I1-I3 为 RED-1..7 / CDAG-1..5 / UI-1..3 | QA 系统梳理, 边界契约先行 |
| 2026-09-11 | USAGE-1/5/6/7 | 人工授权 (usage-stats v4): 存储层 JSONL → SQLite (USAGE-1 聚合一致性改为 SQL 直查, "重放恢复" 重述为 "持久恢复"; 无内存双份簿记); 聚合粒度 day → **hour** (≤14 天 hour bucket, 更长 day 折叠, by_day → by_bucket); USAGE-1 新增 rounds 三态维度 (round_kind 真值透传自 dag push 判定); USAGE-5 新增 status 原始状态码语义 (429/4xx/5xx 派生分类, 不落 per-class flag); USAGE-6 扫描范围扩至 mock; 新增 **USAGE-7** redact 审计持久化 + 治理三问扩展 (B 级: 事件明细 + mock; 位置元数据 category/count (C 级结构化落地, 只存位置不存内容) + 归因 api_key_label + 溯源 node 关联 (悬空容忍); 永不含 real secret 与上下文片段). | 用户需求: 小时精度 / SQLite / rounds 与 retry 可见性 / 429 独立统计 / redact 审计记录 |
| 2026-07-26 | FWD-1 / FWD-2 | FWD-1 升级为透明中继半段式 byte-exact (端到端最强契约); FWD-2 降为 FWD-1 的分解 (纯 codec round-trip byte-exact, 便于 bug 定位); 增加 §0.3 Property 设计原则 + §0.4 冗余覆盖原则 | 讨论中意识到 semantic_equiv 难以测, normalize 后 byte-exact 是可机械验证的最强 property |
| 2026-07-26 | FWD-3 | 重写为"建模范围内语义保留 + 范围外显式丢弃", 不再承诺"保留 chat completion 语义" | 讨论中意识到跨协议翻译有不可避免的语义损失 (reasoning/citations/logproms 等), 契约必须显式声明建模范围 |
| 2026-07-26 | FWD-4 | `prop_response_never_size_capped` 改名为 `prop_client_response_not_capped_even_when_record_truncated`, 陈述精确化 | 讨论中澄清"客户端响应路径与 record 累积路径是两条独立路径" |
| 2026-07-26 | FWD-6 | `prop_competing_headers_stripped` 改名为 `prop_only_ingress_protocol_auth_header_sent`, 陈述精确化 | 讨论中澄清"剥离对手协议 auth header"的真实含义 |
| 2026-07-26 | RED-6/7 | 保持独立形式化, 不因被 FWD-1 覆盖而省略 | 测试原则是"不信任其他代码", 端到端测试通过不代表单步正确; 端到端失败时需单步契约定位根因 |
| 2026-07-26 | STR-5 | 描述收窄为"流式 reader 端 index 分配" (writer 侧由 FWD-1/FWD-2 byte-exact 守卫) | 讨论中意识到原 STR-5 与 9712c52 bug 的 reader/writer 侧职责混淆 |
| 2026-07-26 | §0.5 | 强化漂移处理流程: 契约不能擅自修改, 必须经过人工授权 | 契约是 normative 尺子, 不能让被测物自己定义尺子的弯曲方向 |
| 2026-07-28 | CDAG-6/7/8 | 新增 CDAG-6 hash collision 处置 + CDAG-7 孤儿节点可识别 + CDAG-8 session 聚类稳定 | DAG 落地后细化内容寻址存储的边界契约 (collision/eviction/session 稳定性) |
| 2026-07-28 | UI-4/5/6 | 新增 UI-4 keyed reconciliation + UI-5 末轮 response 独立 drawer + UI-6 timeline 滚动状态机 | 前端不变量从 AGENTS.md I1-I3 扩展为 UI-1..UI-6, 完整收录 keyed reconciliation / drawer overlay / followMode 状态机 |
| 2026-07-29 | FWD-1 | FWD-1 流式响应半段式 (`prop_streaming_response_half_byte_exact`) 追加 "理想 vs 现状" 注记: 字面 byte-exact 在 `same_proto_restore` 路径不成立, 当前守卫语义等价弱化形式 | 按 §0.5 漂移处理流程存档; 完整 byte-exact 需独立架构改动 (字节级扫描替换) |
| 2026-08-02 | UI-6 | 新增 `prop_follow_invariant_under_new_round` (follow 闭合不变量): follow 状态在任意新 round 插入下不被翻转 + 末轮 request 不被 drawer 遮挡 (几何允许区间内); 声明 `contentEnd > wrapH - GAP - minH` 区间豁免 | 现有 `prop_follow_new_round_auto_scroll` 只在"长内容稳态"断言结果 (距底 < 100), 不守卫机制本身; 历史 bug: 短内容 (`contentEnd ≤ wrapH`) + drawer 已显示时, placeholder=0 不提供滚动空间, `bottomScrollTarget` 想预留 `drawerH+GAP` 但被 `maxScroll=0` clamp, 末轮被 drawer 遮挡; 修复方案: `updateResponseDrawerLayout` 在 follow + 短内容 + drawer 遮挡时压缩 drawer 到 `wrapH - contentEnd - GAP` (派生属性, 无外部 state) |
| 2026-08-15 | RED-4 | 陈述参数化: 降级行为从单一 fail-open 变为 `[redact] on_probe_exhausted` 可配置二选一 (fail_open 跳过该 secret / fail_closed 拒绝转发 503); property 按模式二分并挂实际测试名 (原 `prop_probing_exhausted_skips_not_panics` / `prop_redact_error_never_carries_secret_value` 为幻影名); `prop_redact_error_never_carries_secret_value` 交叉引用 SEC-2 | #150: `on_probe_exhausted = "fail_closed"` 已实现且测试锁定, 但契约仍只描述 fail-open 分支, 在 fail_closed 配置下字面为假 (§0.5 漂移处理流程真空案例); 编号不变, 属"调整"非"作废" |
| 2026-08-15 | RED-3 | 新增例外场景裁决: pre-replace IR 含旧 mock 时允许 mock 变化 (probing counter 推进), 理由是 RED-2/RED-6 保护 restore 正确性优先于缓存稳定性; 补 3 条跨轮次 property (原 3 条契约 property 名零同名测试, 幂等性仅有 legacy C3 命名的同 IR 重复调用等价物, 跨轮次稳定性零覆盖) | #143: RED-2↔RED-3 设计张力未裁决 — 客户端把 mock 回传进历史 (上游 parse 失败 fallback 路径) 后, 同一 secret 的 mock 跨轮振荡, 上游前缀缓存反复失效; 定性为经济性代价 (token 费用) 而非安全泄露, 裁决维持现状 (restore 正确性优先), 例外由 `prop_mock_changes_when_ir_contains_old_mock_exception` 锁定 |
| 2026-08-15 | DTO-8 | **作废** (编号永久作废不重用): 引用的 `GET /records` 列表 API 与 `prop_record_summary_excludes_body` 已随 session-aware sync API 取代删除而消亡, 全仓零同名实现 | #147: 契约文档漂移走查 — 条目未随 API 删除同步标作废, 违反 §0.2 "删除作废不重用" 规则 |
| 2026-08-15 | CFG-3 | DELETE 语义收紧: static 基线存在 (含 static+dynamic override) 一律 409, 仅 dynamic-only 可 DELETE (204); 原 property `prop_delete_dynamic_only_succeeds` 改名 `prop_delete_static_baseline_rejected` 并扩展三态断言 | #156: 旧 "删 override 露出 static 返回 204" 语义让用户以为删除成功, provider 仍存活继续转发, "下线止血"场景下是安全事故; 且与 secrets 侧 "首次即 409" 行为不一致. 人工授权 (issue 给出方案 A/B 二选一, 采纳 A) |
| 2026-08-15 | 全部 | 建立 property 落地状态标注机制 (§0.6): 156 条 property 全量标注 ✅ 同名 53 / 🔁 改名 80 / ⏳ 待补 23, 并新增 `just check-contracts` lint (进 `just check` 阻塞链) 机械守卫 (✅ 须同名测试载体命中 / 🔁 全部锚点须可 grep / 每条必有标注 + 输入侧 fail-closed); ⏳ 项按风险排 P0-P2 补齐优先级 (§0.6) | #144: 走查发现 ~85/156 条 property 名零字面命中且无状态标注, 契约 Properties 列表部分沦为"愿望清单"; 其中改名落地断链占多数, 真零测试 23 条 |
| 2026-08-16 | UI-7 | 新增 UI-7 sidebar rounds 回填时序 + timeline 并发一致性 (gen): 点击会话头后 "Loading rounds…" 占位符由主动 sync 覆盖 (不依赖 3s tick); `timelineGen` 代数对账消灭跨会话脏 append (矛盾游标守卫 + 迟到 diff 丢弃 + round-id 幂等去重) | 排查 "点击 sidebar 一级菜单后 loading rounds 卡数秒": 后端实测 12ms/0.6ms 非瓶颈, 根因是前端回填依赖轮询 tick; 修复主动 sync 时暴露两类并发交错 (矛盾游标 / 迟到 diff), 一并形式化 |
| 2026-08-23 | STR-6 | 新增: 流式 reasoning_content 建模与 restore (reader 解码 / writer 写回 / StreamScan 累积 / streaming restore / 三类 block index 互斥); 跨协议处置显式登记为 FWD-3 已知损失 (Anthropic signature / Responses encrypted_content 不可合成) | #176: redact 流式路径思考期零字节, 客户端空闲看门狗超时断连 (生产 499) |
| 2026-09-23 | STR-6 | 跨协议处置修订 (用户裁决授权, §0.5 流程): Responses-egress 流式**保留** (reasoning_summary_text 事件族合成, 语义降档); Anthropic egress 与非流式路径维持丢弃 | Responses 流式落地 (PR #265) 引入的行为分叉合法化 |
| 2026-08-23 | FWD-4 | 新增"响应头超时分档"段 + property `prop_header_timeout_matches_stream_semantics`: send().await 响应头超时按请求 stream 语义分两档 (显式 stream=true → TTFT 档 60s; 其余 → 整响应档 300s) | #175: 非流式大上下文请求 (响应头等整响应生成完) 被单一 60s TTFT 量纲超时结构性误杀 (hermes cron 9 连续 504 事故) |
| 2026-08-24 | FWD-5 | 新增虚拟 provider 路由 5 条 property: per-request 解析 (`prop_route_resolution_per_request`) / 坏路由 503 (`prop_route_broken_returns_503`) / 环终止 (`prop_route_cycle_termination`) / upsert 环拒绝 (`prop_route_cycle_rejected_at_upsert`) / upstream_id 可观测 (`prop_upstream_id_observable`) | #179: 虚拟 endpoint (route_to) — 客户端固定连虚拟端点, WebUI 即席切换上游; 语义裁决 (per-request / 悬空放行 / 三层环防护) 经人工授权 |
| 2026-08-24 | FWD-1 | **语义修订**: "对 wire 的唯一合法修改是 real↔mock 替换" → 扩为两种: real↔mock 替换 + **model 字段重写 (仅当生效 provider 配置 `model_override`)**; 请求半段等式追加条件项 `.replace(model, override)`; 新增 property `prop_request_half_byte_exact_with_model_override`. 代价明示: override 生效时同协议无-secret 请求从字节直传降级为 IR 改写 (normalize 等价, 前缀缓存失效 — 用户主动选择的降级). 配套 FWD-5 新增 `prop_model_override_*` 4 条 (first-wins 解析 / egress 注入 / 无 codec 降级) | #183: 虚拟 endpoint P2 — 跨模型名切换 (切换 = target+model 二元组); 修订经人工授权 (2026-08-24, issue #183 记录裁决与 D1-D5 设计决策) |
| 2026-08-25 | FWD-5 | **多规则路由 (router rules) 契约修订**: 虚拟 provider (单 `route_to` + provider 级 `model_override`) → Router 构造 (`rules` 规则列表: pattern 通配符 / route_to / 规则级 model / priority); 规则按**请求 model** 匹配 (per-request, body 收集后解析); model 重写改 **pipeline** 语义 (改写值参与下一跳匹配, 后者覆盖前者 — 作废 first-wins 的 `prop_model_override_first_hop_wins`, 新增 `prop_model_rewrite_pipeline_feeds_next_hop` + `prop_model_rewrite_later_overrides_earlier`); 错误清单新增 NoMatch (无匹配规则 → 503); 环检查边集 = 启用规则; 新增 property: 请求 model 提取 / 通配符语义 / priority 序 + 同值列表序 tie-break / 禁用规则跳过 / no-match 503. FWD-1 措辞同步: `model_override` → 规则级 `model` 重写 (`prop_request_half_byte_exact_with_model_override` 更名 `..._with_model_rewrite`) | 虚拟 provider 多规则化: model 通配符路由 + 规则级 model 改写 (pipeline) + 删除 model_override 配置字段 |
| 2026-08-26 | UI-1 + DTO-9 | UI-1 精确化: "气泡数 == IR messages 长度" → "气泡数 == req_delta messages 长度, 空 delta 轮按 round_kind 分发" (retry → 0 气泡 + 徽章 / no_messages → preview fallback); 新增 DTO-9 round_kind 三态派生 (push 时预计算) + 6 条 property. 语义裁决 (人工授权): IR 等价的相同请求判定为重试, 重发对象是当前 leaf 时**合并保留** (延续同 session), 重发较旧轮次按 CDAG-8 fork 开新 session; retry 轮继承 parent 的 round_role + preview (工具轮重试呈 sub-dot 同型, 不捏造伪组首); 仅修展示 — 前端 fallback 曾把重试轮捏造为重复的用户消息气泡 | 用户报告: 多次发送相同请求 → timeline 出现多个重复用户消息, 不符合事实. 链路缺口 = 渲染规格的输入枚举不完备 (空 delta 轮未分类) + fallback 成 de facto 规格未审视 |
| 2026-08-27 | DTO-4 | property `prop_preview_fallback_method_path` 更名 `prop_preview_none_degrades_to_placeholder` 并改陈述: 原 "提取失败回退到 method+path" 描述的是已随 session-aware API 消亡的旧行为 (旧 RecordSummary 含 method/path, 现行 TimelineRound 不含), 实际降级链 = preview=None → 前端占位文本 (round 级 `(no preview)` / `(no content)`; session 级先试 `path` 字段). 同步修正 derive.rs 头注释/函数注释 + 根 AGENTS.md 鲁棒性段 + web/AGENTS.md 共 5 处散文残留 | 用户追问 NoMessages fallback 气泡内容时发现的文档漂移 (陈述与实现不符, 人工授权修正, PR #194 补充提交) |
| 2026-08-31 | FWD-7 | 新增: router provider 模型列表 GET 请求本地合成 (别名 ∪ 过滤后上游清单), 收纳 N1 合并过滤 (以缓存快照为 oracle) / N6 exact-only 零 fetch / 上游 fetch best-effort 永不 fail 查询 / fetch 失败退避 (30s 窗口内不重试, 窗口内查询立即 serve stale) / single-flight 并发去重 / Direct 透传回归守卫 (D6) / 别名 advertised ⇒ resolvable (D2) / DAG 零记录 (D5) 共 8 条 property | #196: open-webui 等消费方依赖 /models 发现模型, 别名不在透传列表导致 taskModel 静默回退; exact-only router 对 GET /models 直接 503 |
| 2026-09-03 | USAGE-1..6 | 新增模型用量统计 (usage-stats) 契约域: 聚合一致性 (三向相等 + 重放恢复) / 回显保真 (presence 位区分无回显与显式零, 联动 STR-2) / 成本纯函数与可复算 (models.dev 匹配规则 SSOT + 实时重算快照语义) / 缺失显式 (without_usage + coverage 口径) / 计入判据 (仅 POST 且收到上游响应; GET /models 与 send 失败不计) / SEC 边界 (model 字符串扫描 + 截断) | 模型用量统计功能 (设计 `docs/design/usage-stats.md`, 网关计量位势: wire 层回显消费, 零 tokenizer) |
| 2026-08-31 | FWD-1 | **适用范围修订 (待人工授权)**: router provider 的模型列表 GET 请求 (FWD-7 域) 本地终结, 不转发上游 — 对这类请求 FWD-1 不适用 (响应为本地合成, 可含缓存上游清单, 非实时中继); Direct provider 的 /models 仍受 FWD-1 约束 (先例: 2026-08-24 #183 的 FWD-1 修订) | #196: 模型列表发现是网关自身的元数据职责, 透传上游列表无法承载路由别名 |
| 2026-09-04 | USAGE-3 + USAGE-4 | USAGE-3 多 vendor 消歧语义澄清 (人工授权, #202): 原文"域名消歧, 仍歧义字母序"未规定同 host 多 vendor 碰撞行为, 实现为 last-wins (结果静默依赖上游 JSON 键序, 套餐 vendor 胜出 → cost 恒 0). 修订为: hint host 的 vendor 集与候选集交集非空则收缩到交集, 池内确定性偏好序 (无 `-plan` 段 > 名短 > 字母序), 结果与数据键序无关; 偏好序是启发式策略而非正确性保证. USAGE-4 新增 `zero_priced_models` 显式清单 (零价 ≠ 无价, coverage 口径不变) | #202: 套餐入口部署 est_cost_usd 恒 0 且 cost_coverage=1.0 掩盖异常; 链路缺口 = 消歧规则对碰撞场景欠规定 + 零价缺少显式观测信号 |
| 2026-09-15 | FWD-5 + FWD-3 + RED-7 | **跨协议流式接入 dispatch**: OpenAI⇄Anthropic + stream=true 从 501 改为 StreamTranslate 跨协议模式流式翻译 (redact 场景注入 restore hook, 响应侧 mock→real); FWD-5 的 `prop_cross_proto_streaming_returns_501` 作废, 收窄为 `prop_cross_proto_streaming_responses_returns_501` (Responses 任一侧仍 501 — read_response_events 未实现, 放行会翻译出空流); FWD-3 新增 `prop_cross_proto_stream_content_fidelity` (流式半段内容保真 + wire 帧顺序合法性); RED-7 适用范围扩至跨协议路径 + 新增 `prop_cross_proto_streaming_no_mock_leak_dispatch_integrated`. 配套实现: StreamTranslate 跨协议模式新增跳过 block 配对过滤 (writer 跳过 BlockStart 的 index 其 BlockStop 一并跳过, 不产生未配对 content_block_stop) + deferred message_stop (message_delta[usage] 先于 message_stop, Anthropic wire 合法顺序) | 跨协议流式翻译已实现且有 property 守卫, 但从未接入 dispatch (501 占位); dispatch 接入任务授权 (评审设计 2026-09-15) |
| 2026-09-17 | 多域 (ROB/工具+测试补齐) | **帕累托改进集中批次** (⏳ 9 条→✅): RED-1 charset/length + RED-5 确定性 + RED-6 extra + STR-3 timeout/disconnect + CDAG-7 + DTO-1 + SEC-4 set-cookie; CFG-4 补跨表失败回滚 `prop_persist_failure_rollback_under_concurrency_cross_table` (关闭 "后续工作" 注记); §0.6 清单同步 (剩 10 条: 待裁决/架构受限 3 + UI e2e 5 + 可排期 2). 配套生产修复: cross_proto 错误消息截断守 char boundary (原字节直切在多字节切点 panic, ROB-1 违例) + util 公共截断族 DRY (4 处合一); CDAG-7 `NodeView::is_orphan` 后端落地 (wire 传播留后续, 见 CDAG-7 现状注记) | 项目走查 (帕累托改进点集中实施): 走查发现 panic bug + 契约 ⏳ 清单 + 代码重复/热路径冗余 |
| 2026-09-19 | POOL-1..6 (新增, 待人工授权) | 新增套餐池 failover 契约域: POOL-1 顺序 failover (无游标列表序 + 闹钟回归列表头 + 位置对齐重建 + missing/disabled 跳过无持久标记 — 配置可用性不进状态机) / POOL-2 三通道信号判定纯函数性 (status/header/code OR + 四位置字符串码 + ROB 零 panic) / POOL-3 闹钟自愈 (Retry-After → next_flush_time → anthropic reset 优先序, clamp [cooldown, 7d], cooldown 兜底) / POOL-4 全耗尽本地 503 快速失败 (零上游请求 + SEC-2 净化) / POOL-5 检测旁路性 (不改转发响应任何字节, FWD-1 附属) / POOL-6 默认表窗口限额语义域 (付费/瞬态不进默认) + 字段级替换配置语义. 全部 property 挂现有测试 (`src/pool.rs` / `src/provider.rs` / `tests/pool_failover.rs`), 1 条 ✅ + 22 条 🔁 | Pool Provider 特性 (编码订阅套餐窗口限额轮换, spec 已与用户确认 2026-09-18); 本段为 T4 文档同步的契约起草, 按 §0.5 流程待用户登记授权 |
| 2026-09-23 | FWD-5 + RED-7 | **Responses 流式 501 解除**: Responses 流式 writer 落地 (T3) 后解除 proxy 层 501 门 (same_proto 的 redact+stream 门 + cross_proto 的 Responses 任一侧门) — 同协议 + redact 命中 + stream 走 StreamTranslate 同协议 restore 模式, 跨协议 Responses 任一侧走跨协议翻译模式 (codec 覆盖族内任意 pair 流式均翻译); FWD-5 的 `prop_cross_proto_streaming_responses_returns_501` 作废, 翻转为 `prop_cross_proto_streaming_responses_translates`; RED-7 新增 `prop_same_proto_streaming_responses_restore_no_leak` (同协议端到端). Responses 流式已知损失 (D5: hosted tools/refusal 丢弃, reasoning delta 归一, 多 content part 折叠等) 的 known-limitations 登记待 T6 | Responses 流式 SSE 完整支持方案 T4 (前置: codec 流式 reader T2 / writer T3) |
| 2026-09-23 | STR-1/STR-2 + FWD-1/FWD-3 + RED-7 (T5) | **Responses 流式纳入 property 机械验证**: 新增 `arb_responses_sse_stream_with_mock` 生成器 (reasoning summary / text / function_call args 三类 mock 载体 + 同步构造 STR-2 oracle); STR-1 新增 r→r 同协议 restore 字节级切分等价 (`resp_` id/`created_at` 归一化) + StreamScan(Responses) 切分等价 + 跨协议四组合 (r⇄o / r⇄a) 断言锚点; STR-2 新增生成器预期形式 (字面 scan≡非流式在 Responses 侧有两个建模分歧 — stop_reason 推断不对称 + reasoning 双变体, 显式登记为缺口而非放宽断言); FWD-1 流式半段 + RED-7 跨协议 restore 扩至 Responses 组合. T3 移交的两个已知漂移 (usage_present false→true / stop_reason=Other→failed) 按方案 D5 从生成器排除 (终止事件只产 response.completed; usage 只断言 output_tokens 值), 登记于 fwd_streaming_property.rs 头部供后续裁决 | Responses 流式 SSE 完整支持方案 T5 (前置: T4 proxy 解除) |
| 2026-09-23 | FWD-3 (Responses stop_reason) | **精确化演进 (免授权, §0.5 例外①)**: Responses 非流式 `read_response_status` 的 "completed" 分支从恒 EndTurn 改为按 output 推断 (有 function_call item → ToolUse, 无 → EndTurn), 与流式 reader 的 `saw_function_call` 推断对齐 — 流式/非流式粒度分叉消除, Chat tool_calls 经 Responses round-trip 精确保真; 单测 `responses_stop_reason_granularity_loss_cross_proto` 更名 `responses_stop_reason_tool_use_preserved_cross_proto` (断言从锁定降级翻转为锁定保真) | 用户裁决 (2026-09-23): 互译精确化是无需授权的演进方向, 契约锁定断言只是之前实现阶段的折衷 |
| 2026-09-23 | FWD-3 (Responses usage presence + Other 映射) | **诚实化 + 误导消除演进 (用户裁决)**: ① Responses writer (非流式 `write_response` + 流式终止事件) 对 `usage_present=false` 写 `"usage": null` 而非合成全零对象 — 上游未报用量不再被翻译成 "网关报了 0", round-trip presence 保真 (流式 round-trip 断言收紧为完全一致, Responses ingress 组合新增 `assert_responses_usage_presence_fidelity`); ② `write_status_str(Other)` 从 "failed" 改 "completed" — 未知停止原因大多是正常结束的变体, 伪装 failed 会触发客户端错误处理路径 (弹错/重试); 读侧 "failed"→Other 保持, round-trip failed→Other→completed 有损 (已知折衷: 未知不伪装成确定错误) | 用户裁决 (2026-09-23): 尊重事实是通用原则 (usage 缺失不伪造), 误导性错误信号必须消除 |
| 2026-09-23 | FWD-1 | **适用范围澄清 (用户授权, 2026-09-23)**: FWD-1 等式约束协议合法 wire; Anthropic 非法形态 `messages[].role=system` (claude code billing header 实测) 在 IR 路径被 reader 提升合并到顶层 system (与 OpenAI reader 对称), 该形态的 system 内容从 messages[] 搬移到顶层 — 字面 byte-exact 对其不成立 (位置搬移非丢失). 修复前 writer 静默丢弃该条目 (真信息丢失: 上游收不到 system 内容 + req_delta 计数与写回 body 错位致 timeline 气泡退化为 preview 截断). 原样写回替代方案会被 schema 严格上游 400 拒绝 | 用户报告 claude code `-p` 请求 timeline 只显示 48 字符 preview (2026-09-23 排查): AnthropicReader/Writer 对 messages[] 内 system 条目不对称 (reader 留在 ir.messages / writer filter 丢弃) — reader 提升为唯一既保内容又保可用性的选项 |
| 2026-09-23 | FWD-1 (修正) | **推翻同日"正规化"决策 (用户裁决, issue #269): Anthropic `messages[].role=system` 按原位保留写回** — 该形态是官方已正式支持的合法 wire (官方文档明言其为缓存友好的指令注入方式), "提升合并到顶层 system" 改变指令生效位置 + 顶层 system 增长使缓存前缀整体失效 + 消息级字段丢失, 三重损害均系错误; FWD-1 等式恢复无例外, reader/writer 位置保真, FWD-2 生成器解除 role=system 排除机械锁定; 同日登记的"适用范围澄清"行随之作废 (历史记录保留于上, 行为以本行 + FWD-1 注记为准) | issue #269 评估 (截图分析经代码与官方文档逐项核实属实): 同日 "原样写回会被 400" 的判断对当前旗舰模型已过时; 兼容边界 (Sonnet 5 等不支持该形态) 由客户端按目标上游自选形态, 网关不代改写 |
| 2026-09-23 | FWD-2 (wire-fidelity 扩展, L4/L5) | **wire fidelity 下沉到 message/tool/block 级 (#269 M1)**: `IrMessage`/`IrTool`/四个 wire 来源 `IrBlock` variant 增 `extra` 字段 (未建模字段逃生舱, 同协议透传/跨协议清空契约与顶层 extra 同型, `clear_wire_fidelity` 统一清空); Anthropic codec 收集/回写 block 级+工具级 `cache_control`、消息级 `output_config` 等; `tool_result.is_error` 改 `Option<bool>` (显式 false 不再静默省略); 顶层 `system` 字段形态元数据 `system_form` (单 block array 不折叠); dag BlockPool 内容寻址 hash 纳入 extra; redact 双轨遍历 (StringLeafOps + collect_ir_str_leaves) 同步覆盖 extra 叶子 (SEC 扫描无新盲区); FWD-2 生成器扩展 (system 形态+cache_control / tools extra / 消息级 output_config / block cache_control / is_error 显式 false / 响应侧 block extra) 机械锁定 | issue #269: Anthropic 缓存是显式 opt-in, IR 路径剥离缓存标记 = 长 agent 会话 input 成本约放大一个数量级; 仓库 C3 契约 (mock 确定性) 的缓存友好投入因此被完全抵消, 本修复是补完既有设计目标而非新特性 |
| 2026-09-23 | FWD-1 (原则显式化 + M3 否决) | **"原始形状保持"登记为同协议转发的高优先契约; 注入方案否决并移除 (用户二次裁决)**: ① 客户端发什么, 发往上游的就是什么; 两种合法修改 (mock 替换 / model 重写) 是显式列举的例外; ② **不引入任何"主动添加客户端未发送内容"的功能** — 客户端请求上游不认可就让其失败 (直连同样失败, 网关不兜底), 尽量少引入差异; ③ 同日曾实现的顶层自动缓存标记注入 (`inject_cache_control`, 合法修改"第三类"方案) 被此裁决否决, 已整体移除 (等价表述回归"两种"), changelog 留此记录供未来检索关键词: inject_cache_control / automatic caching 注入 / 顶层 cache_control | issue #269 PR #272 评审讨论: 用户先对 M3 注入与形状保持的张力提出原则性澄清, 随后裁决不引入该功能 |
| 2026-09-29 | STR-6 + FWD-3 (T7 thinking/encrypted_content passthrough) | **思考上下文容器 first-class 建模 + a⇄r envelope 搬运 — PR review 授权 (PR #293 用户 approve 即授权记录; 依据契约演进原则 §0.5 例外① "互译精确化消除信息损失", 同步改写 2026-08-23 与 2026-09-23 两次裁决的丢弃/分叉文本)**: ① `IrBlock::Reasoning{summary}` 增 `opaque` (encrypted_content), `IrBlock::ReasoningContent{text}` 增 `opaque: ThinkingOpaque` (Signature/RedactedData) — 同协议 round-trip 完整保真 (修复 a+a redact 历史 thinking 丢失 → tool-use 会话 400 的机制性根因, 与 r reasoning chain 断裂); ② 流式: `IrBlockMeta::Thinking`/`RedactedThinking{data}` + `IrDelta::SignatureDelta`/`ReasoningOpaqueDelta` (origin 区分 = verbatim 直通 vs envelope 打包的分派依据), a writer 有限累积 (`AnthropicEncodeState`, BlockStop 合成 envelope signature 且延迟 emit 保证 thinking_delta→signature_delta→stop 顺序), r writer done 族帧写回 encrypted_content; ③ 跨协议 a⇄r 经 `sg-thinking-v1:` envelope (cc-switch 模式, 打包在 writer=post-redact/restore, 解包在 reader=pre-redact/restore — RED 安全链闭合, `prop_envelope_packs_redacted_text_never_real` 守卫); o-origin 跨 a 丢弃 + WARN (o 无容器, 旧裁决保留部分), o 为目标 opaque 丢弃 + WARN, o→r 保留 (分叉消解); ④ FWD-3 损失清单 + `count_reasoning_blocks` 按 egress 能力精确化; ⑤ 生成器: thinking 族加入 `arb_anthropic_message` assistant 臂 (FWD-2 随之覆盖, signature/data 用 `[A-Z0-9]` charset 结构性排除 envelope 前缀), envelope 路径由四组 golden 单测锁定; `dropped_block_starts` 防线保留给仍未建模类型 (#282 测试以 image 为例精确化) | T7: cc-switch codec gap 审计维度 1 — thinking signature/encrypted_content 跨协议往返是盲区, 同协议 redact 也丢 (stateless tool loop 断裂); §2.2 判定: ≥2 协议 (a+r) + 语义对应 (回传载体) + 归一化 = 不合成只搬运 → first-class (roadmap 变更记录同步登记) |
| 2026-09-30 | FWD-1 + FWD-3 (T9 billing header 剥离) | **跨协议翻译剥离 Anthropic billing header — 用户授权 (2026-09-30 裁决)**: a→o / a→r 翻译路径 (proxy seam `cross_proto_forward`, 落点在 codec `strip_system_billing_header` 纯函数) 剥离 Anthropic 源请求顶层 system 首 block 的 `x-anthropic-billing-header:` 计费标记行 (含紧随空行, 剥空整块移除) — 定性为源协议计费层元数据 (对齐 extra "无跨协议映射该丢" 精神, FWD-3 管辖; 登记于 FWD-1 因 "不删客户端字节" 原则字面覆盖), 依据 cc-switch #2350 (`cch=` 轮换值击穿目标侧前缀缓存, 成本放大一个数量级). 识别边界保守: 只剥 system 首部首次出现, 后续 block / messages[] (含 role=system 条目) 的同标记文本与用户正文引用不动, 不匹配绝不动; **同协议 a→a (含 redact) 零触碰** (上游是 Anthropic 本尊原生处理自家标记, 缓存语义与直连一致). 剥离打 WARN (计数, record_id 关联); 回归守卫: `cross_protocol_strips_leading_anthropic_billing_header_{to_openai,to_responses}` + 边界三测 + 恒绿 `same_proto_redact_keeps_anthropic_billing_header_verbatim` + codec 单测两臂 | T9: cc-switch codec gap 审计维度 8 "需裁决" 项, 2026-09-30 用户裁决授权 (剥离仅跨协议翻译路径) |
| 2026-10-11 | RED-9 (新增) | **per-secret 处理策略 (strategy) 契约化 (#305 批1)**: `[[secrets.entries]]` 新增 `strategy` 字段 (serde snake_case 枚举, 默认 redact, 旧配置零改动) — redact = 现状透明替换 (RED-1..8 管辖逐字不变, 向后兼容锚); reject = 真值命中请求 → 整请求 503 + 零上游外发 + SEC-2 同型 message, 显式策略不受 on_probe_exhausted 模式影响 (与 SEC-10 降级开关族正交); protect / placeholder 值域预留 fail-fast (validate 拒绝 "not implemented yet"), 行为契约留待批2 (placeholder, 预留 RED-10) / 批3 (protect, 预留 RED-11). 3 条 property 挂 T1 测试 (端到端 `tests/integration.rs` + 单元 `src/redact.rs` ×2) | issue #305 批1 + 用户三项裁决 (protect = 全响应 placeholder / 报警挂 record + WARN / placeholder 形式 `[REDACTED:{id}]`) |
| 2026-10-11 | RED-9 (陈述收尾) | #305 完结: protect 值从 "计划中 (预留 RED-11)" 改为 **搁置** (用户未想清语义, 不做比做错好) — 值域保留 + validate fail-fast 行为不变 (错误文案 planned→shelved), 初裁语义保留在 `SecretStrategy::Protect` 变体 doc 供重启参考; 重启另立 issue 与新契约编号, 不预留编号. redact/reject/placeholder (RED-9/RED-10) 交付完毕不受影响 | 用户决策 (2026-10-11, issue #305 关闭): protect 语义未想清, 搁置 |
| 2026-10-11 | RED-10 (新增) + RED-9 (微调) | **placeholder 策略 (明示假值 + 蜜罐检测) 契约化 (#305 批2)**: `strategy = "placeholder"` — 请求侧命中替换为确定性明示假值 `[REDACTED:{secret_id}]` (`placeholder_for(id)`: 同 id 恒同值不依赖 seed / id 唯一 ⇒ placeholder 唯一 / 幂等, IR 已含上轮 echo 的 placeholder 是正常态), 响应侧**不还原** (restore 投影排除 placeholder 条目); 响应 finalize 蜜罐检测 (检测面 = 该请求配置的全部 placeholder secrets (`RedactionMap.leak_watch`), 事后扫 LLM 视角文本, `attach_finality` 单点收口 + `detect_response_leaks`) — **检测不干预转发** (透传 + 报警), best-effort 漏报面 (StreamScan overflow / parse 失败 / 无 codec 跳过), 报警数据不含真值 (`leak_alerts` 只存 secret_id, SEC-1/SEC-3 同型) + WebUI timeline 徽章; RED-9 的 validate fail-fast 名单移除 placeholder (仅剩 protect, RED-9 陈述同步微调 — 编号与锚点不动). 6 条 property 按实现实名 ✅ (3 条暂态 ⏳ 合并时已拆分对齐) | issue #305 批2 + "检测不干预转发" 裁决 (2026-10-11: 真值出现在 LLM 响应意味着泄露已发生 — 正是报警要揭示的; 客户端看到真值 = 用户立即看到证据; 流式场景字节已流出, 替换会造成流式/非流式行为不一致) |
| 2026-10-12 | UI-9 (新增) + DTO-10 (措辞) | **轮次详情弹窗契约化 (quant#305)**: timeline 每轮原 info / raw 两按钮合并为单一详情入口, 弹窗双 tab — 概览 (默认, 元数据小字段: 本地 + `?view=meta` 小响应, 禁止拉完整 record) / 完整数据 (原 raw 弹窗内容, 首次激活才懒拉, quant#308 分段虚拟化不变); "感叹号" 入口 (header `.status-err` / `.leak-badge`) 点击直达概览. 配套 wire 侧: `GET /api/records/{id}` 新增 `view=meta` 档 (bodies/headers/parsed 清空, 元数据照常, `build_forward_record` 单点构造). DTO-10 消费面措辞随合并更新 ("WebUI raw 弹窗" → "WebUI 轮次详情弹窗完整数据 tab") | 用户反馈 (lc-studio/quant#305): "传输层信息" 页名不副实 (实为轮次元数据, 非传输层) + i/raw 双入口信息架构割裂; 用户方案: 合并入口 + 概览/详情 tab + 大数据按需 |
| 2026-10-17 | RED-5 (公开格式子串豁免, category-aware shape) | **mock 结构仿真维度落地 (兑现 SecretCategory 字段的历史承诺 — 根 AGENTS.md "后续工作" category-aware 条目关闭)**: ① `SecretCategory` 迁移至 `src/mock.rs` (它是 mock 生成器的选择参数; secrets.rs re-export 维持 API, 依赖方向 secrets→mock 单向不变); ② `GenSpec` 新增 `shape` 字段 (`SecretShape`, serde default plain 兼容旧配置): privatekey+PEM (形状自证不 gate category, 归类错误免疫) → 边界行复用+等长随机 b64 行 / token+JWT (三段点分, 每段≥10 chars, 总长≥32) → 三段等长随机 b64url / apikey+公开前缀白名单 (`PUBLIC_KEY_PREFIXES` 最长命中, body≥8) → 前缀保留; 其余 (含归类错误/形状不匹配/global_mock_prefix 非空) 退化为 plain 平坦串 — **归类错误无害**; ③ **等长不变量**: 全形状 mock 总字符数 == real 总字符数 (wire 字节量无扰动); ④ **C5 公开格式子串豁免** (RED-5 精确化): PublicPrefixed 前缀与 PEM 边界行是信息量为零的公开格式串, `c5_violated` 检查前剥离 mock 公开段、随机部分照常 ≥k 窗口检查 + 重试链语义不变; ⑤ 手动配置 shape 的 validate 约束 (shape!=plain 时 prefix 必空 + jwt/pem 的 length_range 必须是与分段结构一致的单点区间); ⑥ 已知代价: GenSpec 哈希流含新字段, 升级部署后所有 mock 一次性变化 (前缀缓存失效一次, 类比 policy 变动的既有语义). property: `prop_category_shape_mock_equal_length` + shape 单元组 + RED-6 交叉 `pem_secret_structured_mock_round_trip` | 用户任务: nixos 部署把全部 sops secret 映射为 apikey 类别 (SecretCategory 字段存在但对行为零影响 — 死字段), 盘点 sops 真实类型 (password/token/privatekey 等 ~160 key) 后补齐行为缺口; 本 PR 是 sg 侧, nixos 侧 category 推导另行提交 |
| 2026-10-18 | UI-10 (新增) | **Detect 协议探测非阻塞契约化 (手动填写永远是逃生口)**: 探测是体验增强不是使用门槛 — ① 非阻塞不变量: 检测失败/无推荐/未探测时表单全字段可手动填写并保存, recommended 建议非命令, 转发不依赖探测产物 (common_uri 仅承载真实探测证据); ② 失败呈现必须肯定式引导手动填写, 不得暗示用户修改本来正确的 base_url (起因: 小米 MiMo 等 Anthropic 兼容网关无 models 端点, Detect 结构性失明 + 旧文案误导, 用户被卡死); ③ 检测覆盖渐进演进不承诺全覆盖 — 首批补救: `/anthropic` 尾段启发式推荐 (证据 > 形状推断, common_uri 恒 null); ④ 配套: endpoints 弹窗入口 URL 对 openai 族 short 镜像 effective common_uri (JS 镜像 `effectiveCommonUriOf`), 复制即用. 4 条 property: 2 前端 Playwright (非阻塞保存 + URL 镜像) + 2 后端 mockito (启发式触发 + 证据优先) | 用户裁决的设计意图 (2026-10-18): "自动检测不阻塞用户手动填写覆盖 — 仅提升体验, 不应成为阻塞点和绊脚石; 检测完善是渐进过程, 不指望百分百覆盖"; 实测证据: MiMo/Kimi/MiniMax/GLM 的 `/anthropic` 面两路 models 探测皆 404 而 `/v1/messages` 存在, GET /v1/messages 信号各家 405/401/404 混杂不可靠 (否决) |
| 2026-10-18 | SEC-11 (新增) | **SG 自有凭证自动保护 (issue #320)**: ① sg API token (动态签发 + 静态 `[[auth.api_keys]]`) 与 ② 登记的 provider key (`api_key`/`api_key_file`) 免配置纳入出站保护 — dispatch 层字节层 real→mock 替换 (等长确定性 mock, 强制 Plain shape), 与 user-secret IR 机制正交 (不参与透传/codec-less 路径判据, 对 gemini/ollama 与非 chat body 形状一致生效); sg token 生命周期 = issue/静态装载/lookup 呈现 注册, revoke 移除, disable 保留 (保护面跟随已知明文而非鉴权态); provider key per-request 从表派生 (SSOT, 无簿记); auth 关闭时命中 sg token 的 Bearer header 剥离; 响应侧不还原 (只进不出); 内存明文注册表 (磁盘仍 hash-only) 是有意放宽, 见 apikey.rs 头注 trade-off. 5 条 property: provider key 透传替换 + codec-less / sg token 创建即生效 + 生命周期 + header 剥离 / 字节层性质族 (proptest 幂等 + 地板 + 非 UTF-8) / mock 对 privacy pattern 不可见 / user-secret 精确重合让位. **复审整改 (同 PR 合入前采纳)**: M3 user-secret 优先 — overlay 值与 effective user secret 真值精确相等时排除 (IR 机制接管 redact+restore, 新 property `prop_auto_protect_user_secret_precedence`); M2 剥离判据修正 — lookup 命中 ∨ `known_plaintext` (注册表已知明文, 含 disabled, 与保护面同口径); M1 限制登记泛化为任意 JSON 转义形态 (`\uXXXX`/`\"`/`\\`); N1 创建即生效 e2e 升级为完整 body 等值断言; N2 徽章计数措辞改准确 (候选计数, 与 per-request 保护集无严格包含关系) | issue #320: "SG自己的API Token应当自动被保护. 无需用户手动配置. 并且在创建token后能立刻生效" (含两方面: sg 签发的 key + 登记的 provider key); 威胁模型 = prompt injection 诱导 agent 粘贴自身 apiKey 入对话 → 随 body 流向 LLM provider; 复审 = 编排者独立 code-review (无 blocker/major, 3 minor + 1 note 采纳) |
| 2026-10-18 | UI-11 (端点发现面板) | **#332 后端落地 — `POST /api/providers/probe-origin` 分层证据梯**: ① origin 归一化 (面尾段 anthropic/v1/v1beta/api/anthropic 剥离 + `typed_face_stripped` 回显, query/fragment 400 集中预处理); ② 判定梯 models 2xx+shape → auth (401/403) → **存在性探测** (POST 面端点固定最小 JSON body + 状态码入路由存在枚举集 (SSOT = `route_exists`: 400/401/403/405/422) + **对照路径严格 404** — wildcard/SPA 软-200 与 auth-before-router 宿主的对照消解, mimo/bigmodel curl 校准三结论固化于 `src/proxy/origin.rs` 头注: 对照必须严格 404 / 2xx-非模型 shape → absent / `/api/**` 全 401 网关存在性梯结构性无信号 → extra_faces 知识库为唯一覆盖); ③ responses 行镜像 openai 证据 + 共用注记; ④ extra_faces 词表 = Protocol 枚举名 + responses 别名 (归入 openai 族候选, 优先探测); ⑤ 实现落点新文件 `src/proxy/origin.rs` (复用 models.rs 判定件, 零逻辑复制), `probe-origin` 保留字与 `"probe"` 同型 (SSOT = `RESERVED_PROVIDER_IDS` 常量表); 13 个阻塞测试 (单元 10 + 集成 3, 含 #332 回归钉 `probe_origin_mimo_shape_regression`) | issue #332; 前端行见上条 UI-10(延伸) |
| 2026-10-18 | UI-10 (延伸) | **#332 创建 Provider 流程重设计 (origin 先行) 的前端落地**: ① 新建 Direct 零端点行起步, 主入口 = 端点发现区块 (origin 输入 + 检测 → `POST /api/providers/probe-origin` 固定 5 行协议面矩阵 + ok 行 [添加] 一键物化, protocol 锁定); ② 逐行 Detect 压缩为行内图标 (✓/✗/⚠ + title detail), recommended 自动改写 select 的旧行为移除 (协议已是用户显式决策 — 端点发现锁定/手动选择, 自动改写对抗显式选择; 后端 recommended/note 字段保留, note 并入 title), common_uri 知识链与 landed 三条件对账不动; ③ ENDPOINT_PRESETS 升级为知识库 {label, origin, faces[]} — origin 精确命中 → extra_faces 增测面 + base_url 建议按 faces 扁平展开 (标签逐字兼容旧清单); ④ 肯定式引导 (UI-10 失败呈现条款) 落点迁移: 端点发现区块常驻 hint + 图标仅提示 + "添加协议" 恒可用, `prop_detect_failure_never_blocks_manual_save` 断言同步 (非阻塞本质不变) | issue #332 用户重设计 (2026-10-18): "用户填 URL 和 Key → 检测 → 检测结果行一键添加 / 或直接添加协议手动填 URI; 二次检测图标提示但不阻塞保存"; 后端 probe-origin 由并行任务交付 (wire 契约冻结, faces 的 responses wire 名经前端 `canonicalFaceProtocol` 归一到 openai-responses) |
| 2026-10-19 | UI-10/UI-11 (融合) | **PR #344 × master #332 双实现语义级合并**: ① 全景探测收敛 SSOT = `POST /api/providers/probe-origin` (origin 归一化 + 面候选枚举 + 证据梯含存在性对照探测) — 吸收 PR 侧 per-outcome common_uri 为 face 行 `common_uri` 字段 (v1 族 base_url=origin, 其余族 origin+uri); ② `POST /api/providers/probe` 收敛 verify 单协议校验 (`protocol` 必填, 缺失 400 指向 probe-origin); ③ 原 `probe_provider_upstream`/`judge_v1_pair`/`recommend`/`merge_v1_pair`/`PROBE_NOTE_*`/`/anthropic` 尾段启发式推荐删除 (存在性梯以真实证据取代 URL 形状推断; 运行时 `heuristic_common_uri` 兜底不动), ProbeResponse 剥离 recommended/note/顶层 common_uri 字段; ④ UI 终态 = 检测台 (`.detect-stage`, PR #344 交互规格①-⑤: 检测台/快速添加/Verify/URI 输入/零行起步) 接线 probe-origin, 吸收 master `#p-discovery` 面板能力 (知识库 origin 直出建议 + extra_faces + typed_face_stripped 提示 + 5 行矩阵含 responses 镜像 + 证据分层呈现), 通用建议机制 `attachInputSuggest` 服务 base_url 行与检测台双宿主; ⑤ 测试融合: 创建流程 describe 11 用例 (含 mimo 存在性回归钉/归一化/extra_faces/已添加禁用); 另补 origin.rs 回归钉 probe_origin_ok_rows_materialize_to_verify_consistent_endpoints (三族分派 probe✓⇒verify✓), models.rs 全景 ~20 用例删除 (防御面经 verify 5 用例守卫), integration 全景 2 用例替换为 verify 3 用例. 删除项 git 考古: 融合 commit message 含 `probe_provider_upstream`/`judge_v1_pair`/`recommend`/`merge_v1_pair`/`PROBE_NOTE_ANTHROPIC_SUFFIX` 关键词 | 编排者裁决 (2026-10-19): UI 终态 = PR #344 检测台; master 侧能力吸收不丢失; API 层融合方向按 "重复最少 + 契约更完整" 判据择 probe-origin 吸收全景 (面候选枚举 ⊇ v1-pair 候选, 证据梯为超集能力, 反向吸收需搬迁 origin.rs 全套编排且丢校准语义) |
| 2026-10-19 | CFG-3 (增补) | **DELETE `/{id}/override` "重置为空态" (issue #348)**: 新端点 (secrets/providers 对称) — 撤销 static id 的 dynamic 覆盖: 删除 dynamic override (若有) + 清除 decision (若有, 含 prefer_static/disabled 残留) 回 static-only 基线; 存储层新增 `DynamicTable::reset_dynamic` (单次 persist_lock 临界区 + 单次 state.toml atomic_write 同时改写 dynamic 段与 decisions 段, 无中间态 — 与分别调 delete_dynamic + set_decision 的两写方案对比选原子); 幂等 (无可删痕迹仍 204); 非 static id → 404 (纯动态条目的清空归 DELETE `/{id}` 既有管辖, 与 decision_flow 404 同型). 既有 #156 DELETE 语义零变更 (该端点是 "删 override" 的显式入口, 不是放松 409). WebUI 配套: 编辑表单 reset 按钮 (仅 static_preferred/dynamic_override 形态显示, confirm 二次确认, hover tooltip 语义说明). property: `prop_delete_override_resets_to_static_baseline` (存储层配套 `reset_dynamic_clears_override_and_decision` / `reset_dynamic_idempotent_on_baseline`) | issue #348: "编辑动态" 只有更新/取消, 无法重置为空态 (未覆盖状态); 契约增补属新操作登记 (无既有断言改写), admin review 即授权点 |
| 2026-10-19 | UI-11 (延伸, #347) | **检测台 URL 记忆 + 存量 key 探测引用 + 术语优化 (issue #347 三点)**: ① 探测 URL per-provider localStorage 记忆 (`sg-detect-url:<id>`, UI 层辅助不进 state.toml; 写点 = 编辑态 Detect 点击 + 保存成功钩子 (create 态以生成 id 补写); 读写长度 cap 防御), 二次编辑预填优先级 记忆 > 首端点 base_url > 空; ② 两路探测 (Detect/Verify) 统一 `use_provider_key: <id>` **引用** — 服务端查 effective provider 表注入 Direct 条目 effective_api_key (api_key/api_key_file 与转发同源 — file 形态经 GET DTO 新增 `api_key_file_configured` 布尔判知 (masked 空串; 路径/内容零暴露)), key 不二次过 wire (明文永不下发, 引用是唯一通路; 修二次编辑探测 401), 优先级 显式 api_key > 引用, 未知 id/非 Direct/无 key → keyless (数据非错误), 响应永不回显 key; key 来源消歧提示 stored/keyless/null 三态; ③ 字段名 "URL" + hover 问号 tooltip ("该 URL 用于探测各具体协议端点, 并不直接请求"), 原 "端点发现 (origin 探测)"/"端点 URL" 术语废弃, i18n 键 `providers.baseUrl` → `providers.detectUrlLabel`/`detectUrlHelp`. 2 条 property (`prop_detect_url_memory_prefill` + `prop_probe_uses_provider_key_reference`): Playwright 5 用例 (鉴权墙上游黑盒断言 — 仅精确存量 key 200; 含 file 形态种子) + integration 3 用例 (mockito header matcher 断言, 含 file 形态 + DTO 布尔) | issue #347 用户反馈: ① "应该保存用户输入的探测 URL, 以便二次编辑时自动预填"; ② "二次编辑测试时应该带 key, 现在不带 key 会直接 401"; ③ "'端点发现 (origin 探测)' 字段名太绕, 直接用 'URL' + hover 问号提示 '该URL用于探测各具体协议端点, 并不直接请求'" |
| 2026-10-20 | CDAG-9 (新增) | **在途节点终态收敛 (issue #364)**: 三类路径曾让 node 永不 finalize (WebUI 永显"等待中" + latest 档 raw 永久滞留) — P1 流式 spawn task panic (JoinHandle 丢弃, tokio 吞 unwind → attach 永不执行) / P2 handler push 后 panic / P3 客户端响应头前断开 (hyper/axum 取消 handler future, 集成测试实证). 修复: ① `proxy::recorder::InflightGuard` (Drop guard): 随 `push_event_and_wire_usage` (三路径 push choke point) 创建, 流式路径 move 进 spawn task (FanoutStreamCtx) / buffered 路径 attach 后 disarm, armed Drop (panic unwind / 取消) 时幂等兜底 attach error 终态 (resp_status=0 + error, 已终态不覆盖); ② main 装 panic hook → tracing (stderr 双写保留; record 关联由 guard 承担, panic 详情由 hook 留痕); ③ (d) 超龄回收不做 — 登记 known-limitations (合法长流式在途时长无上界, 任何 TTL 都会误伤在途暂存; guard 已让"永不 finalize"的生产路径收敛, 滞留仅存 guard 双重失效理论窗口). 4 条 property: task panic / 客户端断开 / guard 三性质 / 滞留行为钉子 | issue #364 (质量链走查): "panic 与请求取消路径留下永久在途 record — 无 panic hook / spawn JoinHandle 丢弃 / 回收无年龄上限"; MRE-1/MRE-2 均按 TDD 红转绿交付 |
| 2026-10-20 | CDAG-10 (新增) | **DAG 防御守卫 (issue #366, 质量链走查产出)**: ① `find_parent` prefix 命中内容复核 (release 常开) — u64 前缀碰撞从 "静默错挂 parent → 错误 session/delta/round_kind" 变为 warn + 跳过 (按未命中处理), 与 block 层 CDAG-6 assert 防护对称但降级语义不同 (跳过即自愈无存储覆盖 → 不 panic, ROB 热路径); ② 全部 parent 回溯点 walk 限位 (步数 ≤ nodes.len()+1, 超限 = 环 ⇒ warn + 截断/降级): find_root_title (push 写临界区内 — 修复前环 = 持写锁纯自旋冻结全 DAG + 烧 CPU, 可诊断性为零) / recycle_superseded_raws / session_view usage fold / collect_req_delta_refs / walk_chain (usize::MAX 全量回溯点 clamp) / 复核 walk 自身; gc_cascade 先 remove 再递归天然环安全免限位 (注记声明). 2 条 property: 白盒碰撞注入 (跳过错挂候选选真 fork) + 白盒环构造 (六路 walk 有界返回不冻结). 编号注: CDAG-9 由在途 PR #368 占用, 本条取 CDAG-10 避让 | issue #366 "DAG 防御守卫缺位: Merkle prefix 命中零内容验证 (与 block 层 assert 不对称) + parent walk 无限位 (环 = 持写锁自旋冻结全 DAG)"; 行号复核 = 2026-10-19/20 质量链走查 + junior-coder 只读复核 |
| 2026-10-20 | CDAG-3 (精确化) + CDAG-11 (新增) | **DAG 组合不变式 proptest 补齐 (#362)**: 新增 `prop_dag_state_reconciles_after_fork_evict_sequence` — 操作域 = 累积前缀序列 + 随机 fork (重放旧前缀) + retry 全前缀重发 (split_at == len 的全量释放) + 小容量 (max_nodes 1..=4) 强制 evict, 经真实 push_messages → evict_if_needed → gc_cascade 路径 (既有 proptest 每 op 仅单条消息无 fork 输入; 组合场景此前仅 3 个固定 #[test], 其一绕过 evict_if_needed 走手动 gc_cascade); 末态断言: (i) child_count == 存活 child 数 + (ii) session leaf 恒为链 tip + parent 连通 + (iii) BlockPool 池键集合 == 存活引用集合的双向对账 (逐键逐数精确相等 — 补既有单向 refcount>0 property 的泄漏方向恒绿盲区, 收纳为 CDAG-3 精确化条目). CDAG-11 (下一可用编号; 9/10 为在途 PR #368/#370 占用) 收纳结构对账. 50000 case 冲击零失败 — 末态不变式当前实现全部成立, 纯覆盖补齐非行为修复 | issue #362: 质量链走查发现组合不变式缺任意序列 proptest + "池键集合 == 存活引用集合" 对账断言全仓不存在 |
| 2026-10-20 | UI-12 (新增) | **会话搜索 — 服务端扫描 + Block 级 memoize (issue #317)**: `GET /api/search?q=<text>` 服务端遍历 DAG `req_delta` 文本叶子做大小写不敏感子串匹配, 返回 (session, node) 命中 + snippet. 性能三层设计 (issue 显式红线 "不能因此引入性能问题"): ① BlockPool 内容寻址 × `BlockPool.search_cache` (BlockHash→lowercase 叶子, 惰性填充, release 同步清除) 双层去重 — 稳态每唯一 block 只付一次 lowercase, 前缀复用免扫; ② 结果 cap 200 (`truncated=true` 即停); ③ 扫描预算 50ms deadline (逐 block 检查, 超时部分结果 + truncated — 同时是 DagInner 读锁持锁上界, 不拖垮转发/sync). 匹配语义: 落在单个文本叶子内 (跨叶子/跨 block 不拼接); 搜索范围 = 仅请求侧 req_delta (不含 response/system; Image 不参与). 三决策点默认取值 (PR 显著标注待用户 review): 范围仅 req_delta / 跳转+高亮 / 大小写不敏感子串. 暂不做倒排索引. 11 条 property: 后端 9 (proptest 2 + cap/预算/fork 归属/缓存生命周期/并发冒烟/e2e integration) + Playwright 2 | issue #317: "Webui中, 通过文本搜索会话, 但是需要保证性能, 不能因此引入性能问题."; 方案 = issue 评论编排草案的推荐项 (服务端扫描 + Block 级 memoize), 三决策点按草案默认取值, 人工 review 拍板留 PR |
| 2026-10-20 | STR-6 + FWD-3 + FWD-1 (T7 o-origin 扩展) | **o→a 思考正文经 sg-envelope 搬运 (issue #2 用户裁决, 取代 T7 初裁的 o-origin 丢弃)**: o-origin `ReasoningContent{text, None}` 跨到 Anthropic 时不再丢弃 + WARN — a writer 把思考正文写进 thinking block (`thinking` 字段原位展示, Claude Code 可见思考过程), signature = rc 形态 envelope (`pack_reasoning_content(text, None)`); 回传方向 a reader 见 sg- 前缀解包还原 `rc{text, None}`, o egress 原生恢复 `reasoning_content` — stateless loop 闭合。落地三点: ① 非流式 `write_block` None 臂 emit thinking block (空 text 零信息块静默丢弃 — 与 unpack 退化规则对称, 防 rc{"", opaque:env} 怪形态); ② 流式 BlockStart{ReasoningContent} 注册 `AnthropicThinkingAccum{rc_origin}` + 产 start 帧 (配对过滤自动失效, 次生损失④ index 空洞随之消除), BlockStop 合成 envelope signature_delta (空 text 跳过); ③ `count_reasoning_blocks` Anthropic 臂 → 0 (无损失)。已知损失清单: ① (o-origin 跨 a 丢弃) 与 ④ (index 空洞) 消除; ⑥ (退化 signature-less thinking 注入 envelope) 扩展至非流式路径。FWD-1 envelope 例外注记① 的工件范围扩至 o→a (载荷 = 客户端已发送思考文本的重编码, 搬运不合成, 安全链不变 — 打包 writer=post-redact/restore, 解包 reader=pre-redact/restore)。测试: o→a→o 请求 loop golden + o→a 响应 golden + 流式生命周期单测 + e2e 流式 (index 无空洞 + envelope 解包) + a→a 同协议 envelope rc round-trip normalize 相等 + o→a 无 lossy WARN 守卫; 既有锁定丢弃行为的测试翻转 (translate 配对测 / synth 生命周期测 / openai.rs 跨协议处置测 / WARN 两测迁移到仍损失的 a→o 方向) | GitHub issue #2 + 2026-10-20 用户裁决: "Claude Code → /a/ ingress → OpenAI 兼容上游 reasoning_content" 场景下补齐思考内容搬运, 让 Claude Code 能显示思考过程 |
| 2026-10-20 | RED-7 (范围扩展) | **流式 restore 覆盖面扩展至 `BlockStart{ToolUse}` 的 id/name** (与非流式 `restore_ir_response` 的 StringLeafOps 叶子扫描面对齐): id/name 在单个事件内完整到达 (SSE 帧先整帧重组才 parse), 经 hook `restore_inline` 就地还原 (与非流式同一 matcher, 零新增匹配策略); 实现落点在 `translate_event` 的跨协议跳过过滤探测**之前** (任何 writer 调用之前) — Responses writer 的 encode state 首次注册即锁定 accum.call_id/name (幂等契约 = 不覆盖), 放探测后会让探测注册 mock → done 族帧 (`output_item.done` / `response.completed` output 重建) 从 accum 合成 mock (增量帧 real / done 帧 mock 分叉 + 泄漏). 生成器 (openai/anthropic/responses) 把 mock 嵌入 tool id/name, tool_use id/name 维度进同协议 (`assert_streaming_restore_fidelity`) 与跨协议 (`assert_cross_proto_content_fidelity_with` 经 expect 映射, 纯翻译版恒等不变) 保真断言; known-limitations "流式 restore 的 ToolUse id/name 范围缺口" 条目随之关闭 (修复前既有缺口, OpenAI/Anthropic 流式同受影响, Responses 流式落地 T4 扩大暴露面) | known-limitations.md redact 节登记的既有缺口: 流式/非流式行为分叉 (非流式经叶子扫描 id/name 均还原); 单点修复 + property 生成器扩展, 无既有契约断言改写 (新增 property 行 `prop_streaming_restore_tool_use_id_name`) |
| 2026-10-20 | CDAG-7 (wire 传播完成) | **is_orphan 打通 JSON 端点 + WebUI 徽章 (既有契约陈述的完成, 非改契约)**: ① 判定提取单点 `DagInner::is_orphan_node` (view / timeline 两侧派生共用, 防两处 3-atom 表达式漂移); ② `ForwardRecord.is_orphan` (`GET /api/records/{id}`, `#[serde(default)]` 兼容旧 JSON — 沿 model/upstream_id 先例) + `TimelineRound.is_orphan` (timeline / sync) 携带; RoundBrief 有意不加 (徽章仅 timeline 消费); ③ WebUI: 轮次 header 孤儿徽章 (`[data-hdr="orphan"]` 占位 + `updateOrphanBadges` 对账, leak 徽章同型 — keyed reconciliation 复用节点不重绘 header) + 轮次详情概览 muted 横幅 (双源 meta record ∨ timeline round) + 徽章可点击进详情 ("感叹号" 入口族); ④ i18n 双语 `timeline.orphanBadge`/`orphanTip`/`info.orphanBanner`. property: `prop_timeline_round_carries_orphan_flag` (白盒 gc_cascade, 🔁 落 `src/dag/mod.rs`); 测试: record serde default 契约扩锚 + meta 透传单测 + integration 正常轮 wire 断言 + Playwright 拦截注入 (孤儿态公共不可达, UI 渲染契约与淘汰机制解耦) | CDAG-7 现状注记的 "wire 传播尚未接通…留后续" 后续项; "WebUI 据此降级展示" 本就是契约陈述组成部分 |
| 2026-10-20 | UI-12 (增补) + SEC-1 | **搜索出站脱敏 (集成验证 blocker 修复, PR #381)**: 集成分支 #373 的 SEC-1 穷举泄漏扫描抓到 `/api/search` snippet 直出 BlockPool real 侧明文 (命中 `["/api/search?q=a leaked sec1"]`) — 根因: BlockPool 持 redact 前真实内容 (view.rs 内存明文存量面红线), 既有 web 端点 (timeline/sync/records) 都在 DTO 层 derive RedactionMap 并 apply 后出站, /api/search 漏了该步. 修复 (编排层裁决: 匹配可 real 侧, 响应必须 apply): hit 构造处 (dag/search.rs DTO 边界, 与 build_timeline_round→derive.rs 同层先例) 用 node.event per-request 快照 (`redactions × policy.secrets`) 经既有 `rebuild_real_to_mock_pairs` 重建映射 + 新增 `apply_real_to_mock_str` 字符串变体 (共享 `replace_in_place` 同一原语, 零另写替换逻辑) apply 到 snippet/preview; 漂移 (None) SEC-10 降级: snippet 抑制 + preview 摘除 (同 timeline delta 先例); 响应无 q 回显; 已知语义: 搜 mock 字节不命中 (匹配锚定 real). property: `prop_search_no_real_secret_in_response` (integration 红转绿 + 单元 ×2) | 集成验证报告: SEC-1 违约 blocker; 修复方向 = 编排层裁决 ("匹配可以在 real 侧, 但响应必须 apply redact"); 层选择依据 = 既有 timeline delta 的 apply 落点 (derive 层被 dag/timeline 调用), web 层拿不到 node 事件快照 |
| 2026-10-21 | FWD-2 (精确化, #388) | **Anthropic 响应 stop_reason 未建模官方值保真 + 生成器 thinking 块轴**: ① `IrStopReason` 增显式变体 `PauseTurn` / `ContextWindowExceeded` — `read_stop_reason` 显式映射 (`pause_turn` / `model_context_window_exceeded`), 同协议 writer verbatim 回写 (非流式 `write_response` + 流式 `message_delta`, redact 重序列化路径不再改写 "end_turn"; `pause_turn` 是 server-tool agentic loop 常规返回, agent harness 靠它决定 append-and-resume); 跨协议投影与 Other 一致 (o→"stop" / r→"completed") — 不引入新跨协议语义, 属 §0.5 例外① 互译精确化; ② 选型: 未采用 `Other(String)` verbatim 携带 — writer 无法区分 token 源协议, 跨协议 verbatim 会泄漏 foreign token (破坏枚举 "无 String payload 防泄漏" 不变量), 且响应侧无 `clear_wire_fidelity` 对称 seam; 未来新增官方 token 仍走 Other 改写 (残余登记 known-limitations "L8 残余面"); ③ `stop_reason: null` 防御形态维持现状 (保真需 IrResponse 形态元数据 + ResponseData/RespFinality/derive 链路携带 + consistency 守卫联动 — 真实响应恒非 null 不值该改动; 流式 message_start 的 null 由流式 writer 恒写 Value::Null 已保真, 单测守卫); ④ FWD-2 生成器两轴: `arb_anthropic_stop_reason` 补两官方值 + `arb_anthropic_response_block` 纳入 thinking 族 (复用 `arb_anthropic_thinking_block`, T7 保真随 `anthropic_response_preserves_wire_semantics` 常驻守卫, 3000 case 冲击通过) | issue #388: known-limitations "L8 残余面" review 发现 stop_reason 未建模值被静默改写是 FWD-1 "real↔mock 之外唯一合法修改" 的既有违反面, agent harness 场景影响真实 |
| 2026-10-21 | RED-8 + SEC-10 (观测面精化) | **mock-not-restored WARN 实存 gate (#395 降噪)**: `warn_mock_not_restored` 增加第二层判据 `RedactionMap::contains_any_restorable_mock(body)` (双形态匹配: raw + JSON 转义, dag search SEC-1 扫描同款考量) — 降级体实存 mock 才 WARN ("client will see mock values" 的字面真值), 零命中降 debug (`no mock present in degraded body; nothing escaped`). **数据流零变更** (withhold/restore 决策与出站字节不变), 纯可观测性精化; SEC-10 property 陈述同步 + 🔁 落地测试追加 `stream_non_sse_error_body_without_mock_skips_mock_not_restored_warn` (既有 body-含-mock 测试原样绿 — 隐式前提显式化). 单测 `contains_mock_raw_and_escaped_and_miss_forms` | 部署实例实测: GLM Coding Plan 429 限流族 (1305 等) 对 stream=true 回 error envelope (无 choices, 不回显请求内容, 无 content-type), 触发 mock-not-restored WARN 165 次/半日 (晚高峰密集) 全为虚警 — 错误体不含 mock, "client will see mock values" 字面为假; 调研佐证 (智谱错误码表 + 社区反馈 + OpenAI SDK 错误路径源码) 见 PR 描述 |
| 2026-10-21 | FWD-1 + FWD-7 + POOL-1..6 (授权闭环) | 三笔"待人工授权"挂账批量授权, 摘除标记: ① FWD-1 router /models 本地终结豁口 (窄范围: 仅 router provider 模型列表 GET, Direct 透传 D6 守卫不变); ② FWD-7 (N3/N4) common_uri 候选序懒回退 (仅网关自建 fetch 请求, 转发零触碰); ③ POOL-1..6 整域转正 — 契约 SSOT 从 `src/pool.rs` 头部翻转到本档 (头注降为模块级细化). **行为零变更** (三笔均已上线数周, property 全挂既有测试); 授权含义 = 此后任一笔的语义演进须重新走 §0.5 人工授权 | issue #361: 用户逐项过目意图层自评后裁决"全部同意" (自评结论: 三笔均长在网关自有功能面 — router 元数据 / 网关自建请求 / 套餐池特性, 不触碰"转发透明性"核心; POOL 的 README 用户承诺与契约草稿错位随本授权闭合) |
| 2026-10-21 | RED-9 (增补) + RED-4 / SEC-10 / SEC-1 (触发面收窄) | **配置期弱配置拒绝 (#383 方案 D)**: `SecretEntry::validate_and_resolve` choke point 对 redact 策略新增两道 fail-fast 拒绝 — ① 手动 gen_spec 候选空间 < 2^20 (`MIN_CANDIDATE_SPACE_WARN`, 自 lint WARN 升级; Auto 路径 widen 兜底恒达标, 命中的必是手动配置); ② real < 4 chars (等长约束下空间物理不可达, 上界 65³ ≈ 27 万; 引导 reject/placeholder — 两策略不做 mock 生成, 不受 gate 约束). Err message 只含 id/数字/建议 (SEC 红线). Auto widen 兜底与 `on_probe_exhausted` 开关语义不变; RED-4 耗尽触发面残余 = 仅空间达标但对抗构造的 IR, SEC-10 fail_open 的 record 真值回显与 SEC-1 的冲突面随之收敛至 ≈ 0 — 裁决维持不登记 SEC-1 例外 (方案 C 随 D 成立而无必要). 新增 2 条 property (`prop_validated_manual_gen_spec_meets_candidate_space_floor` / `prop_short_real_redact_rejected_other_strategies_pass`) + 既有测试 `validate_and_resolve_leaves_weak_spec_lintable` 语义翻转为 `validate_and_resolve_rejects_weak_manual_gen_spec` | issue #383 用户裁决 (2026-10-21 23:11): "采纳方案D, 配置期拒绝, 对于过短的 secret, 引导用户选择其他方案" — fail_open 时被跳过 secret 的 record 含真值回显 WebUI 与 SEC-1 冲突, 从配置期源头消灭触发面优于登记契约例外 |
| 2026-10-23 | PRIV-1..5 + SEC-12 + SEC-3 扩充 + SEC-1 注记 + CFG-8 + UI-5 (#361 收编批) | 第 1-5 项实施: ① 增设 PRIV 域 §13 (五条红线, 原文 `src/privacy.rs` 头部正文化, 红线①挂既有 e2e); ② 幽灵编号收编 — SEC-AUTH-1/2/3 → **SEC-12** (a/b/c 子句, OIDC 登录链), SEC-C4/C4a/C4b → **SEC-3** (URL/日志脱敏族并入, 新增 `prop_safe_url_log_strips_sensitive_components`), 15 处代码注释改指; ③ SEC-1 两处边界注记 (privacy alerts 例外正文化 — 先例 PR #303; fail_open 边界按 #383 方案 D 裁决**不登记**、加指针); ④ **CFG-8** privacy_scan_groups (镜像 CFG-7: RMW + 位掩码 + PUT 语义); ⑤ UI-5 措辞外部化 (实现禁令 → 可观察断言, 量测保留). **行为零变更** (全为文档/注释级, 新增 11 条 property 全部🔁挂既有测试) | issue #361 lc90 "确认实施" (2026-10-23) |
| 2026-10-26 | FWD-2 (精确化, #402) | **Anthropic 响应 usage 未建模子字段 + 响应顶层未建模字段 extra 捕获回写** (known-limitations "L8 残余面" 条目② 的修复): ① `IrUsage.extra` (usage 内 `cache_creation` TTL 分解 / `server_tool_use` / `service_tier` / `speed` / `output_tokens_details` / `inference_geo` / 未来 key) + `IrResponse.extra` (顶层 `container`/`diagnostics`/`stop_details`/未来 key, null verbatim) — 仅 a reader 收集 / 仅 a writer 回写 (已建模四元组与顶层字段保持 typed, 防双源冲突); 非流式与流式共用 read_usage/write_usage (message_start/delta 自动覆盖, a→a redact 流式 restore 同保真); ② 响应侧清空 seam = `IrResponse::clear_wire_fidelity` (非流式 cross_proto, record 先按 LLM 视角捕获再清) + StreamTranslate 跨协议模式剥 usage.extra (same-proto restore 模式保留 — gate 在 cross_proto); ③ redact restore 扫描面 (StringLeafOps for IrResponse) 扩至两处 extra 嵌套叶子; ④ B1 派生链 threading: `ResponseData.resp_extra` → `derive::response_parsed_from_parts` 回填 (consistency 守卫 VIEW-2 比对必要字段), usage 随 `Option<IrUsage>` 整体自动通过; ⑤ 生成器两轴 (`arb_anthropic_usage_extra` / `arb_anthropic_response_extra`, key 固定命名防与 known 键碰撞) 进 `anthropic_response_preserves_wire_semantics` 守卫面 (无新增 prop_ 行 — 覆盖度即契约边界原则). 残余边界 (登记 known-limitations): 流式响应顶层 extra 不进 IR (SSE 事件无原文容器); 跨协议显式丢弃 (与请求侧 extra 同型) | issue #402 |
| 2026-10-28 | RED-9 (增补) + RED-5 (豁免段扩展) | **monitor 策略 + email/phone/username 仿真形状 (#410 Wave 2)**: ① RED-9 值域加 `monitor` — 真值命中 → 原样放行 (IR 零改写, 对 wire 零修改 — FWD-1 最干净形态) + 位置分类计入审计通道 (`RedactionMap.monitor_hits`, id-keyed 无真值) 经 `derive_redact_hits` 进 usage redacts (mock 字段 = "(passthrough)"), 不进 record.redactions 替换投影; 显式授权语义 — 真值对上游可见是策略本身而非降级 (SEC-10 / on_probe_exhausted 不适用), #383 两道配置期 gate 豁免 (同 reject/placeholder); 遮蔽边界与 reject 同型登记; 新增 7 条 property (5 单元 + 2 端到端, 见 RED-9 Properties). ② RED-5 公开格式子串豁免段加 Email 的 `@domain` 白名单域名段 (`EMAIL_DOMAINS`) — 手动配置 domain 必须 ∈ 白名单 (validate 强制, 同 PublicPrefixed 白名单约束, 防 "固定段夹带真值并整段豁免" 绕过面); Phone 分隔符与 Username 名字池无需豁免 (分隔符单字符 < k / 名字池是公开常量非 real 派生); `prop_category_shape_mock_equal_length` 描述扩展 (category 值域 9 × kind 定向构造 7) + shape 单元组补列 T1 测试 | issue #410: monitor 适合 "agent 需要真值干活 + 用户要可观测" 的场景 (如 email); 拟真形状提升归类 email/phone/username secret 的 mock 仿真度 (空间 gate 不足退化 plain, 等长与 C5 不变) |
