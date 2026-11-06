# secret-guard 配置参考 (用户向)

> **读者**: 使用 / 部署 secret-guard 的最终用户. 回答 "这个字段怎么配 / 默认值是什么 / 配错了会怎样".
> 开发者向的实现契约 (合并算法 / 持久化机制 / 泛型基础设施) 见 `src/config/mod.rs` 头部与根目录 `AGENTS.md`.

secret-guard 通过一个 TOML 文件启动 (默认 `secret-guard.toml`, 可用 `--config` 改路径),
另有一个程序自动写回的状态文件 (`secret-guard.state.toml`, WebUI 编辑结果). 两者分工:

| 文件 | 角色 | 谁写 |
|---|---|---|
| `secret-guard.toml` | 声明式配置 (本文档的主角), 进程内只读, 改动需重启 | 用户手写 |
| `secret-guard.state.toml` | WebUI 编辑结果 + 对声明式条目的覆盖决策, 删除即重置 | 程序自动 |

> ⚠️ `secret-guard.state.toml` 含**明文**敏感数据 (WebUI 创建的 secret、显式写入的 api_key),
> 务必加入 `.gitignore`.

### `secret-guard.state.toml` 布局速查 (手编排障用)

状态文件由程序自动写回, 一般不需要手编; 但排障时 (如条目从 WebUI 消失) 可按此速查
各 section 的职责. **decision 独立成表**是设计而非冗余 — 它是对 `secret-guard.toml`
里 static 条目的"态度", 而条目本身住在一个程序不可写的文件里:

```toml
providers = []            # WebUI fork 出的 dynamic override / dynamic-only 条目 (条目内容层)
secrets = []
api_keys = []             # WebUI 签发的 API key (存 hash)
api_keys_disabled = []    # static API key 被禁用的 label 集合 (态度层, 一维)
audit_capture = "latest"   # 详细日志三态 "off"|"latest"|"full" (WebUI「详细日志」下拉写入, 兼容旧 bool 与旧 "errors"→latest)
privacy_scan_groups = {}  # 隐私扫描 pattern 组开关 (只存关掉的组; 空/缺省 = 全组启用, 空 map 不落盘)

[decisions.providers]     # 对 static provider id 的三态决策 (态度层):
"openai-main" = "disabled"   # default (不入表) | prefer_static | disabled

[decisions.secrets]       # 对 static secret id 的三态决策, 同上
```

- `audit_capture` (顶层三态, 默认 `"latest"`): 详细日志档位 — WebUI header 工具栏
  「详细日志」下拉即时切换 (`PUT /api/settings`), 重启保持. off 时新请求
  不保留 req/resp body 明文 (极致省内存, 会话 timeline 视图不受影响); latest
  (默认) 时每个会话仅保留**头部最新一次**请求的完整 body — 会话有新请求落地后
  旧请求的 raw 回收 (出错请求必为会话头部而自然保留, 出故障时至少有最新一次
  请求可查 — 排障推荐档, quant#307; 从 full 切到 latest 后, 存量历史 raw 随
  各会话下一次前进逐步出清); full 时全量保留. 旧版 state.toml 的 bool
  形态 (`true`/`false`) 无损迁移为 full/off, 旧 `errors` 档显式迁移为 latest
  (语义被 latest 包含); 无此字段视为 latest.
- `privacy_scan_groups` (顶层 map, 缺省空): 隐私扫描 pattern 组开关 (`cloud` / `ai` /
  `vcs` / `chat` / `crypto`, SSOT = `src/privacy.rs::PatternGroup`) — 组名 → 是否启用.
  **只存关掉的组** (`false` 条目); 空/缺省 = 全组启用 (缺省态与未写该字段的旧
  state.toml 同形, 空 map 不落盘). 未知名条目加载时忽略 (state.toml 永远可丢弃
  重置); WebUI 写侧 (`PUT /api/privacy-scan/settings`) 全量替换, 未知名返回 400.
  仅在 `[privacy_scan] mode = "batch"` 时生效 (组开关只收窄扫描面, 不能越过
  static 档位关闭扫描).
- 条目**内容**与对条目的**态度**分离存储: disabled 的 static 条目不在上面的
  `providers = []` 数组里 (那里只有 dynamic 层), 它的禁用状态只记录在 `[decisions]` 表.
- decision=disabled 的条目在 WebUI 的 Secrets / Providers 页以**灰色删除线行**显示,
  用行内 decision 下拉可切回 (`default` / `prefer_static`) 恢复.
- 从 `secret-guard.toml` 删除某 id 后, state 里残留的对应 decision 会在**下次启动时
  自动清除** (日志可见 `pruned dangling decision` WARN) — 同 id 日后重新加入不会被
  旧状态静默禁用.
- 整个文件删除即重置: secret-guard 回到 `secret-guard.toml` 声明的纯净状态.

配置文件可以只写需要的部分 — 所有 section 都可缺省, 缺省条目为空、数值取下表默认值.

## 最小可用示例

```toml
[[providers]]
id = "openai-main"
kind = "direct"
api_key = "sk-your-upstream-key"        # 凭证是条目级字段, 必须写在 [[providers.endpoints]] 之前 (见下文)
[[providers.endpoints]]
protocol = "openai"
base_url = "https://api.openai.com"

[[secrets.entries]]
id = "my-github-token"
value = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
```

> **注意嵌套层级**: provider 是平铺的 `[[providers]]`, 而 secret 必须嵌套在
> `[[secrets.entries]]` 下 (两套写法不一致是历史设计), 误写 `[[secrets]]` 会导致启动
> 失败, 报错与提示见文末"常见配置错误"表.

## `[server]` — 监听与转发 (改动需重启)

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `host` | string | `"127.0.0.1"` | 监听地址. 默认只监听本机回环, 防止意外暴露到局域网. |
| `port` | u16 | `8787` | 监听端口. 也可用 `--port` / 环境变量 `SG_PORT` 覆盖. |
| `records_capacity` | usize | `1024` | 内存中保留的转发记录条数上限 (超出按 FIFO 淘汰). |
| `upstream_connect_timeout_secs` | u64 | `15` | 连上游的 TCP+TLS 握手超时 (秒). `0` = 不限时. 建连是唯一有明确完成信号、量纲自信的阶段, 保持设紧. |
| `upstream_response_header_timeout_secs` | u64 | `3600` | 等上游响应头到达的超时 (秒), **流式请求档**: 只对显式 `stream: true` 的请求生效. **防挂兜底, 不是 TTFT 上界** — 深度思考 / 大上下文 prefill / relay 伪流式下首响应可远超旧默认 60s, 误杀代价 = 3 倍账单 (上游已付 + 零产出 + 重试重付). 连接真死 (分区 / NAT 黑洞) 由 TCP keepalive 亚分钟级判死 → 502, 不依赖本值. 超时返回 504. `0` = 不限时. |
| `upstream_nonstream_response_header_timeout_secs` | u64 | `3600` | 等上游响应头到达的超时 (秒), **非流式请求档**: 对其余所有请求生效 (缺 `stream` 字段也算非流式). 非流式响应头要等**整个响应生成完**才返回 (prefill + 深度思考 + 全部生成), 与流式档同为防挂兜底量纲 (300s 时代在思考时间增长下误杀窗口重新打开). 超时返回 504. `0` = 不限时. |
| `upstream_stream_idle_timeout_secs` | u64 | `3600` | 流式响应两个 chunk 之间的最大空闲 (秒), **防挂兜底**: 思考期静默 / relay 攒批是合法的慢, "连接活着但无数据" 不构成 hang 证据; 真死连接由 TCP keepalive 判死. `0` = 不限时. |
| `allowed_domains` | string[] | `[]` | SEC-7 Host guard 信任域名, **反代 + 域名部署形态用**. 经反向代理以域名 (如 `sg.example.com`) 暴露 secret-guard 时, 反代保留原始 Host (`proxy_set_header Host $host`) 并在此声明该域名 — 命中按名字精确匹配 (大小写不敏感) 且**端口宽松** (反代转发的 Host 形态不可穷举). 未声明的域名形式 Host 一律 403 (防 DNS rebinding: 攻击者的域名进不了这份你手写的名单). 含 `:` 的形态 (host:port / 裸 IPv6)、IP 字面量、`localhost`、空串条目无意义, 启动时 WARN 跳过. 示例: `allowed_domains = ["sg.example.com"]` |

## `[redact]` — 脱敏行为 (改动需重启)

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `global_mock_prefix` | string | `""` | 所有 Auto 模式 mock 的统一前缀 (如 `"sgm_"`), 便于在日志 / WebUI 中一眼认出 mock. 设定后, secret 真值不允许包含该前缀. |
| `on_probe_exhausted` | `"fail_open"` \| `"fail_closed"` | `"fail_closed"` | mock 候选探测耗尽时 (极罕见, 需对抗性构造; 弱配置已被配置期校验 fail-fast 拒绝, #383) 的策略: `fail_closed` (默认, 降级偏安全) 拒绝转发整个请求 (503), 宁可失败也不泄露; `fail_open` 跳过该 secret 照常转发 (显式 opt-in, 历史行为). |
| `on_unsupported_protocol` | `"fail_open"` \| `"fail_closed"` | `"fail_closed"` | codec 不覆盖的协议 (目前 gemini / ollama) 上配置了 secrets 时的策略: `fail_closed` (默认, 降级偏安全) 拒绝转发整个请求 (503), 停损防泄露 (message 只含协议名 + provider id, 不含 secret); `fail_open` (显式 opt-in, 历史行为) WARN + 放行透传 — secret 会**原样出站**. 只管 secret 安全性: 仅 model 重写降级 (无 secret) 时两模式都维持 WARN 透传. |
| `on_fallback_restore` | `"withhold"` \| `"restore"` | `"withhold"` | codec 无法 parse 上游响应的 fallback 路径上 (body 仍是合法 JSON), 是否把 Mock 还原为 real 发给客户端: `withhold` (默认, 降级偏安全) 保留 Mock 透传 — 失败/降级响应体是最高概率被客户端日志系统 / 错误追踪采集的内容, 把 real 还原进去等于精准投放泄露, 而 Mock 按设计可安全暴露; `restore` (显式 opt-in) 还原 mock → real (本地工具直接可用真 secret, 但 real 可能随客户端日志扩散). 非 JSON body 的 fallback 分支不受此开关影响 (restore 本就无意义, 恒透传 + WARN). |
| `redacted_headers` | string[] | `[]` | 追加进 WebUI record header 脱敏名单的 header 名 (SEC-4). 用于自定义 auth header (如 `x-my-service-key`) — 不在硬编码黑名单内时若不配置, 其值会原样记录到 WebUI record. 条目启动时归一化 (trim + 小写, 空串跳过) 后按小写 header 名**精确匹配** (非子串匹配: 配 `x-my-key` 不波及 `x-my-key-v2`), 与硬编码黑名单并集生效. 默认空 = 行为不变. 示例: `redacted_headers = ["x-my-service-key"]` |

## `[usage]` — 模型用量统计 (改动需重启)

token 用量数据 100% 来自上游响应回显的 `usage` 字段 (零本地估算); 成本按
[models.dev](https://models.dev) 价目表估算 (恒为估算, 无价模型显示 "—").
明细持久化在 state.toml 同目录的 `usage.sqlite3` (SQLite 固定名, usage_events 表每请求一行 + redact_events 审计表; 旧 `<stem>.usage.jsonl` 与 `<stem>.usage.sqlite3` 不迁移, 留在原地可手动删除/改名).

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `enabled` | bool | `true` | 总开关; `false` = 不采集不落盘 (零开销). |
| `retention_days` | u32 | `90` | 明细保留天数; `0` = 永久. 启动时清理过期行. |
| `pricing_url` | string | models.dev api.json | 定价数据源, 可指向自托管镜像. |
| `pricing_refresh_secs` | u64 | `86400` | 定价表刷新间隔 (秒). |
| `pricing_override` | model → price 表 | 空 | 自定义模型定价 (优先于 models.dev), 见下例. |

定价覆盖示例 ($ / 1M tokens; `cache_read` / `cache_write` 可省略 — 回退到
`input` 价 / 1.25×`input`):

```toml
[usage.pricing_override."my-relay/gpt-fork"]
input = 0.5
output = 2.0
```

已知限制: OpenAI 流式请求仅在客户端设置 `stream_options.include_usage = true`
时上游才回显 usage — 此类请求在 Usage 页只计请求数, 无 token 统计 (页面有提示).

## `[privacy_scan]` — 隐私旁路扫描 (改动需重启)

纯模式化 PII 正则旁路扫描器 (#257 S0.5 切片): 对请求体做固定 pattern 集
(常见 token 形状: AWS / GitHub / GitLab / Slack / OpenAI / Anthropic / Google
key / JWT / PEM 私钥头 / AWS secret label 组合形态) 的旁路扫描, 在 WebUI
Secrets tab 的「疑似未登记 / Unregistered candidates」面板产出告警, 引导
用户经预填表单**人工确认登记**。仅标注, 永不拦截/改写转发字节; 告警永不
自动登记 (登记必须经人回路提交)。

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `mode` | `"off"` \| `"batch"` | `"off"` | `off` = 不扫描 (热路径零开销); `batch` = 后台 task 批量扫描 (有界队列, 满则丢弃告警捕获, 不影响转发). `realtime` 属 Laya S2 档位, 未实现 — 写入会启动 fail-fast. |

排除规则: 命中值等于任何**已登记** secret 真值时不告警 (告警语义 = 「未被
登记管理的 token 形状」); 登记后对应告警行立即从面板消失, 删除该 secret 后
自然重现。告警为内存态 (cap 256, 重启清空), 不落盘。Gemini/Ollama 字节透传
族无 codec IR, 不扫描 (known-limitations 登记)。

```toml
[privacy_scan]
mode = "batch"
```

## `[[providers]]` — 上游 LLM 端点 (平铺数组)

每个 provider 是**三种构造之一** (#187 sum type + Pool 延伸): **直连** (Direct, 真实上游端点) /
**路由** (Router, 按请求 model 分流的路由端点) / **套餐池** (Pool, 编码订阅窗口限额自动
轮换)。由 **`kind` 字段判别** (`"direct"` / `"router"` / `"pool"`, 必填 — 缺失时启动
fail-fast), 对应构造的字段写在同一个 `[[providers]]`
表内。构造不匹配的字段会被**静默忽略** (serde flatten 无法拒绝未知字段): Router/Pool 条目
写 base_url/api_key、Direct 条目写 routes/members 均不生效 — 请勿依赖, 配置以 `kind` 为准。

> **旧字段迁移提示**: 旧版的 `kind = "virtual"` + 顶层 `route_to` / `model_override` 写法
> 已删除 — `virtual` 变体不存在会启动报错, 残留的 `route_to` / `model_override` 字段
> 会触发启动 WARN (#159 静态预检) 且不生效。请改写为 `kind = "router"` +
> `[[providers.routes]]` (见下文)。
>
> Direct 构造的旧平铺字段 `protocol` / `base_url` / `common_uri` 已被
> `[[providers.endpoints]]` 子表数组取代 (multi-endpoint 直接切换, 不做兼容读取) —
> 老配置把这三个字段原样搬进一条 `[[providers.endpoints]]` 即可; 残留平铺字段会触发
> 启动 WARN 且不生效。注意 `api_key` / `api_key_file` 本就是条目级字段无需搬动,
> 但必须留在第一条 `[[providers.endpoints]]` **之前** (顺序陷阱见上方字段表)。
> 旧 state.toml 直接删除重置 (WebUI 会按新 schema 重建)。

**共享字段** (三种构造均可配):

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `id` | string | (必填) | 唯一标识. 1..=64 字符, 以字母/数字开头, 只允许字母数字、`_`、`-`. 出现在转发 URL 中 (`/o/<id>/...`). |
| `kind` | string | (必填) | 构造判别: `"direct"` (直连) / `"router"` (路由) / `"pool"` (套餐池). |
| `enabled` | bool | `true` | `false` 时转发到该 provider 返回 503. |
| `name` | string | — | 可选的人类可读名称 (仅 WebUI 显示). |

**Direct 构造** (`kind = "direct"`) — 多协议端点 (multi-endpoint):

一个 Direct 条目 = **一份凭证** (`api_key`, 所有端点共享) + **有序端点列表** `endpoints`。
同一上游的多协议兼容端点 (如智谱的 OpenAI + Anthropic 端点) 可收敛为单条目;
egress 端点由 ingress 协议选定 — 精确匹配 → 同协议透传 (byte-exact),
无匹配 → **首端点跨协议翻译** (fallback; 单端点配置下行为与单协议时代一致)。

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `endpoints` | 子表数组 | (必填) | 有序端点列表 (`[[providers.endpoints]]`): **至少一条**, **每协议至多一条** (违反均启动报错)。**数组序 = fallback 序** — 第一条是默认端点, ingress 无精确匹配端点时兜底走跨协议翻译。单端点可用内联紧凑写法: `endpoints = [ { protocol = "openai", base_url = "https://api.openai.com" } ]`。 |
| `endpoints[].protocol` | string | (必填) | 该端点的上游协议: `openai` / `anthropic` / `gemini` / `ollama` / `openai-responses` (OpenAI Responses API)。 |
| `endpoints[].base_url` | string | (必填) | 该端点的上游 base URL. 必须以 `http://` 或 `https://` 开头, **末尾不带 `/`** (路径由 secret-guard 拼接). 如 `https://api.openai.com`. |
| `endpoints[].common_uri` | string | — | (per 端点) secret-guard **自建请求** (拉取上游模型清单, 用于 router `/models` 合成) 的公共 URI 前缀, 即三段式 `base_url + common_uri + request_uri` 的中段. **不影响转发** (转发路径随客户端请求原样透传). `"/v1"` = 裸根布局 (OpenAI/Anthropic 官方形态); `""` = 版本前缀已含 (智谱 GLM coding plan / DeepSeek / Moonshot 等, models 端点 = `base + /models`); 任意 `/` 开头的自定义前缀 (如智谱老接口 `/api/paas/v4`) 也合法. 缺省 = 未探测, 运行时按 `"/v1"` → `""` 顺序自动推导. 通常无需手写 — WebUI 端点行的 Detect 按钮探测后自动填充并随保存落盘 (badge 追加回显在该行 base_url 输入框后). 值域校验: `""` 或以 `/` 开头的 path 片段 (无尾斜杠, 不含 `?`/`#`/空格, ≤64 字符). **注意**: WebUI/API 的 PUT 对 `endpoints` 是**全量必填**语义 (缺失/空数组 → 400), 行内不带 `common_uri` (= null) 即清除为未探测; SDK 脚本编辑 provider 时请先读回原值再整体提交. |
| `api_key` | string | `""` | 上游 API key 明文, **所有端点共享**. 与 `api_key_file` 互斥 (同时设置启动报错). ⚠️ **TOML 顺序陷阱**: 凭证字段属于条目级, 必须写在 `[[providers.endpoints]]` **之前** — TOML 的 `[[子表数组]]` 头会切换"当前表", 写在其后的键归属 endpoint 而非条目, 会被 unknown-field WARN 忽略 (凭证静默丢失, 上游 401). 详见双端点示例. 内置保护 (SEC-11): 该值免配置自动纳入出站保护 — 出现在请求 body 中时被替换为等长 Mock, 无需另行登记为 secret (短于 16 字符的值除外). |
| `api_key_file` | path | — | 从文件读 API key (**所有端点共享**; 适合 sops-nix / systemd LoadCredential 等外部注入, 让 toml 本身不含敏感数据). 每次请求时读取, 读不到按空 key 处理并打 WARN. 文件内容自动去首尾空白. 顺序陷阱同 `api_key`. 内置保护 (SEC-11) 同 `api_key`, 但仅覆盖 "本次请求选中该 provider" 的场景 (见 known-limitations "protect" 节). |

双端点示例 — 智谱 GLM (同一凭证, `/o/zhipu` 与 `/a/zhipu` 两个入口各自同协议透传):

```toml
[[providers]]
id = "zhipu"
kind = "direct"
api_key = "sk-..."

[[providers.endpoints]]
protocol = "openai"
base_url = "https://open.bigmodel.cn/api/paas/v4"

[[providers.endpoints]]
protocol = "anthropic"
base_url = "https://open.bigmodel.cn/api/anthropic"
```

**Router 构造** (`kind = "router"`) — 无 protocol / base_url / api_key 字段:

Router 自身不转发, 按请求 model 匹配 `routes` 路由后链式解析到链尾的 Direct provider.
ingress 协议由请求 URL 决定, egress 协议由链尾实体决定 (不同则自动跨协议翻译) —
因此 Router **没有 protocol 字段** (残留发送会被静默忽略).

路由写在 `[[providers.routes]]` 子表数组 (至少一条, 空表启动报错):

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `model_pattern` | string | (必填) | model 名通配符: 仅 `*` 是元字符 (匹配任意串, 含空串), 其余字符**字面匹配**, 大小写敏感. `"*"` 匹配一切. 非空, ≤64 字符. |
| `target` | string | (必填) | 目标 provider id, 可指向另一 router (链式解析到链尾实体). 悬空目标 (不存在) 写入放行, 请求时 503. 启用路由自环启动报错 (禁用路由不构成环检查的边); 跨条目环在 WebUI 写入时拒绝, 启动时对合并视图环检查 WARN (手改 state.toml 产生的环启动即告警), 请求时返回 503, 不挂起. |
| `upstream_model` | string | — (透传) | **出站 model 重写**: 命中该路由的请求 body 顶层 `model` 字段被替换为该值. 省略 = 透传客户端原 model. 链上多跳重写是 **pipeline** 语义: 改写值参与下一跳 router 的路由匹配, 后者覆盖前者. 非空 / 非纯空白 / ≤128 字符 (清空请省略字段). 代价: 重写生效时该请求放弃字节直传 (上游前缀缓存失效); Gemini/Ollama 无 codec 无法改写: WARN + 原样透传. |
| `priority` | i64 | — (禁用) | 优先级, **越大越优先**. 省略 (null) = 该路由**禁用** (不参与匹配, 也不构成环检查的边). 同优先级按**列表出现顺序**取先者. |

```toml
[[providers]]
id = "anthropic-main"
kind = "direct"
api_key_file = "/run/credentials/anthropic.key"   # 与 api_key 二选一 (所有端点共享); 同样是条目级字段, 须在 [[providers.endpoints]] 之前
[[providers.endpoints]]
protocol = "anthropic"
base_url = "https://api.anthropic.com"
```

### 路由 endpoint (routes) — 按请求 model 的路由转发

客户端固定连接路由 endpoint 的 URL (如 `/o/my-model/v1/chat/completions`),
实际打到哪个上游由**请求 body 里的 model 名**决定 — dispatch 在请求 body 收集后
提取顶层 `model`, 按路由匹配转发:

```toml
[[providers]]
id = "openai-main"
kind = "direct"
api_key = "sk-..."
[[providers.endpoints]]
protocol = "openai"
base_url = "https://api.openai.com"

[[providers]]
id = "anthropic-main"
kind = "direct"
api_key_file = "/run/credentials/anthropic.key"
[[providers.endpoints]]
protocol = "anthropic"
base_url = "https://api.anthropic.com"

[[providers]]
id = "my-model"
kind = "router"
[[providers.routes]]
model_pattern = "claude-*"        # claude 系模型走 Anthropic, 并重写为固定版本
target = "anthropic-main"
upstream_model = "claude-sonnet-4"
priority = 100
[[providers.routes]]
model_pattern = "*"               # 兜底: 其余 (含无 model 字段的请求) 走 OpenAI
target = "openai-main"
priority = 0
```

语义要点:
- **路由选择**: 启用 (`priority` 非 null) 且 model_pattern 匹配请求 model 的路由中
  `priority` 最大者; 同优先级按列表出现顺序取先者. 请求 model 取 JSON **顶层**
  string `model` 字段 — 非 JSON / 无该字段 / 非 string / 空 body 视为 `""`
  (只有 `"*"` 类 model_pattern 能命中).
- **model 重写是 pipeline**: 命中路由的 `upstream_model` 改写立即生效 — 链上下一个
  router 按改写后的 model 匹配, 多跳重写后者覆盖前者. 跨模型名切换 (#183) 由路由的
  `upstream_model` 字段承载 (替代已删除的 `model_override`): 命中即把客户端 model
  替换为目标模型, 适配 gpt-4o ↔ claude 等切换. 代价: 重写生效的请求放弃字节直传
  (上游前缀缓存失效), 见字段表.
- **切换只影响新请求** (per-request 解析, body 收集后执行), in-flight 请求按已
  解析目标完成.
- **错误行为** (均 503): 无匹配路由 / 链上目标悬空 / 目标 `enabled = false` /
  成环. 启用路由自环启动即报错 (禁用路由不构成环边), 跨条目环在 WebUI 写入时拒绝;
  启动时对合并视图做环检查, 手改 state.toml 产生的环启动即 WARN (含环路径).
- 目标协议与 URL 协议不同时自动走跨协议翻译 (codec 覆盖族内任意 pair
  非流式与流式 SSE 均可翻译, 含 Responses 任一侧).
- WebUI timeline / 轮次详情的 "via ..." 角标与 `Upstream` 字段显示每轮实际命中的
  上游 (路由切换后历史轮次仍如实记录各自归属).
- **WebUI 覆盖静态 router 的方式 = PUT 全量 routes**: 调整 `priority` / 禁用某条
  路由 (置 `priority: null`) / 新增路由行, 均通过提交完整的 routes 数组表达;
  省略 `routes` 字段 = 保留旧值, 空数组 `[]` = 改回 Direct 构造.
- 路由 ↔ 实体切换 (#187 sum type / #190 表单构造分野): 对话框顶部 **Kind**
  选择器切换构造, 表单按构造显示对应字段组 (Direct: Protocol/Base URL/API Key;
  Router: Routes 编辑器; Pool: Members 编辑器 + Exhaust 高级配置)。切换到 Direct
  需填 Base URL (前置校验); static 基线下的鉴权字段会从 static 继承复原。已知限制:
  **dynamic-only** 条目 Direct ↔ Router/Pool 构造切换往返会丢失 api_key (虚拟构造
  无处存放鉴权字段, 切回时需重新填写 — 表单 placeholder 会显示 "(optional)" 而非
  "unchanged" 作为提示)。

### 套餐池 endpoint (pool) — 编码订阅窗口限额自动轮换

适用场景: 持有多份**编码订阅套餐** (智谱 GLM Coding Plan / Claude Pro/Max 等),
每份套餐有窗口限额 (5h 滚动窗 / 周限 / 月限), 用完一个窗口该套餐会拒绝服务直到窗口
恢复。把每份套餐配成一个 Direct provider (各自独立凭证), 再挂进一个 pool —
secret-guard 检测到"窗口限额耗尽"信号后自动切换到下一个成员, 耗尽成员按恢复时刻
自动回归, 全程零人工干预:

- **顺序 failover, 不是轮转**: 正常时所有请求固定打列表第一个可用成员 (上游前缀
  缓存友好); 闹钟到期后成员自然回归列表头。
- **触发切换的那个请求原样透传错误** (FWD-1) — 靠客户端 SDK 对 429 的自动重试落到
  新成员, 网关不做内部重发。
- **全部成员耗尽 → 本地 503 快速失败** (零上游请求; 错误 message 只含 pool id +
  reason + 最早恢复剩余秒)。
- **运行时状态仅存内存**, 不持久化 — 重启重新探测 (窗口会自动恢复, 真相在上游)。

**Pool 构造** (`kind = "pool"`) — 无 protocol / base_url / api_key 字段 (成员各自是
完整的 Direct provider):

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `members` | string[] | (必填) | 有序成员列表 (Direct provider id, 每成员 = 一份独立套餐凭证). **列表序即 failover 优先级**. 空表 / 自环 (含自身 id) / 非法 id 启动报错; 悬空成员 (不存在) 写入放行, 请求时跳过 — 配置可用性不进耗尽状态机, 成员补上后下一次解析即自动回归列表头. 成员边参与环检测 (全部成员恒为边 — 与 route target 的 "仅启用路由构成边" 不同, 无禁用等价物). |
| `exhaust` | table | (内置默认表) | 耗尽信号配置 (三通道 OR, 见下). 省略整段 = 内置窗口限额默认表. |
| `exhaust.statuses` | u16[] | `[]` (关闭) | status 通道 (匹配语义见下). |
| `exhaust.codes` | string[] | `["1308", "1310"]` | code 通道 (匹配语义见下). |
| `exhaust.headers` | string[] | (Claude unified 两项, 见内置默认表) | header 通道 (匹配语义见下). 畸形条目 (无 `=` / 非法 header 名) 写入时 WARN, 永不匹配. |
| `cooldown_secs` | u64 | `60` | 兜底闹钟时长 (秒): 信号命中但解析不出精确恢复时刻时, 成员挂起 now + cooldown. 也是闹钟下限 (防探测风暴; 解析出的时刻统一 clamp 到 [cooldown, 7d], 且 7d 封顶优先 — cooldown 配超 7d 时按下限折叠到 7d). |
| `policy` | string | `"sequential"` | 成员选择策略: `"sequential"` (默认, 列表序 failover, 现状兼容) / `"fefo"` (瓶颈窗口 FEFO — 见下"池调度 v2"节). |
| `telemetry` | table | (全关) | 成员配额遥测 (见下"池调度 v2"节). 省略整段 = 全关. |
| `telemetry.enabled` | bool | `false` | 总开关. 开启后周期逐成员调上游 monitor API (错峰 + 连败指数退避), 结果供 FEFO 排序 / 续窗判定 / WebUI 窗口表消费. |
| `telemetry.interval_secs` | u64 | `180` | 轮询周期基准 (秒); 连败时按 interval × 2^min(连败数, 4) 退避 (上限 16×). |
| `telemetry.endpoint` | string | 智谱国内域 monitor 端点 | monitor API 端点 (鉴权 = 成员自身 api key 直传 Authorization 头, **无 Bearer 前缀** — 与 chat 端点不同, 上游事实). |
| `keep_alive` | table | (全关) | 续窗 keep-alive (见下"池调度 v2"节). 省略整段 = 全关. |
| `keep_alive.enabled` | bool | `false` | 总开关. 开启后 worker 检测到成员窗口已重置且无自然流量重开, 在 flush + delay 后以该成员 key 发 1-token chat 请求重开窗 (防 tumbling 窗口冻结). |
| `keep_alive.model` | string | `"glm-5.3-flash"` | kick 请求的模型 (OpenAI chat 形态, 发往成员自身的 OpenAI 协议端点; flash 档 — 廉价快回). |
| `keep_alive.max_tokens` | u32 | `1` | kick 请求的 max_tokens (最小请求). |
| `keep_alive.delay_secs` | u64 | `30` | flush 后的等待 ε (秒) — 让自然流量先重开窗. |
| `keep_alive.peak_avoidance` | table | (关) | 峰时规避 (多倍计费窗口内推迟 kick). 省略整段 = 关. |
| `keep_alive.peak_avoidance.enabled` | bool | `false` | 峰时规避开关. |
| `keep_alive.peak_avoidance.days` | string[] | `["mon".."fri"]` | 峰时星期集合 (本地时区); `[]` = 永不峰时. |
| `keep_alive.peak_avoidance.start_hour` | u8 | `14` | 峰时起始小时 (含). 须满足 0 ≤ start < end ≤ 24 (启动校验). |
| `keep_alive.peak_avoidance.end_hour` | u8 | `18` | 峰时结束小时 (不含; 24 = 到午夜). |

> **字段级替换语义**: 显式配某字段 = **替换**该字段默认值 (空数组 = 显式关闭该通道);
> 想"删掉默认表里某个码" = 重抄剩余码. 这是有意设计 (保留删除能力).

**三通道匹配语义** (OR 关系, 任一命中即判定耗尽; 空数组 = 关闭该通道):

1. **status 通道**: 上游 HTTP status ∈ `exhaust.statuses`;
2. **header 通道**: 任一 `exhaust.headers` 条目 `"name=value"` 精确匹配 (name 大小写
   不敏感; value 精确, 双侧容忍周边空白);
3. **code 通道**: status 为 4xx/5xx 且 body 是合法 JSON, 从四个候选位置 —
   `error.code` (OpenAI/智谱/DashScope 包装) / `error.type` (Anthropic) /
   `error.status` (Gemini) / 顶层 `code` (DashScope) — 提取字符串码 (非字符串跳过),
   与 `exhaust.codes` 有交集.

**恢复闹钟** (命中后自动回归时刻): 按优先序取第一个可解析的 — `Retry-After` header
(秒数 / HTTP-date) → 智谱 `next_flush_time` (body 的 `error` 内或顶层; RFC3339 / 本地
时区无后缀两格式) → Anthropic `anthropic-ratelimit-*-reset` header 族 (RFC3339 /
unix 秒, 多值取最晚). 全部失败 → `now + cooldown_secs` 兜底. 解析出的时刻统一 clamp
到 `[now + cooldown_secs, +7d]`.

**池调度 v2** (`policy = "fefo"` + `telemetry` + `keep_alive`, 全部默认关 — 现有部署
零行为变化):

- **瓶颈窗口 FEFO** (`policy = "fefo"`): 遥测可见的 eligible 成员按 "仍有余额的最长
  周期窗口" 的重置时刻**升序**排列 (越早重置越优先 — 易腐库存先出), 一条规则覆盖
  lite FEFO / 周限储备 / 临周重置收割三形态. 分桶序: 有键 (遥测精确 ∪ 锚点估计) <
  冻结 (新鲜但零窗口) < 无遥测 (sequential 列表序兜底) < 遥测耗尽 (垫底但保留候选,
  防陈旧遥测误 503); 平手 = 列表序. **闹钟语义恒优先** — 重排只作用于无闹钟候选的
  相对次序.
- **成员配额遥测** (`telemetry.enabled = true`): 后台 worker 周期逐成员调 monitor API
  (信封 `success == true` 权威; `data.limits[]` 只取 `TOKENS_LIMIT` / `CREDIT_LIMIT`,
  `unit` 毫秒表 3=小时 / 6=周), 内存态不持久化. 遥测超 600s 视为陈旧 → 本地锚点
  估计降级 (窗口首次请求时刻 + 窗口时长; 1308/1310 的 `next_flush_time` 精确闹钟
  恒优先).
- **续窗 keep-alive** (`keep_alive.enabled = true`): 使用锚定 (tumbling) 窗口下, 非活跃
  出口的成员窗口重置后无流量重开即**冻结** (补货节奏停停且永不补偿). kick 判定序:
  窗口已运行 > 自然流量已重开 / 头部候选 > 峰时推迟 > 发送; 判不出偏 kick (误 kick
  无害 — 1-token flash 请求). 峰时规避默认形态 = 周一至周五 14:00-18:00 (本地时区).


```toml
[[providers]]
id = "glm-acc1"
kind = "direct"
api_key_file = "/run/credentials/glm-acc1.key"     # 每成员一份独立凭证; 同为条目级, 须在 [[providers.endpoints]] 之前
[[providers.endpoints]]
protocol = "openai"
base_url = "https://open.bigmodel.cn/api/paas/v4"

[[providers]]
id = "glm-acc2"
kind = "direct"
api_key_file = "/run/credentials/glm-acc2.key"
[[providers.endpoints]]
protocol = "openai"
base_url = "https://open.bigmodel.cn/api/paas/v4"

[[providers]]
id = "glm-pool"
kind = "pool"
name = "智谱编码套餐池"
members = ["glm-acc1", "glm-acc2"]    # 列表序即 failover 优先级
cooldown_secs = 60                    # 兜底闹钟 (秒); 须写在 [providers.exhaust] 段头之前
policy = "fefo"                       # 池调度 v2: 瓶颈窗口 FEFO (默认 sequential)
                                       # 标量行同样须写在首个子表头之前

# 可选: 耗尽信号 (三通道 OR). 省略整段 = 内置窗口限额默认表.
[providers.exhaust]
codes = ["1308", "1310"]              # 显式配置 = 替换默认 (重抄语义)
# statuses = []                       # 默认即关闭
# headers = []                        # 显式关闭 header 通道 (示例)

# 可选: 成员配额遥测 (池调度 v2; 省略整段 = 全关)
[providers.telemetry]
enabled = true
interval_secs = 180                   # 轮询周期基准 (秒); 连败指数退避
# endpoint = "https://open.bigmodel.cn/api/monitor/usage/quota/limit"

# 可选: 续窗 keep-alive (池调度 v2; 省略整段 = 全关)
[providers.keep_alive]
enabled = true
model = "glm-5.3-flash"               # 1-token 重开窗请求 (廉价快回)
delay_secs = 30                       # flush 后等待 ε (让自然流量先重开)

# 可选: 峰时规避 (多倍计费窗口内推迟 kick)
[providers.keep_alive.peak_avoidance]
enabled = true
days = ["mon", "tue", "wed", "thu", "fri"]
start_hour = 14
end_hour = 18
```

**内置默认信号表** (省略 `[providers.exhaust]` 时生效; 语义域 = **订阅窗口限额耗尽**,
付费/账单/瞬态信号一律不进默认 — 误切成员会丢上游前缀缓存, 由用户 opt-in 自担):

| 通道 | 默认值 | 来源 |
|---|---|---|
| `codes` | `["1308", "1310"]` | 智谱 GLM Coding Plan: 429 + body `error.code` = "1308" (5h 窗) / "1310" (周窗) 配额耗尽, 响应另带 `next_flush_time` |
| `headers` | `["anthropic-ratelimit-unified-5h-status=blocked", "anthropic-ratelimit-unified-weekly-status=blocked"]` | Anthropic Claude Pro/Max 订阅 (OAuth 流量): 429 + 专属 header |
| `statuses` | `[]` (关闭) | 无一家窗口限额可用纯 status 判别 (429 混杂瞬态限速) |

**故意不进默认** (opt-in 姿势 — 按需抄进自己的 `exhaust` 配置):

| 信号 | 配置 | 不进默认的原因 |
|---|---|---|
| 智谱 `1302` (并发限流) / `1305` (平台过载) | `codes = ["1308", "1310", "1302", "1305"]` | 瞬态 — 等一下就好, 切换反而丢前缀缓存 |
| 智谱 `1113` (欠费) / `1309` (套餐到期) / `1313` (公平限流) / `1311` (模型未开放) | 同上抄进 codes | 付费/政策语义, 非窗口限额 (不会自动恢复) |
| OpenAI `insufficient_quota` / `credit_balance_exhausted` / `*_spend_limit_exceeded` | `codes = [..., "insufficient_quota"]` | 付费语义 |
| Codex `rate_limit_exceeded` 系 / Gemini `RESOURCE_EXHAUSTED` | `codes = [..., "RESOURCE_EXHAUSTED"]` | 与瞬态限速浅层不可区分, opt-in 自担误切风险 |
| DeepSeek / Anthropic API 平台欠费 (HTTP 402) | `statuses = [402]` | 付费语义 |

**运行时观察与复位** (WebUI / API):

- Providers 页对 pool 条目显示每成员运行时徽章 (● active / ◐ 耗尽至剩余秒 — missing/disabled 成员不进状态机, 徽章恒 active, 由 decision/enabled 表达);
- `POST /api/providers/{id}/pool-reset` — 清空该 pool 全部成员闹钟 (知道续费了/
  换窗了想立即恢复探测时用; 幂等, 只动内存态).

**NixOS 结构化选项等价形态** (`services.secret-guard.providers.<id>`): `kind = "pool"`
+ `members` (列表) / `cooldownSecs` (null = 省略 = 默认 60) / `exhaust.statuses` /
`exhaust.codes` / `exhaust.headers`. exhaust 的 nullOr 三态: `exhaust = null` (省略整段
= 上游内置默认表) / 字段 `null` (省略该行, 保留上游该通道默认) / 字段 `[]` (显式关闭).
render 层对 members 做存在性 + 环校验 (悬空即 eval 报错, 比 toml 更严格 — toml 悬空
放行是创建顺序无关的 WebUI 语义). 示例:

```nix
services.secret-guard.providers.glm-pool = {
  kind = "pool";
  members = [ "glm-acc1" "glm-acc2" ];
  cooldownSecs = 60;           # 可省略 (默认 60)
  exhaust.codes = [ "1308" "1310" "1302" ];   # 显式配置 = 替换默认
};
```

## `[[secrets.entries]]` — 需要保护的 Secret (嵌套在 `[secrets]` 下)

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `id` | string | (必填) | 唯一标识, 规则同 provider id. |
| `name` | string | — | 可选的人类可读名称 (仅 WebUI 显示). |
| `category` | string | `"apikey"` | 类别: `password` / `apikey` / `token` / `cookie` / `privatekey` / `email` / `phone` / `username` / `other`. 参与 mock 形状推断 (2026-10 起): `privatekey` + 多行 PEM 真值 → 结构化假 PEM; `token` + JWT 形状真值 → 三段点分替身; `apikey` + 公开前缀真值 (`sk-`/`ghp_`/`AKIA`...) → 保留前缀; `email` — 值匹配 email 形态时 (不论类别, 形状自证) 生成拟真地址: name-like local + 白名单公开域名 (real 的域在白名单内则保留); local 段空间不足时退化为平坦串; `phone` — 值需为数字+分隔符形态且 ≥7 数字位, 保持分隔符骨架; `username` — 值需够长以支撑拟真句柄空间 (名字池+数字补位), 过短退化平坦串; 其余 (含类别与真值形状不匹配) 退化为平坦等长随机串 — **归类错误无害**. `global_mock_prefix` 非空时恒用平坦串 (辨识前缀与结构仿真互斥). 标注与真值形状矛盾时启动 WARN (PEM/email 矛盾 = 行为已按形状结构化, 提醒改标注保持所见/所为一致; JWT/公开前缀矛盾 = 提醒改标注可启用结构化仿真); 标注无误但形状不符 (如随机串 token) 不告警. |
| `value` | string | `""` | secret 明文. 最少 3 字节; **`strategy = "redact"` (缺省) 时还需 ≥4 字符** — 更短的值在等长约束下候选空间物理不足 (mock 探测必耗尽), 配置直接报错并引导改用 `reject` / `placeholder` / `monitor` 策略; 不允许包含 `global_mock_prefix`; 不允许包含 Unicode 私用区字符 (U+E000..U+F8FF). 与 `value_file` 互斥. |
| `value_file` | path | — | 启动时一次性从文件读取 (适合 sops-nix 等外部注入), 读取失败会**拒绝启动** (fail-fast: secret 缺失会让保护静默失效, 必须在部署时暴露). 文件内容自动去首尾空白. |
| `mock_strategy` | table | (见下) | 替身 (mock) 的生成策略. 缺省时自动按真值推断: 等长、同字符集的确定性随机值. |
| `strategy` | string | `"redact"` | 该 secret 命中后的处理策略, 五值语义见下. |

**`strategy` 五值语义**:

- `redact` (默认): 现状行为 — 真值命中请求时透明替换为 mock, 响应回传时还原. 缺省零改动.
- `reject`: 真值命中请求 → **整请求拒绝转发** — 客户端收 503, 错误信息只含 secret id 不含真值, 且**零上游外发** (适合 "绝不允许离开本机" 的高危值, 如生产数据库密码).
- `placeholder`: 真值命中请求时替换为**明示假值** `[REDACTED:{secret_id}]` — LLM 能看出该值已被脱敏 (非仿真替身); 响应回传时**不还原** (placeholder 原样保留), 同时开启**蜜罐检测**: 本请求配置的全部 placeholder secret 真值一旦出现在 LLM 响应中, 立即报警 — 日志 WARN + 记录打标, WebUI 时间线轮次显示警示徽章 (列出 secret id), 但**不拦截转发** (客户端透传看到真值 = 立即看到泄露证据); 报警内容只含 secret id, 不含真值. 适合 "希望模型知道此处有敏感值 + 想知道是否已泄露" 的蜜罐场景.
- `monitor`: 真值命中请求 → **原样放行** (不替换不拒绝, 上游收到真值) + 命中位置计入脱敏审计 (usage 视图 Redactions 显示 "(passthrough)") — 适合 agent 需要真值工作 (如 email) 且用户要留痕的场景; 显式授权, 与降级配置无关.
- `protect`: **已搁置** (#305 完结时用户未想清语义) — 配置即启动报错 (`not implemented yet`), 防止以为受保护而实际静默失效. 若未来重启, 会另立 issue 与契约.

```toml
[[secrets.entries]]
id = "prod-db-password"
value = "..."
strategy = "reject"        # 命中即拒绝转发; 缺省 redact 可省略
# strategy = "placeholder" # 命中替换为 [REDACTED:{id}] 明示假值 + 响应侧蜜罐检测
# strategy = "monitor"     # 放行 + 审计 (上游见真值, usage 留痕)
```

### `mock_strategy` 子表

```toml
[[secrets.entries]]
id = "my-github-token"
value = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"

[secrets.entries.mock_strategy]
# 维度一: 初始值. 缺省 "auto" (系统生成).
# 固定替身写法:
# initial = { kind = "fixed", value = "ghp_FAKEplaceholder" }

# 维度二: 生成策略 (仅 initial = "auto" 时生效). 缺省按真值 + category 推断
# (含结构形状: PEM / JWT / 公开前缀的仿真替身, 见 category 字段说明).
[secrets.entries.mock_strategy.gen]
prefix = "ghp_mock_"                # 固定前缀 (仅 plain 形态可用)
length_range = [24, 36]             # [最小, 最大] 字符数 (闭区间) — mock 总长 (含结构段)
# 结构形状 shape 可省略 (缺省 plain); 显式写法是 table 形态:
# shape = { kind = "public_prefixed", public_prefix = "ghp_" }   # 前缀须在公开格式白名单内
# shape = { kind = "jwt", seg_lens = [36, 27, 43] }              # length_range 须为 (总长, 总长) 单点
# shape = { kind = "pem", header_line = "-----BEGIN X-----",
#           footer_line = "-----END X-----", body_line_lens = [64, 64, 8] }
[secrets.entries.mock_strategy.gen.charset]
lowercase = true
digits = true
# 其他开关: uppercase / underscore / hyphen / other = ['$', '#']
```

约束: `length_range` 两个值都须 > 0 且 min ≤ max; `prefix` 长度不能超过 min (且
`shape` 非 plain 形态时 `prefix` 必须为空 — 结构分段由 `shape` 携带); charset 至少
开启一类; `jwt`/`pem` 形状的 `length_range` 必须是与其分段结构一致的单点区间
(等长不变量). 固定替身不能等于真值, 也不能包含真值的长子串 (启动时校验;
结构形状的公开段 — 白名单前缀 / PEM 边界行 — 豁免该子串检查, 见 contracts.md
RED-5 "公开格式子串豁免").

候选空间约束 (#383 起为**硬校验**, 不再只是提示): charset 与 body 长度区间 (总长减
prefix) 共同决定候选 mock 的总数 `Σ charset大小^长度`. `strategy = "redact"` (缺省)
时, 候选总数低于 2^20 (运行时探测预算) 的配置会在写入时 (static 加载 / WebUI 保存)
**直接报错** — 收到该错误请加宽 `charset` 或 `length_range`, 或改用 `reject` /
`placeholder` 策略 (不做 mock 生成, 无此约束). 例如 charset 仅 2 个字符 × 固定长度 4
只有 16 个候选, 属于会被拒绝的弱配置; 缺省 (按真值推断) 的策略对正常长度的 secret
通常空间充足 (推断空间不足时自动逐级拓宽 charset 兜底), 真值过短 (<4 字符) 时改用
`reject` / `placeholder`.

## `[auth]` — 认证 (默认关闭 = 单用户模式)

默认 `enabled = false`: 所有路由无认证, 适合个人本机使用. 需要多用户 / 暴露给
局域网时启用 OIDC 登录 + API key:

> **编译前提 (cargo feature `oidc`, #276)**: OIDC 登录链默认**不编译** (缩小默认
> 构建图). 启用 `enabled = true` 前确认二进制带该 feature — release 归档与
> `cargo install` 默认档**不含** OIDC, 启动会直接报错并提示
> `rebuild with --features oidc`; NixOS module 的默认 package 已带 (`buildFeatures =
> ["oidc"]`); 源码构建用 `cargo build --features oidc`. API key 路径 (静态 key 预配
> + WebUI 签发) 不受 feature 影响, 两档都可用.

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `enabled` | bool | `false` | `true` 时: WebUI 需 OIDC 登录, 转发路径需 API key. 需二进制带 `oidc` feature (见上方注记). |
| `oidc` | table | — | OIDC Provider 配置 (enabled = true 时必填). |
| `api_keys` | array | `[]` | 静态预设 API key (也可在 WebUI 的 API Keys 页签发). |
| `secure_cookie` | bool | `false` | session cookie 是否带 Secure flag. 经反向代理以 HTTPS 暴露时应设 `true` (本地 HTTP dev 必须 `false` — `true` 时浏览器不回传 cookie). |

`[auth.oidc]` 字段:

| 字段 | 类型 | 说明 |
|---|---|---|
| `issuer_url` | string | OIDC issuer (如 `https://sso.example.com/realms/main`). |
| `client_id` | string | OAuth2 client id. |
| `client_secret_file` | path | 可选, client secret 文件路径. |
| `redirect_url` | string | 可选, 回调 URL. 只能换 scheme/host/port, path 固定为 `/oauth2/callback`. 监听地址非浏览器可达时 (如反代域名) 必须配置. |

`[[auth.api_keys]]` 字段: `label` (唯一标识), `key` 或 `key_file` (二选一, 语义同上).
静态 key 与 WebUI 签发的 `sg_*` token 一样受内置保护 (SEC-11): 免配置自动纳入出站
保护 (粘贴进请求 body 即被替换为 Mock, 创建/装载/使用即时生效); 无需为此登记 secret.

```toml
[auth]
enabled = true

[auth.oidc]
issuer_url = "https://sso.example.com/realms/main"
client_id = "secret-guard"

[[auth.api_keys]]
label = "ci-pipeline"
key = "sg_ci_abc123..."
```

## 命令行参数与环境变量

`secret-guard run` 启动网关. CLI / 环境变量优先于配置文件:

| 参数 | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `--host` | `SG_HOST` | 回退 `[server] host` (127.0.0.1) | 监听地址. |
| `--port` | `SG_PORT` | 回退 `[server] port` (8787) | 监听端口. |
| `-c, --config` | `SG_CONFIG` | `secret-guard.toml` | 声明式配置文件路径. |
| `--state` | `SG_STATE` | 由 config 路径派生 | 状态文件路径 (`secret-guard.toml` → `secret-guard.state.toml`). |

## 常见配置错误

| 症状 | 原因与解法 |
|---|---|
| ``TOML parse error ... [[providers]] missing field `kind``` | provider 条目缺少构造判别字段 (#187 起必填): 补 `kind = "direct"` (直连上游) / `"router"` (路由) / `"pool"` (套餐池). 报错行号指向对应 `[[providers]]` 表头. |
| ``TOML parse error ... [[providers]] unknown variant `virtual`, expected `direct`, `router`, or `pool``` | 旧版 `kind = "virtual"` 已删除: 改为 `kind = "router"`, 原 `route_to` 指向改写为一条 `[[providers.routes]]` (`model_pattern = "*"` + `target = ...`), 原 `model_override` 改为路由的 `upstream_model` 字段. |
| 启动 WARN `unknown field route_to` / `unknown field model_override` | 这两个 providers 顶层字段已删除 (#159 静态预检对残留字段告警, 残留不生效): 改写为 `[[providers.routes]]` 子表 (见上文 Router 构造). |
| 启动 WARN `unknown field 'api_key' in providers[0].endpoints[0]` + **上游 401** | 凭证字段写到了 `[[providers.endpoints]]` 子表之后 — TOML 子表头切换"当前表", 其后的键归属 endpoint 被静默忽略, 凭证丢失. 把 `api_key` / `api_key_file` 移到条目级 (第一条 `[[providers.endpoints]]` 之前), 见上方字段表顺序陷阱. |
| `TOML parse error ... [[secrets]] invalid type: map, expected a sequence` | secret 必须写 `[[secrets.entries]]`, 不能写 `[[secrets]]`. 报错前会先输出一行 WARN `did you mean [[secrets.entries]]?` 指路. |
| 启动 WARN `unknown field ... did you mean ...?` | 字段拼写错误. 可选字段拼错会被忽略不生效 (仅 WARN 提示), "以为配了实际没配", 须修正; 必填字段 (如 `endpoints[].protocol`) 拼错则 WARN 后再报 `missing field` 启动失败. `[[providers.routes]]` 与 `[[providers.endpoints]]` 内的未知字段同样会 WARN (定位含 entry 下标). |
| `base_url must not end with '/'` | 去掉末尾 `/`, 路径由 secret-guard 拼接. |
| `secret value too short (min 3 bytes)` | secret 真值至少 3 字节. |
| `key and key_file are mutually exclusive` / `api_key` 与 `api_key_file` 同时设置 | 二选一, 删掉其中一个. |
| `provider ... must declare at least one route` | Router 构造的 `routes` 为空 — 空路由 router 无法转发任何请求, 启动即拒. 至少配一条 (兜底可用 `model_pattern = "*"`). |
| `provider ... must declare at least one endpoint` | Direct 构造的 `endpoints` 为空或缺失 — 空端点 Direct 无法转发任何请求, 启动即拒. 至少配一条 `[[providers.endpoints]]` (单端点可用内联紧凑写法, 见上文 Direct 构造). |
| `provider ... declares multiple endpoints for protocol ...; at most one endpoint per protocol is allowed` | 同一 Direct 条目配了两条同协议端点 — 每协议至多一条 (端点按 ingress 协议精确匹配, 重复会使命中歧义), 删掉重复条目. |
| `provider ... must declare at least one pool member` / `... lists itself as pool member` | Pool 构造的 `members` 为空或含自身 id — 空 pool 无法转发任何请求 / 自环必为 Cycle, 启动即拒. 成员应为 Direct provider id (指向 Router/Pool 也会链式解析, 非典型用法); 悬空成员 (不存在) 写入放行, 请求时跳过 (成员补上后自动回归). |
| 启动 WARN `pool exhaust header rules are malformed (expected 'name=value')` | `[providers.exhaust]` 的 headers 条目缺 `=` 或 header 名非法 — 该条目永远不匹配 (等于白配), 检查拼写. |
| 请求返回 404 `not_found` | URL 里 provider id 不存在, 或 proto 前缀拼错 (见 README 路由表). |
| 请求返回 503 `unavailable` | provider `enabled = false`, 或路由坏链: message 含 `router provider '...' has no route matching model '...'` (无匹配路由 — 检查 model_pattern 与 priority) / `route target '...' not found` (悬空目标) / `route target '...' is disabled` / `route cycle detected` (手改配置产生的环). |
| 请求返回 503 `unavailable` (套餐池) | 全部成员耗尽/missing/disabled: message 含 `pool provider '...' has no available member (all exhausted, missing or disabled; earliest resumes in ~Ns)` (N 秒后最早成员恢复) 或 `... no scheduled recovery` (当前无闹钟成员 — 通常是成员全部 missing/disabled, 检查成员 enabled / decision; 重新启用即生效, 无需 reset). |

配置文件缺失时进程仍可启动 (空配置 + 默认值, 但没有任何 provider 可转发, 启动日志有 WARN).
