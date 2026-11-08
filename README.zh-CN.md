<p align="center">
  <img src="assets/logo.svg" width="110" alt="Secret Guard logo">
</p>

<p align="center">
  <a href="https://codecov.io/gh/luochen1990/secret-guard"><img src="https://codecov.io/gh/luochen1990/secret-guard/graph/badge.svg" alt="codecov badge"></a>
</p>

# Secret Guard

**跑在本地的轻量 LLM 网关: 出站把请求中的 Secret 替换为等长仿真 Mock, 回传响应自动还原为真值 — LLM 全程接触不到你的 Secret, Agent 工具照常工作。**

[文档站](https://secret-guard.lambda.lc/zh-cn/) · [下载](https://secret-guard.lambda.lc/zh-cn/download/) · [快速上手](https://secret-guard.lambda.lc/zh-cn/tutorial-quick-start/) · [协议支持](#协议支持) · [English](./README.md)

## 为什么需要 Secret Guard?

claude-code / opencode / hermes-agent 这类 Agent 工具 (即本地的 Agent Harness) 替你干活的方式,
就是把材料整段塞进提示词 — 代码、配置、终端输出, 连同其中的 password、private key、token、
cookies, 全部送到了 LLM 厂商的服务器上。这些数据一旦离开本机就不再受你控制: 可能进入 LLM
厂商日志、用于模型训练、或随一次泄露事件曝光。

而 "不要把 Secret 放进上下文" 在 Agent 工作流里并不现实 — 凭证恰恰是 Agent 工具替你操作
真实系统时要用的东西。Secret Guard 化解的正是这个矛盾: **Agent 工具继续用你的 Secret 干活,
LLM 却永远接触不到真值。**

## 工作原理

接入成本只有一行: 把 Agent 工具的 API base URL 指向本地网关:

```text
请求出站:  Agent 工具 ──真 Secret──►  secret-guard  ──仿真 Mock──►  LLM 厂商
响应回传:  本地工具   ◄──真 Secret──  secret-guard  ◄──Mock 应答──  LLM 厂商
```

- **出站 Redact**: 发往 LLM 的请求中, Secret 被替换为等长、同字符集的仿真 Mock — LLM
  拿着它照常干活, 浑然不觉。
- **回传 Restore**: 响应回传时 (包括工具调用参数), Mock 被反向还原为真值 — 含 Secret 的
  curl 命令落到你机器上时, 认证照常通过。

一笔真实请求出站前后的样子 (仅 token 值为虚构):

```text
Agent Harness 发出的:  GITHUB_TOKEN=ghp_0123456789abcdefghijklmnopqrstuvwxyz
LLM 厂商收到的:        GITHUB_TOKEN=2_9rr_61dr1lmv2wf15aotyyt262l3t9_2pt4uih
```

每笔转发都可在 WebUI 中核对 — 会话时间线、LLM 视角的请求视图 (Mock 高亮)、响应侧还原后的
真值, 以及按需开启的完整请求/响应正文捕获 (排障用):

![WebUI 演示](assets/demo.gif)

![WebUI Records 页 — 会话时间线与请求详情 (LLM 所见)](assets/records-detail.webp)

## 功能特性

- **per-secret 策略**: `redact` (默认, 即上述行为) / `reject` (整请求直接拒绝转发, 503) /
  `placeholder` (替换为明示假值 `[REDACTED:{id}]`, 兼作蜜罐 — 真值一旦重现立即报警) /
  `monitor` (真值原样放行, 留审计痕迹) — 见 [docs/configuration.md](docs/configuration.md)。
- **网关自有凭证内置保护**: sg API token 与登记的 provider key 零配置自动纳入脱敏 — 即使
  prompt injection 诱导 Agent 把自己的网关 token 粘进对话, LLM 厂商也只会看到 Mock。
- **疑似 secret 告警 (privacy scan)**: 可选开启的旁路扫描器, 在 WebUI 面板中标记没有对应
  登记 secret 的 token 形状值 (API key、JWT、云凭证等) — 一键预填登记; 绝不自动登记,
  也不干扰转发。
- **套餐池轮换 (Pool)**: 把多份编码订阅套餐串在一个入口之后; 流量在用量窗口耗尽时切换、
  窗口重置后切回 — 全程零人工干预。
- **多 Provider 路由与跨协议翻译**: 按 model 通配符在多个 provider 间路由; OpenAI /
  Anthropic / Responses 互译, 含流式 — 路由按你的 Agent 工具选, 而不是按上游选。

## 快速开始

### 1. 安装

```bash
# Binary archives (Linux x86_64 / ARM64, fully static musl, with SHA256SUMS):
#   https://github.com/luochen1990/secret-guard/releases
nix run github:luochen1990/secret-guard -- --help                # Nix (flake)
cargo install --git https://github.com/luochen1990/secret-guard   # from source (rustc >= 1.96)
```

> NixOS 用户: 推荐 `services.secret-guard.*` 结构化选项 (eval 期校验配置) →
> [docs/deployment-nixos.md](docs/deployment-nixos.md)。OIDC 登录是 cargo feature —
> 默认构建为单用户模式 → [docs/configuration.md](docs/configuration.md) `[auth]`。

### 2. 启动并在 WebUI 内完成配置 (零配置)

```bash
secret-guard run        # no config file needed — starts empty on 127.0.0.1:8787
```

浏览器打开 `http://127.0.0.1:8787/` — **Providers** 标签页: 新建条目, 填 provider URL 与
api_key (拿不准它讲哪个协议? 点 **Detect** 自动探测); **Secrets** 标签页: 登记要保护的值。
条目即时生效、免重启, 并持久化到 `secret-guard.state.toml` (含明文 secret — 不要让它进
git)。偏爱声明式、纳入版本管理的配置? 手写 `secret-guard.toml` 效果相同 →
[docs/configuration.md](docs/configuration.md)。

### 3. 把 Agent 工具指向网关

claude-code — 两个环境变量, 零配置:

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787/a/<provider-id>
export ANTHROPIC_AUTH_TOKEN=dummy-key-harness-never-sees-the-real-one
```

任何 OpenAI 兼容客户端同理:

```python
from openai import OpenAI
client = OpenAI(base_url="http://127.0.0.1:8787/o/<provider-id>/v1", api_key="ignored")
```

真 API key 只存在**本机**的 secret-guard 配置里 — 工具自身只持有假值; 网关转发上游时注入
真 key, 因此即使 Agent 工具被完全攻破, 真 key 也从未暴露。更多 Agent 工具的接入方式
(opencode 等) → [Agent 工具接入指南 (站点)](https://secret-guard.lambda.lc/zh-cn/tutorial-quick-start/#5-把-agent-工具指向网关)。
首个受保护请求完成时, 一行日志摘要中的 `redactions=N` 即替换计数。

URL 形如 `/{proto_short}/{provider_id}/*rest`, 同时编码**入站协议**与**目标 Provider**:

| proto_short | 协议 | SDK 示例 (`base_url`) |
|---|---|---|
| `o` | OpenAI | `http://127.0.0.1:8787/o/<provider-id>/v1` |
| `a` | Anthropic | `http://127.0.0.1:8787/a/<provider-id>` |
| `g` | Gemini | `http://127.0.0.1:8787/g/<provider-id>` |
| `l` | Ollama | `http://127.0.0.1:8787/l/<provider-id>` |
| `r` | Responses (OpenAI Responses API) | `http://127.0.0.1:8787/r/<provider-id>/v1` |

> OpenAI SDK 需自带 `/v1` 前缀;
> Anthropic SDK 会自行拼上 `/v1/messages`。

## 何以可靠

把生产流量交给一个中间进程, 需要它先证明自己不会帮倒忙。以下性质由 property-based 测试与
端到端集成测试固化, 每次合入 master 都会全量运行 — 而每次发版都切自 master:

- **透明中继**: 无 Redact 时字节级透传; 有 Redact 时除 real↔mock 替换外语义完全不变
  (仅字段顺序等无语义的序列化差异) — 行为与直连无异。
- **严格可逆**: 每个 Mock 与真值一一对应, Restore 是 Redact 的精确逆运算 — 含 Secret 的
  工具调用不会因替换而损坏。
- **确定性 Mock**: 同一 Secret 的 Mock 跨轮保持稳定, 不破坏 LLM 厂商的前缀缓存命中 —
  正常会话中 token 成本不受影响 (mock 意外逃逸并被回传的例外已有文档记录)。
- **上下文内不撞车**: Mock 绝不与请求中的其他内容重名, 响应不会被错误替换。

与 LiteLLM / LLM Guard / PasteGuard 的源码级对比 (敏感信息保护七维度, 含竞品强项如实标注):
[docs/comparison.md](docs/comparison.md)。

## 协议支持

| 协议 | 转发 | Secret Redact | 跨协议翻译 |
|---|---|---|---|
| OpenAI (Chat Completions) | ✅ | ✅ | ✅ ⇄ Anthropic (含流式) / ⇄ Responses (含流式) |
| Anthropic (claude) | ✅ | ✅ | ✅ ⇄ OpenAI (含流式) / ⇄ Responses (含流式) |
| OpenAI Responses | ✅ | ✅ (含流式) | ✅ ⇄ Chat Completions / Anthropic (含流式) |
| Gemini / Ollama | ✅ 字节透传 | 🚧 [Roadmap](#roadmap--贡献) | 🚧 [Roadmap](#roadmap--贡献) |

- Gemini / Ollama 以透明字节透传方式转发, 但 codec 尚未覆盖这两族 — 配置了 secrets 时,
  这类请求默认被**拒绝** (503, `[redact] on_unsupported_protocol`; 错误信息自带出路提示)。
- 协议行为由面向模拟上游的测试固化; Anthropic / Gemini / Ollama 的真实 Provider 字段验证
  尚未进行 ([Roadmap](#roadmap--贡献)) — 首次接入某个协议时, 先在 WebUI Records 页核对
  一笔真实请求, 再全速使用。

## Roadmap & 贡献

欢迎 issue / PR: [github.com/luochen1990/secret-guard](https://github.com/luochen1990/secret-guard);
开发指南见 [AGENTS.md](AGENTS.md):

- **Gemini / Ollama codec**: 为这两族补齐 Redact 与跨协议支持 (新增协议只需实现 Reader +
  Writer trait, ~200 行) — 见 `src/codec/AGENTS.md`。
- **Responses 流式保真**: 收敛残余的已知损失 (hosted tools / refusal parts 丢弃、
  reasoning 事件归一化) — 见 [docs/known-limitations.md](docs/known-limitations.md)。
- **更聪明的未知 secret 检测 (NER / 熵打分)**: 疑似扫描器的准确度升级 — 见
  [#257](https://git.lambda.lc/lc-studio/secret-guard/issues/257)。
- **真实 Provider 字段验证**: 面向真实上游的集成测试 profile。

## 文档

- 快速上手全程导览 (首个请求、curl、日志与排障) → [快速上手 (站点)](https://secret-guard.lambda.lc/zh-cn/tutorial-quick-start/)
- 全部配置字段参考 → [docs/configuration.md](docs/configuration.md)
- WebUI 逐页指南 → [WebUI 指南 (站点)](https://secret-guard.lambda.lc/zh-cn/manual-webui/)
- NixOS 部署与凭据注入 → [docs/deployment-nixos.md](docs/deployment-nixos.md)
- 架构与数据流契约 → [docs/design/](docs/design/) (contracts.md)
- 与同类工具的源码级对比 → [docs/comparison.md](docs/comparison.md)
- 开发流程 / 测试策略 / 模块契约 → [AGENTS.md](AGENTS.md)

## License

MIT — 见 [LICENSE](LICENSE)。
