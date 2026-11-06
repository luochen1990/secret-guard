//! axum router 装配与服务启动.
//!
//! # 安全层 (最外层, 所有路由)
//! Host/Origin guard (SEC-7, 防 DNS rebinding + CSRF 纵深) 以最外层 middleware
//! 挂载, 定义与白名单语义见 [`crate::server_host_guard`].
//!
//! # 路由策略
//! - `/`                —— Web UI 入口 (单页 HTML).
//! - `/api/*`           —— Web UI JSON API (未匹配子路径 404, 绝不进 forward).
//! - `/login`, `/oauth2/callback`, `/logout` —— OIDC 认证 (auth 启用 + feature `oidc`).
//! - `/{proto}/{name}`        —— forward (`rest = "/"`).
//! - `/{proto}/{name}/{*rest}`—— forward (含 sub-path).
//! - 其他 —— 404 (不再 catch-all 透传, 避免误转发 + 明确契约).
//!
//! 完整的 URI 分配规划 (顶级保留字 / 命名空间不相交论证) 见 `docs/design/url-layout.md`.
//!
//! # 认证 (可选, 由 `[auth] enabled` 控制; OIDC 部分另受 cargo feature `oidc` 门控, #276)
//!
//! `auth.enabled = false` (默认): 单用户模式, 所有路由无认证 (向后兼容).
//! `auth.enabled = true`: 双轨认证 —
//! - 浏览器 WebUI (`/`, `/api/*`): OIDC Authorization Code + PKCE → cookie session.
//! - SDK 转发 (`/{proto_short}/{name}/*`, proto_short ∈ o/a/g/l/r): 本地 API key (`Authorization: Bearer sg_...`).
//!
//! feature `oidc` (默认关闭) 控制 OIDC 编译: 关闭时 `/login` `/oauth2/callback`
//! `/logout` 路由与 AuthManagerLayer 装配 (`AuthStack` /
//! `build_router_with_auth`) 不存在, `enabled = true` 启动即报错 (提示 rebuild
//! with --features oidc); API key 路径与 `[auth]` 配置解析不受影响. `/api/me`
//! 探针端点例外 — 两形态恒 200 (OIDC 形态走 auth::handlers::me, 单用户形态走
//! `me_single_user`). 详见 `src/auth/mod.rs` 头部.
//!
//! ApiKeyStore 总是构造 (与 `auth.enabled` 无关), 让 WebUI 在单用户模式下也能
//! 管理和预配置 key. `/api/api-keys` CRUD 路由在 `web::router()` 里无条件挂载
//! (不隔离, 见 `src/web/api/apikeys.rs`); `require_api_key` middleware 仅在 auth 启用时挂载
//! 到 forwarding 路径.
//!
//! # 协议简写
//! 完整映射见 [`crate::provider::Protocol::ALL`] (SSOT), 以代码为准.
//!
//! # Shutdown
//! 默认监听 SIGTERM / Ctrl-C, axum 进入 graceful shutdown 期间不再接受新连接,
//! 已建立的连接会等到完成或超时. 信号到达时先置 shutdown flag (watch channel,
//! 见 [`serve`] 装配) 唤醒 `/api/events` 等无限长流, 否则它们会让 drain 挂起.
//! drain 完成后 serve 返回前, 对 usage store 做 Flush 屏障 (writer 线程尾批
//! 落库, USAGE-8 — 契约 FWD-8 / USAGE-8 见 docs/design/contracts.md).
//!
//! # Socket activation (可选, #242 建议②)
//! systemd 环境传入 `LISTEN_FDS` 时, [`serve`] 从 fd 3 接管 systemd 持有的
//! listener 替代自行 bind (服务重启期间新连接在 socket backlog 排队而非被
//! RST). 协议实现与 fail-open 语义见 [`crate::socket_activation`]; 未激活
//! (无环境变量) 的常规部署行为零变化.
//!
//! # 双层状态装配
//! [`serve`] 接收 static + dynamic 两份配置, 在内部:
//! 1. 共享一把 `persist_lock` 给 ProviderTable / SecretTable / ApiKeyStore
//!    (避免并发 RMW 互相覆盖 state.toml).
//! 2. 共享同一份 `Decisions` 给两个表 (因为 decisions 同时含 provider / secret 决策,
//!    任何一方修改都要触发 state.toml 重写).
//!
//! # 内存模型 (SSOT — 缓冲 / 容量上限汇总)
//!
//! secret-guard 的内存上界由以下常量 + 并发度决定. 新增 / 调整任意一项时,
//! 同步更新此表 (SSOT). 每项在自身定义点保留行内注释, 此处提供交叉引用 + 上界贡献分析.
//!
//! | 常量 | 值 | 位置 | 作用 | 上界贡献 |
//! |---|---|---|---|---|
//! | `MAX_REQ_BODY` | 16 MiB | `proxy/mod.rs` | 单请求 body 收集上限 (字节透传前的 `to_bytes` cap) | 16 MiB × 并发请求数 |
//! | `MAX_RESP_BODY_RECORD` | 32 MiB | `proxy/mod.rs` | 单响应 record 累积上限 (**仅 DAG record, 客户端响应无上限**) | 32 MiB × 并发请求数 |
//! | `MAX_BUF` | 16 MiB | `codec/stream.rs` | SSE reassembly 缓冲 (跨协议翻译 / 同协议 restore 路径) | 16 MiB × 并发流 |
//! | `MAX_ERROR_MSG_LEN` | 4 KiB | `proxy/mod.rs` | 错误响应回放 message 截断 | 4 KiB × 失败请求数 (常量小) |
//! | `C5_INTERNAL_RETRIES` | 10_000 | `mock/candidate.rs` | mock 候选生成内部重试链 (safety bound, 防 C5 退化为概率) | CPU 限界, 不占内存 |
//! | `MOCK_PROBE_LIMIT` | 2^20 (prod) / 512 (test) | `redact.rs` | gen_mock_for_ir 的 probing 上限 | CPU 限界, 不占内存 |
//! | `PARSED_SYNC_INTERVAL` | 250 ms | `proxy/recorder.rs` | 流式 parsed view 节流写入间隔 (UX 与锁竞争折中; SSE 通知模式下步进更密) | 时间常量, 不占内存 |
//! | `records_capacity` (ServerConfig) | 1024 (默认, 用户可配) | `config.rs::ServerConfig` → `main.rs` → `serve()` → `ConversationDag::new(max_nodes, ...)` | DAG node 总数上限 (FIFO 淘汰) | ~每 node 几 KB (request/response body + metadata) × records_capacity |
//! | `max_sessions` (硬编码 500) | 500 | `server.rs::serve()` → `ConversationDag::new(_, 500, _)` → `dag::DagInner::max_sessions` | session 总数上限 (安全阀, 防 fork 爆炸) | session 元数据 × 500 (常量小) |
//! | `min_sessions` (硬编码 1) | 1 | 同上 → `dag::DagInner::min_sessions` | session 数下限 (保底, 避免界面清空) | 下限, 非上界 |
//!
//! **最坏情况估算**: 在 N 个并发请求下, 主要内存上界 =
//! N × (16 MiB request + 32 MiB response record + 16 MiB SSE reassembly) ≈ N × 64 MiB
//! + DAG 持有量 (records_capacity × ~10 KB) ≈ 10 MiB (默认 1024). 1000 并发时 ≈ 64 GiB,
//!   远超典型单机内存 — 实践中 LLM 请求远小于 16 MiB cap, 真实占用由 RPS × 平均 body size 决定,
//!   cap 是防御恶意 / 误传大 body 的 safety bound, 不是稳态运行预算.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::Json;
use axum::Router;
use axum::http::StatusCode;
use axum::middleware;
use axum::response::IntoResponse;
use axum::routing::any;
use axum::routing::get;
#[cfg(feature = "oidc")]
use axum::routing::post;
use parking_lot::{Mutex, RwLock};
use tokio::net::TcpListener;
use tower_http::trace::TraceLayer;
use tracing::info;

#[cfg(feature = "oidc")]
use crate::auth::OidcBackend;
use crate::auth::{ApiKeyStore, AuthConfig};
use crate::dag::ConversationDag;
use crate::provider::{Provider, ProviderTable};
use crate::proxy::{forward, forward_no_rest};
use crate::secrets::{SecretEntry, SecretTable};
use crate::server_host_guard::{self, HostGuard};
use crate::state::{AppState, NO_STORE};
use crate::web;

/// 构建 [`TraceLayer`] (SEC-3 加固: 显式限定 span 字段, 不记录 headers).
///
/// **为什么用宏而非函数**: `TraceLayer::new_for_http().make_span_with(closure)` 返回
/// `TraceLayer<DefaultClass, RequestBody, DefaultMakeSpan, ...>` 的复合泛型类型, 显式
/// 写出签名既冗长又脆弱 (随 tower-http 版本变). 宏在调用点展开, 让 `.layer(trace_layer!())`
/// 保持简洁且类型自动推断. 这是 Rust 生态对 "返回复杂泛型 layer" 的惯用取舍.
///
/// **为什么需要显式 `make_span_with`**:
/// `tower_http::trace::TraceLayer::new_for_http()` 的默认 `MakeSpan` 在不同版本间
/// 行为不一致 (0.6 默认不记 headers, 但未来升级可能改变). Authorization / x-api-key /
/// cookie 等 header 一旦进入 tracing span, 会通过 tracing subscriber 落到日志,
/// 构成 SEC 红线 (与 [`crate::proxy::helpers::redact_headers`] 在 record 侧的脱敏职责对应,
/// 本宏守护 span 侧, 同属 SEC-3 "assert/panic/log 不泄漏 secret" 的实现 — 防止敏感
/// header 经 tracing span 泄露到日志). 显式 `make_span_with` 把 "只记 method/uri/version"
/// 这条不变量固化在代码里, 升级 tower-http 时无需复核默认行为是否变更.
///
/// 不在此处记录的字段:
/// - **headers** (含 Authorization / x-api-key / x-goog-api-key / cookie / set-cookie)
/// - **request body** / **response body** (不会进 span)
macro_rules! trace_layer {
    () => {
        TraceLayer::new_for_http().make_span_with(|request: &axum::http::Request<_>| {
            // SEC-3: 字段白名单 — 见宏 doc (不在此处记 headers/body).
            // SEC-3: 只记 path 不记完整 uri — query 可能携带 key/token 类敏感
            // 参数, 一律丢弃 (契约边界见 contracts.md SEC-3
            // `prop_trace_span_no_query_string`).
            tracing::info_span!(
                "http.request",
                method = %request.method(),
                path = %request.uri().path(),
                version = ?request.version(),
            )
        })
    };
}

/// 构建 axum Router (单用户模式, 无认证).
///
/// 这是 `auth.enabled = false` 时的入口, 与旧版完全兼容; **无 `oidc` feature 的
/// 二进制中这是唯一装配路径** (feature gate, #276 — `enabled = true` 在
/// `AuthConfig::validate` 就被 fail-fast 拒绝, 见 `src/auth/mod.rs` 头部).
/// `guard`: Host/Origin 校验白名单 (SEC-7, 由 [`crate::server_host_guard`] 定义;
/// 调用方需用与实际监听 port 一致的 [`HostGuard::new`] 构造 — 测试 spawn 时
/// 从已 bind 的 listener 取 port).
pub fn build_router(state: AppState, guard: HostGuard) -> Router {
    finish_router(
        Router::new()
            .merge(web::router())
            .route("/api/me", get(me_single_user))
            .route("/api/{*rest}", any(web::not_found))
            .merge(forward_router())
            .with_state(state),
        guard,
    )
}

/// `/api/me` 单用户形态: 无账号系统, 一切请求即主人 — 恒 200.
///
/// 该端点是外部监控 (gatus) 的公开探针, 契约为**两形态恒 200**: OIDC 形态由
/// [`crate::auth::handlers::me`] 承接 (未登录 `authenticated:false`), 本 handler
/// 兜住单用户形态 — 曾缺失导致无 auth 的 host 监控恒 404 (2026-10-13).
async fn me_single_user() -> impl IntoResponse {
    (
        StatusCode::OK,
        NO_STORE,
        Json(serde_json::json!({"authenticated": true})),
    )
}

/// 构建 axum Router (带认证).
///
/// `auth_stack` 由 [`serve`] 在启用认证时构造.
#[cfg(feature = "oidc")]
pub fn build_router_with_auth(state: AppState, auth_stack: AuthStack, guard: HostGuard) -> Router {
    finish_router(
        build_router_with_auth_layers(state, auth_stack, forward_router()),
        guard,
    )
}

/// Forward router: proto 简写参数路由 (两档装配共用).
///
/// 首段 proto 简写 (o/a/g/l/r) 由 dispatch 校验; 顶级保留字 (api/login/logout/oauth2)
/// 的静态路由优先于本参数路由, 二者天然不相交 (见 docs/design/url-layout.md).
fn forward_router() -> Router<AppState> {
    Router::new()
        .route("/{proto}/{name}", any(forward_no_rest))
        .route("/{proto}/{name}/{*rest}", any(forward))
}

/// state 目录内的运行时工件路径 (**固定名**, 不带 config stem): usage SQLite 库
/// (`usage.sqlite3`, 设计 §4) 与 models.dev 定价缓存 (`pricing.json`, 原样落盘
/// 供冷启动读回).
///
/// 为什么挂 state 目录而非 config 目录, 且不用 config 文件名做 stem:
/// - 部署形态中 static config 常在只读位置 (nixos 模块: /nix/store), state
///   目录才是部署声明的唯一可写域 (systemd StateDirectory). 旧实现派生 config
///   同目录, 令 usage 库打开恒失败 → 恒降级 `:memory:`, 统计重启即丢
///   (2026-09-12 home-pc 生产事故).
/// - nix store 文件名含内容 hash (内容变更即变), 做 stem 会令每次 rebuild
///   切到一个新的空库文件, 持久化名存实亡.
/// - state 目录即实例身份 (一目录一实例), 工件无需 config 前缀消歧.
///
/// standalone: state 默认在 config 旁 (main.rs default_state_path), 旧
/// `<stem>.usage.sqlite3` 不自动迁移, 首启前手动改名即可.
fn state_dir_artifact(state_path: &Path, file_name: &str) -> PathBuf {
    // parent 为空目录 (裸文件名 state) 时 join 即裸文件名 — PathBuf::push 对空
    // buffer 直接追加, 不引入 "./" 前缀.
    state_path.parent().unwrap_or(Path::new("")).join(file_name)
}

/// 内部: 无认证装配的公共收尾 — trace + Host/Origin guard 统一叠加 (后挂者为最外层).
///
/// guard 对任何装配分支 (本函数与 [`build_router_with_auth_layers`] 的结果) 恒为
/// 最外层是 SEC-7 不变量, 结构性保证而非各分支自行记得.
/// 403 拒绝发生在认证 / trace 之前 (guard 内自带 WARN 日志, 保证可观测).
fn finish_router(router: Router, guard: HostGuard) -> Router {
    router
        .layer(trace_layer!())
        .layer(middleware::from_fn_with_state(
            guard,
            server_host_guard::guard,
        ))
}

/// 认证层的完整装配状态 (启用认证时由 serve 构造).
#[cfg(feature = "oidc")]
pub struct AuthStack {
    pub backend: OidcBackend,
    pub api_keys: ApiKeyStore,
    /// session cookie Secure flag (来自 `[auth] secure_cookie`).
    pub secure_cookie: bool,
}

/// 构建带认证的 router (feature `oidc`, #276 — 默认档无此函数).
///
/// - WebUI 路由: OIDC session guard (login_required).
/// - 转发路由: API key middleware (require_api_key).
/// - 登录路由 (/login, /callback, /logout): 公开 (不需要认证).
/// - trace / Host guard 由 finish_router 在本函数结果之外统一叠加.
#[cfg(feature = "oidc")]
fn build_router_with_auth_layers(
    state: AppState,
    auth: AuthStack,
    forward_router: Router<AppState>,
) -> Router {
    use axum_login::AuthManagerLayerBuilder;

    let AuthStack {
        backend,
        api_keys,
        secure_cookie,
    } = auth;
    let auth_state = crate::auth::handlers::AuthState {
        backend: backend.clone(),
        api_keys: api_keys.clone(),
    };

    // 公开路由 (login/callback/logout/me): 不挂 login_required guard.
    // AuthState 通过 Extension 注入 (与 AppState 的 State 槽位正交).
    // me handler 不需要 AuthState, 只需要 AuthSession.
    let webui_public: Router<AppState> = Router::new()
        .route(
            "/login",
            get(crate::auth::handlers::login_start).post(crate::auth::handlers::login_start),
        )
        .route(
            "/oauth2/callback",
            get(crate::auth::handlers::oauth_callback),
        )
        .route("/logout", post(crate::auth::handlers::logout))
        .route("/api/me", get(crate::auth::handlers::me))
        .layer(axum::Extension(auth_state));

    // 受保护路由: WebUI, 需要 login_required guard + AppState.
    // 注: /api/api-keys CRUD 不在此处挂载 — 见 `web::router()` (无条件挂载, 不隔离用户).
    let webui_protected: Router<AppState> = web::router().route_layer(axum_login::login_required!(
        OidcBackend,
        login_url = "/login"
    ));

    // 转发路由: 应用 API key middleware.
    // from_fn_with_state 在 layer 层注入 ApiKeyStore, 不改变 Router 的 state 类型.
    let forward_protected = forward_router.route_layer(middleware::from_fn_with_state(
        api_keys,
        crate::auth::require_api_key,
    ));

    // session + auth layer (应用于整个 app).
    let session_layer = crate::auth::build_session_layer(secure_cookie);
    let auth_layer = AuthManagerLayerBuilder::new(backend, session_layer).build();

    Router::new()
        .merge(webui_public)
        .merge(webui_protected)
        // /api/{*rest} 兜底在 login_required 之外 (有意): 未登录的未知 /api/* 路径
        // 直接 404 而非 307 — 兜底作为 SEC-6 安全网应在任何认证状态下工作.
        .route("/api/{*rest}", any(web::not_found))
        .merge(forward_protected)
        .with_state(state)
        .layer(auth_layer)
}

/// 构造 reqwest 客户端 (与上游连接复用).
///
/// gzip/brotli/deflate 自动解压由 Cargo.toml 的 reqwest features 控制 —
/// 启用 feature 后 reqwest 自动解压并剥除 content-encoding header,
/// 无需在 builder 上调 `.gzip(true)` (调了反而是冗余).
///
/// `connect_timeout`: DNS+TCP+TLS 握手超时. `None` = 无限 (向后兼容, 不建议;
/// 上游网络异常时会永久 hang). 由 `[server] upstream_connect_timeout_secs` 配置.
///
/// TCP keepalive: 上游连接的**活性判官** (2026-09-23 裁决, 与应用层超时的职责分工).
/// prefill / 思考期连接完全空闲, 恰是探测的理想战场 — 网络分区 / NAT 黑洞下
/// 探测包无响应, 内核在亚分钟级 (~45s: idle 15s + Linux TCP_USER_TIMEOUT 30s)
/// 判死连接 → `send()`/读流返回网络错误 → 502; 活着的慢连接永不误伤. 顺带
/// keepalive 流量刷新 NAT 表项, 防 prefill 期间被中间设备静默淘汰. 应用层超时
/// (响应头两档 / stream_idle) 只兜 "进程活着但死锁" 的极端残留 (keepalive 探测
/// 的是对端内核协议栈, 探测不了应用层), 默认已放宽为 3600s 兜底.
/// 显式设置跨平台的 keepalive 三项参数, 避免依赖 reqwest 默认值漂移.
/// reqwest 0.12.28 仅在 Android/Fuchsia/Linux 默认设置 TCP_USER_TIMEOUT 30s;
/// macOS 无对应 builder 方法, 故不显式调用. 升级 reqwest 时须复核此默认值.
pub fn build_upstream_client(connect_timeout: Option<Duration>) -> anyhow::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(concat!("secret-guard/", env!("CARGO_PKG_VERSION")))
        .tcp_keepalive(Duration::from_secs(15))
        .tcp_keepalive_interval(Duration::from_secs(15))
        .tcp_keepalive_retries(3);
    if let Some(t) = connect_timeout {
        builder = builder.connect_timeout(t);
    }
    builder.build().context("failed to build upstream client")
}

/// 启动服务. 阻塞直到 shutdown 信号到达且 drain 完成.
///
/// - `static_providers` / `static_secrets`: 来自 `secret-guard.toml`, 进程内只读.
/// - `dyn_state`: 来自 `secret-guard.state.toml`, 拆为 dynamic 列表 + decisions.
/// - `state_path`: state.toml 的写回路径.
/// - `auth_config`: 认证配置 (来自 static config 的 `[auth]` 段).
/// - `redact_config`: 脱敏配置 (来自 static config 的 `[redact]` 段, 整段传入 —
///   各字段的 AppState 去向与消费点见 [`AppState`] 的字段
///   注释: `global_mock_prefix` / `on_probe_exhausted` / `on_unsupported_protocol` /
///   `on_fallback_restore` / `redacted_headers`, 后者经
///   `state::normalize_redacted_headers` 归一化 (trim + lowercase, 空串条目跳过)
///   后供请求/响应两侧 record 记录点的 header 脱敏与硬编码黑名单并集生效, SEC-4).
/// - `upstream_timeouts`: 来自 static config 的 `[server] upstream_*_timeout_secs`,
///   存入 AppState 供 forward 路径给 send().await / stream chunk 加超时保护
///   (防上游网络异常时 record 永久 pending).
/// - `privacy_scan_config`: 来自 static config 的 `[privacy_scan]` 段 (#257 S0.5,
///   静态档位 — `batch` 时在此构造扫描器并 spawn 后台 task; 语义见
///   `src/privacy.rs` 头部).
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    host: &str,
    port: u16,
    records_capacity: usize,
    static_providers: Vec<Provider>,
    static_secrets: Vec<SecretEntry>,
    mut dyn_state: crate::config::DynamicState,
    state_path: PathBuf,
    config_path: PathBuf,
    auth_config: AuthConfig,
    redact_config: crate::config::RedactConfig,
    upstream_timeouts: crate::config::UpstreamTimeouts,
    usage_config: crate::config::UsageConfig,
    privacy_scan_config: crate::config::PrivacyScanConfig,
    allowed_domains: Vec<String>,
) -> anyhow::Result<()> {
    let crate::config::RedactConfig {
        global_mock_prefix,
        on_probe_exhausted,
        on_unsupported_protocol,
        on_fallback_restore,
        redacted_headers,
    } = redact_config;
    auth_config.validate().map_err(|e| anyhow::anyhow!(e))?;

    let upstream = build_upstream_client(upstream_timeouts.connect)?;
    // rt-push: ① DAG 变更通知通道由 `ConversationDag::new` 内建 (always-on,
    // `GET /api/events` 的数据源, 见 dag 模块 "变更通知" 节); ② shutdown flag —
    // 置 true 时 SSE 等无限长流经 take_until 结束 (见下方 with_graceful_shutdown).
    let dag = ConversationDag::new(records_capacity, 500, 1);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    // 跨表共享: persist_lock 串行整个 RMW, decisions 是同一份 mutable map.
    let persist_lock = Arc::new(Mutex::new(()));

    // 悬空 decision prune (CFG-6): 清除 state.toml 中指向已不存在 static id 的
    // decision 条目, 防 "static id 复活后静默继承旧 decision" (如 disabled →
    // WebUI 条目消失无提示)。必须在 decisions 装入 Arc 前做 (此后只读语义)。
    let provider_ids: std::collections::HashSet<String> =
        static_providers.iter().map(|p| p.id.clone()).collect();
    let secret_ids: std::collections::HashSet<String> =
        static_secrets.iter().map(|s| s.id.clone()).collect();
    let pruned = crate::config::prune_dangling_decisions(
        &mut dyn_state.decisions,
        &provider_ids,
        &secret_ids,
    );
    if !pruned.is_empty() {
        for (kind, id) in &pruned {
            tracing::warn!(
                kind = kind,
                id = %id,
                "pruned dangling decision (static id no longer exists)"
            );
        }
        // 启动期单线程 (表未构造, 无并发写), 整文件重写不走 persist_lock。
        // 失败仅 WARN 不阻塞启动: 内存 decisions 已清理, 本次运行正确;
        // 磁盘残留下次启动会被再次 prune (state.toml 本就"永远可丢弃重置")。
        match dyn_state
            .to_toml()
            .and_then(|text| crate::config::atomic_write(&state_path, &text))
        {
            Ok(()) => {}
            Err(e) => tracing::warn!(
                error = ?e,
                "state.toml rewrite after decision prune failed; dangling entries persist on disk"
            ),
        }
    }

    let decisions = Arc::new(RwLock::new(dyn_state.decisions));

    let secret_table = SecretTable::with_persist_lock(
        static_secrets,
        dyn_state.secrets,
        decisions.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );

    // API key store: 总是构造, 不依赖 auth.enabled.
    // 设计: /api/api-keys CRUD 无条件挂载 (不隔离, 只认证); 见 web::router().
    // - auth 关闭 (单用户模式): store 用于 WebUI 管理 key (签发的 key 暂时无消费方,
    //   因为 forwarding 路径的 require_api_key middleware 不挂载, 但数据可预先配置好).
    // - auth 启用: store 同时服务于 WebUI 管理 + forwarding middleware 鉴权.
    let api_keys = ApiKeyStore::new(
        &auth_config.api_keys,
        &config_path,
        dyn_state.api_keys.clone(),
        dyn_state.api_keys_disabled.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );
    let provider_table = ProviderTable::with_persist_lock(
        static_providers,
        dyn_state.providers,
        decisions,
        state_path.clone(),
        persist_lock.clone(),
    );

    // #179 可选加固: 启动时对 merged provider 视图做路由环检查, 每环一条 WARN.
    // 漏网来源 = 手改 state.toml / 并发 upsert TOCTOU (`would_cycle` 检查与
    // 落库非同一临界区), 否则要等首个请求 503 才暴露 (可观测性弱).
    // 不阻塞启动: 环只影响这些 router 的请求 (`resolve_route` 503 兜底),
    // state.toml 永远可删除重置 — fail-fast 会把可恢复状态变成启动死锁.
    for cycle in provider_table.find_cycles() {
        tracing::warn!(
            cycle = ?cycle,
            "router provider cycle detected (hand-edited state.toml or concurrent upsert?); requests to these routers will 503"
        );
    }

    // #257 S0.5 + R3 组开关: 运行时态先构造 (state.toml 恢复 + 与两表共享
    // persist_lock); batch 档把位掩码句柄喂给扫描器 (后台 task 与 alerts
    // 视图共享读, 读多写少零锁竞争). off → 零开销空壳 (组开关读端点仍可用).
    let privacy_scan_groups = crate::state::PrivacyScanGroups::new(
        &dyn_state.privacy_scan_groups,
        state_path.clone(),
        persist_lock.clone(),
    );
    let privacy_scan = match privacy_scan_config.mode {
        crate::config::PrivacyScanMode::Off => crate::privacy::PrivacyScanner::disabled(),
        crate::config::PrivacyScanMode::Batch => {
            crate::privacy::PrivacyScanner::new(privacy_scan_groups.mask_handle())
        }
    };

    // usage store 先独立构造 (USAGE-8): AppState 持 clone, 本函数在 drain 完成后
    // 持原 handle 做 Flush 屏障 (writer 线程尾批落库), 防 AppState 随 router
    // move 进 axum::serve 后失去访问点.
    let usage_store = Arc::new(crate::usage::UsageStore::open(
        &usage_config,
        &state_dir_artifact(&state_path, "usage.sqlite3"),
    ));
    let proxy = AppState {
        upstream,
        providers: provider_table,
        dag,
        secrets: secret_table,
        api_keys: api_keys.clone(),
        auth_enabled: auth_config.enabled,
        global_mock_prefix: Arc::from(global_mock_prefix),
        on_probe_exhausted,
        on_unsupported_protocol,
        on_fallback_restore,
        redacted_headers: crate::state::normalize_redacted_headers(&redacted_headers),
        upstream_timeouts,
        model_lists: Arc::new(crate::proxy::ModelListCache::new()),
        usage: usage_store.clone(),
        pricing: Arc::new(crate::usage::PricingCache::new(
            usage_config.pricing_url.clone(),
            std::time::Duration::from_secs(usage_config.pricing_refresh_secs.max(60)),
            state_dir_artifact(&state_path, "pricing.json"),
            crate::usage::price_overrides_from_config(&usage_config.pricing_override),
        )),
        pools: crate::pool::PoolStates::new(),
        // B2 详细日志开关: 初始值来自 state.toml (DynamicState.audit_capture),
        // 与两表 / apikey store 共享同一把 persist_lock (PUT /api/settings 的
        // RMW 持久化与其他写者互斥).
        audit_capture: crate::state::AuditCapture::new(
            dyn_state.audit_capture,
            state_path.clone(),
            persist_lock.clone(),
        ),
        // #257 S0.5: 静态档位装配 (scanner + 组开关在上面构造; batch 档后台
        // task 已 spawn, off 档空壳).
        privacy_scan,
        privacy_scan_groups,
        shutdown: shutdown_rx,
    };

    // v2 池调度 worker (POOL-7/8): supervisor 为启用了任一 v2 特性 (telemetry /
    // keep_alive) 的 pool 保障一个后台 worker (轮询 monitor + 续窗 kick, 语义
    // SSOT = `crate::pool_telemetry` 头部). 全部 pool 未启用时零 task 零行为
    // 变化; worker 共享 proxy 的 client / 配置表 / 状态机 / shutdown 通道.
    crate::pool_telemetry::spawn_pool_workers(
        proxy.providers.clone(),
        proxy.pools.clone(),
        proxy.upstream.clone(),
        proxy.shutdown.clone(),
    );

    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .with_context(|| format!("invalid listen address {host}:{port}"))?;
    // listener 来源二选一 (#242 建议②): systemd socket activation 传入的 listener
    // (服务重启期间 systemd 持有端口, 新连接进 backlog 排队而非被 RST — 详见
    // `crate::socket_activation` 头部) 优先接管; 未激活时正常 bind (fail-open,
    // 无环境变量的常规部署行为零变化).
    let listener = match crate::socket_activation::take_systemd_listener() {
        Some((std_listener, laddr)) => {
            // 配置漂移 WARN (SEC-6 纵深): port 不等, 或配置 host 为 IP 字面量且与
            // 实际监听 IP 不等 (如 socket unit ListenStream 省略 host 时 systemd 绑
            // 通配地址, 意外暴露 LAN — "配置意图 vs 实际" 需显式对照才能发现);
            // hostname 形态不比较 (解析语义超出此处职责).
            if laddr.port() != port
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip != laddr.ip())
            {
                tracing::warn!(
                    configured = format!("{host}:{port}"),
                    actual = %laddr,
                    "socket activation: listener addr differs from configured; using actual listener (ListenStream drift?)"
                );
            }
            info!(
                addr = %laddr,
                "socket activation: using systemd-passed listener (#242)"
            );
            TcpListener::from_std(std_listener).with_context(|| {
                format!("failed to register systemd listener {laddr} with tokio")
            })?
        }
        None => bind_listener(addr).await?,
    };
    // 实际监听 addr (bind 后取 — 配置 port=0 时 OS 分配临时端口, 配置值不可用;
    // socket activation 时为 systemd 传入 listener 的实际 addr): shadow 配置推导
    // 值, 让下方 listening 日志与 Host guard / OIDC redirect 派生 (listen_port)
    // 共用同一事实源.
    let addr = listener.local_addr().expect("bound listener has addr");
    let listen_port = addr.port();
    let host_guard = HostGuard::new(host, listen_port).allow_domains(&allowed_domains);

    // 条件化: 启用认证时构造 AuthStack, 否则单用户模式.
    // 无 oidc feature 的二进制只有单用户路径 — `auth_config.validate()` 已在
    // 函数入口把 `enabled = true` fail-fast 拒绝 (feature gate, #276), 到这里
    // enabled 恒为 false.
    #[cfg(feature = "oidc")]
    let app = if auth_config.enabled {
        let oidc_cfg = auth_config
            .oidc
            .as_ref()
            .expect("validated: enabled=true implies oidc exists");

        // 读取 client_secret (若配了 client_secret_file).
        let client_secret = match &oidc_cfg.client_secret_file {
            Some(path) => Some(
                std::fs::read_to_string(path)
                    .map_err(|e| {
                        anyhow::anyhow!("read client_secret_file {}: {e}", path.display())
                    })?
                    .trim()
                    .to_string(),
            ),
            None => None,
        };

        // redirect_url: 显式配置优先, 否则由 host + 实际监听 port 派生 (port=0
        // 时配置值会派生 http://host:0 — 浏览器实际访问的是真实端口).
        let redirect_url = oidc_cfg
            .redirect_url
            .clone()
            .unwrap_or_else(|| format!("http://{host}:{listen_port}/oauth2/callback"));

        info!(
            issuer = %oidc_cfg.issuer_url,
            client_id = %oidc_cfg.client_id,
            "OIDC auth enabled, discovering IdP metadata..."
        );

        let backend = OidcBackend::discover(
            &oidc_cfg.issuer_url,
            &oidc_cfg.client_id,
            client_secret,
            &redirect_url,
        )
        .await
        .map_err(|e| anyhow::anyhow!("OIDC initialization failed: {e}"))?;

        // api_keys 已在 auth 分支外构造 (与 AppState 共享同一份).
        let auth_stack = AuthStack {
            backend,
            api_keys,
            secure_cookie: auth_config.secure_cookie,
        };
        build_router_with_auth(proxy, auth_stack, host_guard)
    } else {
        build_router(proxy, host_guard)
    };

    // 默认档 (无 oidc feature) 的唯一装配路径.
    #[cfg(not(feature = "oidc"))]
    let app = build_router(proxy, host_guard);

    #[cfg(feature = "oidc")]
    let auth_mode = if auth_config.enabled {
        "OIDC"
    } else {
        "single-user"
    };
    #[cfg(not(feature = "oidc"))]
    let auth_mode = "single-user";
    info!(%addr, %auth_mode, ?state_path, "secret-guard listening (Ctrl-C to stop)");
    // graceful shutdown 两段: 信号到达 → 置 shutdown flag (唤醒 /api/events
    // 等无限长流, 见 api/events.rs) → 进入 drain。不先唤醒的话, 存活的 SSE
    // 连接会让 with_graceful_shutdown 永等 (挂起).
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        })
        .await
        .context("axum serve failed")?;
    // USAGE-8 尾批落库屏障: 到这里 drain 已完成 — 在途请求的 usage/redact 事件
    // 已全部 record 进 writer channel, Flush 屏障保证 writer 落库后才返回; 否则
    // 进程退出与 detached writer 线程竞态, 尾批可丢 (窗口窄但真实). 屏障有界
    // (5s, 见 UsageStore::flush) 且 best-effort: 失败/超时 WARN 后照常退出 —
    // usage 是增强功能, 不阻塞关停. spawn_blocking: flush 内部是阻塞 recv.
    match tokio::task::spawn_blocking(move || usage_store.flush()).await {
        Ok(true) => info!("usage store drained at shutdown"),
        Ok(false) => tracing::warn!(
            "usage store flush barrier not passed at shutdown (writer exited or timeout); tail events may be lost"
        ),
        Err(e) => tracing::warn!(error = %e, "usage store flush task failed at shutdown"),
    }
    Ok(())
}

/// 绑定监听端口, 失败时把 OS 错误 (事实) 放在首行、把猜测性提示降为 hint (#164 子项 4).
///
/// 历史文案 `bind {addr} failed: is another secret-guard already running?` 把猜测当
/// 首行事实 — 实际占用者可以是任意进程 (实测 python 占位脚本即触发). 现在首行只
/// 陈述事实 (bind 失败 + OS 错误的完整 Display, 如 "Address already in use (os error 98)"),
/// 猜测性排查提示作为 hint 行附注且明确标示为猜测.
async fn bind_listener(addr: SocketAddr) -> anyhow::Result<TcpListener> {
    TcpListener::bind(addr).await.map_err(|e| {
        anyhow::anyhow!(
            "bind {addr} failed: {e}\n  \
             hint: the port may be taken by another process (perhaps another \
             secret-guard instance?); check with `ss -ltnp | grep :{port}` or \
             pick another port (--port flag or [server] port in config)",
            port = addr.port(),
        )
    })
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("install ctrl_c handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received Ctrl-C, shutting down"),
        _ = terminate => info!("received SIGTERM, shutting down"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #164 子项 4: 端口被占时首行陈述事实 ("Address already in use"), 不再断言式猜测.
    /// 猜测只允许出现在 hint 行 (且仅作为附注, 不进 anyhow Caused by 链的首行).
    #[tokio::test]
    async fn bind_error_reports_fact_first_guess_as_hint() {
        // 真占一个端口 (持有 listener 不 drop), 再绑同端口 → AddrInUse.
        let holder = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = holder.local_addr().unwrap();
        let err = bind_listener(addr).await.unwrap_err();
        let msg = format!("{err:#}");
        let first_line = msg.lines().next().unwrap_or_default();
        // 事实: 首行含 bind + 地址 + OS 错误 Display.
        assert!(first_line.contains("bind"), "first line: {first_line}");
        assert!(
            first_line.contains(&addr.to_string()),
            "first line: {first_line}"
        );
        assert!(
            first_line.contains("Address already in use"),
            "first line must state the OS fact: {first_line}"
        );
        // 不再把猜测当事实: 首行不得含猜测性问句 (它只允许出现在 hint 行).
        assert!(
            !first_line.contains("already running"),
            "first line must not assert a guess: {first_line}"
        );
        // hint: 猜测性提示存在且明确标示为猜测.
        assert!(msg.contains("hint:"), "full message: {msg}");
        assert!(
            msg.contains("another process (perhaps another secret-guard instance?)"),
            "guess must be explicitly marked as a guess: {msg}"
        );
    }

    /// SEC-3: trace span 只记 path, 不记 query — query 可能携带
    /// key/token 类敏感参数. 本测试锁定 "取 path 后不含 '?'" 的性质, 宏调用处
    /// (trace_layer!) 依赖该性质丢弃 query.
    #[test]
    fn trace_span_no_query_string() {
        let uri: axum::http::Uri = "/v1/chat/completions?api-key=sk-secret&x=1"
            .parse()
            .unwrap();
        let path = uri.path();
        assert_eq!(path, "/v1/chat/completions");
        assert!(!path.contains('?'), "path must not carry query: {path}");
    }

    // ─── 运行时工件路径派生: 跟随 state 目录 (固定名) ─────────────────────
    //
    // 回归 2026-09-12 home-pc 生产事故, 根因详见 state_dir_artifact docstring.
    // config 无关性由函数签名固定 (不接收 config 参数), 无需运行时断言.
    #[test]
    fn runtime_artifacts_follow_state_dir_with_fixed_name() {
        let state = Path::new("/var/lib/secret-guard/state.toml");
        assert_eq!(
            state_dir_artifact(state, "usage.sqlite3"),
            PathBuf::from("/var/lib/secret-guard/usage.sqlite3"),
            "usage 库必须落 state 目录且用固定名 (StateDirectory 可写域)"
        );
        assert_eq!(
            state_dir_artifact(state, "pricing.json"),
            PathBuf::from("/var/lib/secret-guard/pricing.json"),
            "定价缓存同一规则 (同类运行时可写工件)"
        );
    }

    #[test]
    fn runtime_artifacts_bare_state_path_derives_cwd_relative() {
        // 相对裸文件名 state (无目录成分): 产物也落裸文件名 (cwd 相对), 不引入
        // 冗余 "./" 前缀.
        assert_eq!(
            state_dir_artifact(Path::new("state.toml"), "usage.sqlite3"),
            PathBuf::from("usage.sqlite3")
        );
    }
}
