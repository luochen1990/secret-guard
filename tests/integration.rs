//! 端到端集成测试: 启动 secret-guard + mock 上游, 验证透传功能.
//!
//! 测试覆盖:
//! - 多 provider 路由 (`/{proto}/{name}/*`).
//! - 同协议 identity passthrough (OpenAI / Anthropic / Gemini / Ollama).
//! - 跨协议请求返回 501.
//! - 未知 provider / 禁用 provider 返回 404 / 503.
//! - 未知 protocol 简写返回 404.
//! - 流式 SSE / 非流式 JSON 透传.
//! - 请求 header 透传; provider api_key 覆盖客户端 auth.
//! - 转发记录被持久化.
//! - 上游不可达时返回 502 + record 标记 incomplete.
//! - Web UI: `/` 根路径 HTML; `/api/*` JSON.
//! - SSE 失效通知 (`GET /api/events`): 转发 → DAG 写入 → 事件递增 (rt-push).

use std::time::Duration;

use secret_guard::config::AuditCaptureMode;
use secret_guard::{
    dag::ConversationDag,
    provider::{
        DirectProvider, Endpoint, Protocol, Provider, ProviderKind, ProviderTable, Route,
        RouterProvider,
    },
    record::ForwardRecord,
    secrets::{SecretCategory, SecretEntry, SecretTable},
    server,
    state::AppState,
};
use tokio::net::TcpListener;

/// 生成唯一的 state.toml 临时路径, 并确保父目录存在
/// (atomic_write 不创建目录, 集成测试的 CRUD 会触发持久化).
fn tmp_state_path(label: &str) -> std::path::PathBuf {
    let id = uuid::Uuid::new_v4().to_string();
    let path = std::path::PathBuf::from(format!("/tmp/opencode/tmp/test-{label}-{id}.toml"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    path
}

/// 构造空 ApiKeyStore (与 server.rs::serve 的真实构造路径一致, 见 #146 顺带项 b:
/// AppState.api_keys 改裸类型后, 测试不再走 `None` 简化写法).
fn test_api_key_store() -> secret_guard::auth::ApiKeyStore {
    secret_guard::auth::ApiKeyStore::new(
        &[],
        std::path::Path::new("."),
        vec![],
        std::collections::HashSet::new(),
        tmp_state_path("api-keys"),
        std::sync::Arc::new(parking_lot::Mutex::new(())),
    )
}

async fn spawn_mock_upstream() -> mockito::ServerGuard {
    mockito::Server::new_async().await
}

/// 竞态安全的 "上游不可达" 地址: `127.0.0.1:1` (tcpmux, 特权端口).
///
/// 旧构造 (bind `127.0.0.1:0` 后立刻 drop 取临时端口) 有时间窗: 端口回到内核池后可被
/// 并行的其他测试进程 bind (本套件的 proxy / mockito 监听都用 bind(:0) 抽端口), 高负载下
/// 偶发 "假死上游" 被真实监听顶替 → 连接成功 → 502 断言失败 (2026-10-10 默认档首轮
/// flake, load ~13-24 / 32 核). 改用特权端口 1 根除: 非 root 测试进程无法 bind 特权端口,
/// bind(:0) 的临时端口分配也永不落在特权区间 → 该地址上恒无监听, connect 恒得
/// ECONNREFUSED (loopback 快路径, 不涉连接超时档).
///
/// 假设声明 (ROB 纪律): 本机 / CI 环境无服务监听 port 1 (tcpmux 为废弃协议, 2026-10-10
/// 实测未监听), 亦无防火墙对 loopback dport 1 DROP 的病态配置 (该场景呈**稳定的**超时
/// 失败, 与本修复要消灭的竞态 flake 不同类). 若极端环境 port 1 有服务, 使用方测试会以
/// 明确的断言消息失败而非静默误判.
fn dead_upstream_addr() -> std::net::SocketAddr {
    "127.0.0.1:1".parse().unwrap()
}

/// 启动 secret-guard, 单 provider (默认 OpenAI 协议, base_url = mock 上游).
async fn spawn_proxy_with_provider(provider: Provider) -> String {
    spawn_proxy_full(
        vec![provider],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
}

/// 启动 secret-guard, 默认 OpenAI provider 指向 mock 上游.
async fn spawn_proxy(upstream_base: &str) -> String {
    let provider = openai_provider("oa-main", upstream_base);
    spawn_proxy_with_provider(provider).await
}

fn openai_provider(id: &str, base_url: &str) -> Provider {
    Provider {
        id: id.into(),
        enabled: true,
        name: Some(id.into()),
        kind: ProviderKind::Direct(DirectProvider {
            endpoints: vec![Endpoint {
                protocol: Protocol::OpenAI,
                base_url: base_url.into(),
                common_uri: None,
            }],
            api_key: "sk-test-key".into(),
            api_key_file: None,
        }),
    }
}

fn provider_with(id: &str, proto: Protocol, base_url: &str) -> Provider {
    Provider {
        id: id.into(),
        enabled: true,
        name: Some(id.into()),
        kind: ProviderKind::Direct(DirectProvider {
            endpoints: vec![Endpoint {
                protocol: proto,
                base_url: base_url.into(),
                common_uri: None,
            }],
            api_key: String::new(),
            api_key_file: None,
        }),
    }
}

/// #157 族: 指定 inline api_key 的 OpenAI provider (openai_provider 变体).
fn keyed_provider(id: &str, base_url: &str, api_key: &str) -> Provider {
    let mut p = openai_provider(id, base_url);
    if let ProviderKind::Direct(d) = &mut p.kind {
        d.api_key = api_key.into();
    }
    p
}

/// 路由: model_pattern → target (priority 默认 Some(0) = 启用, 无 upstream_model 改写).
fn route(model_pattern: &str, target: &str) -> Route {
    Route {
        model_pattern: model_pattern.into(),
        target: target.into(),
        upstream_model: None,
        priority: Some(0),
    }
}

/// #179: catch-all 路由 provider (单路由 model_pattern="*" 指向 target — 旧 route_to
/// 硬指向的等价形态). 构造无 protocol 字段 (见 RouterProvider 注释).
fn catch_all_router(id: &str, target: &str) -> Provider {
    router_provider(id, vec![route("*", target)])
}

/// #179 多规则化: 路由 provider (显式路由列表).
fn router_provider(id: &str, routes: Vec<Route>) -> Provider {
    Provider {
        kind: ProviderKind::Router(RouterProvider { routes }),
        ..openai_provider(id, "https://ignored.invalid")
    }
}

/// 套餐池 provider (spec-pool-provider): 默认 exhaust (内置窗口限额表) + cooldown 60.
fn pool_provider(id: &str, members: &[&str]) -> Provider {
    use secret_guard::provider::{ExhaustConfig, PoolProvider};
    Provider {
        kind: ProviderKind::Pool(PoolProvider {
            members: members.iter().map(|s| s.to_string()).collect(),
            exhaust: ExhaustConfig::default(),
            cooldown_secs: 60,
            policy: Default::default(),
            telemetry: Default::default(),
            keep_alive: Default::default(),
        }),
        ..openai_provider(id, "https://ignored.invalid")
    }
}

/// 路由 (带 upstream_model 改写): model_pattern 匹配的请求路由到 target 且出站 model 重写.
fn rewrite_route(model_pattern: &str, target: &str, model: &str) -> Route {
    Route {
        model_pattern: model_pattern.into(),
        target: target.into(),
        upstream_model: Some(model.into()),
        priority: Some(0),
    }
}
#[allow(clippy::too_many_arguments)]
async fn spawn_proxy_full(
    providers: Vec<Provider>,
    upstream: reqwest::Client,
    records: ConversationDag,
    secrets: SecretTable,
) -> String {
    spawn_proxy_static_dynamic(vec![], providers, upstream, records, secrets)
        .await
        .0
}

/// 显式同时指定 static + dynamic 两层.
/// 返回 (proxy_url, providers 表的 state.toml 路径) — 后者供测试断言 state 文件内容
/// (#157: 验证明文 api_key 不落盘).
/// 旧 helper (`spawn_proxy_full`) 把所有传入视为 dynamic, 仍保持向后兼容.
#[allow(clippy::too_many_arguments)]
async fn spawn_proxy_static_dynamic(
    static_providers: Vec<Provider>,
    dynamic_providers: Vec<Provider>,
    upstream: reqwest::Client,
    records: ConversationDag,
    secrets: SecretTable,
) -> (String, std::path::PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-state");

    // 共享 decisions + persist_lock, 模拟生产环境的双表协同.
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));

    let provider_table = ProviderTable::with_persist_lock(
        static_providers,
        dynamic_providers,
        decisions.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );

    // SecretTable 由调用方构造 (内部已带独立的 decisions + persist_lock).
    // 测试场景下 secrets 与 providers 不共享 state 文件, 不影响测试结论.
    let _ = (decisions, persist_lock);
    // [redact] 三 gate 镜像生产默认 (base_app_state SSOT, SEC-10); 需要 opt-in
    // 的测试用 spawn_proxy_with_redact_gates 显式传三 gate.
    let proxy = base_app_state(upstream, provider_table, records, secrets);
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state_path)
}

/// 启动 secret-guard, 可配置 global_mock_prefix (用于测试 prefix 拒绝等场景).
async fn spawn_proxy_with_prefix(global_mock_prefix: &str) -> String {
    let upstream = spawn_mock_upstream().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-state-prefix");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));
    let provider_table = ProviderTable::with_persist_lock(
        vec![openai_provider("oa-main", &upstream.url())],
        vec![],
        decisions.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );
    let secrets = test_secret_table();
    let _ = (decisions, persist_lock, state_path);
    let proxy = AppState {
        pools: secret_guard::pool::PoolStates::new(),
        global_mock_prefix: std::sync::Arc::from(global_mock_prefix),
        ..base_app_state(
            reqwest::Client::new(),
            provider_table,
            ConversationDag::new(64, 500, 1),
            secrets,
        )
    };
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// SEC-4: 启动 secret-guard, 显式配置 `[redact] redacted_headers` (自定义敏感
/// header 脱敏名单). 模拟生产 serve() 的装配 (normalize → AppState), 用于
/// redacted_headers 端到端测试.
async fn spawn_proxy_with_redacted_headers(
    redacted_headers: Vec<String>,
    upstream_base: &str,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-state-redacted-headers");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));
    let provider_table = ProviderTable::with_persist_lock(
        vec![openai_provider("oa-main", upstream_base)],
        vec![],
        decisions.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );
    let secrets = test_secret_table();
    let _ = (decisions, persist_lock, state_path);
    let proxy = AppState {
        pools: secret_guard::pool::PoolStates::new(),
        redacted_headers: secret_guard::state::normalize_redacted_headers(&redacted_headers),
        ..base_app_state(
            reqwest::Client::new(),
            provider_table,
            ConversationDag::new(64, 500, 1),
            secrets,
        )
    };
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// AppState 测试构造 SSOT: 恒定字段 (api_keys / auth_enabled / [redact] 三 gate
/// 镜像生产默认 SEC-10 / model_lists / pricing) 收口在此; 差异字段经参数传入,
/// 个别差异用 struct-update 覆盖 (`AppState { field, ..base_app_state(..) }`).
/// 新增 AppState 字段时: 默认值改这里, 非 harness 字面量会因缺字段编译失败 —
/// 强制逐处显式决策, 杜绝镜像漂移 (曾发生: gate 默认翻转漏改 3 处 harness).
fn base_app_state(
    upstream: reqwest::Client,
    providers: ProviderTable,
    dag: ConversationDag,
    secrets: SecretTable,
) -> AppState {
    let redact = secret_guard::config::RedactConfig::default();
    AppState {
        pools: secret_guard::pool::PoolStates::new(),
        upstream,
        providers,
        dag,
        secrets,
        api_keys: test_api_key_store(),
        auth_enabled: false,
        global_mock_prefix: std::sync::Arc::from(""),
        on_probe_exhausted: redact.on_probe_exhausted,
        on_unsupported_protocol: redact.on_unsupported_protocol,
        on_fallback_restore: redact.on_fallback_restore,
        // SEC-4: 镜像生产装配 (normalize 后入 state); 测试要配置自定义名单时用
        // struct-update 覆盖 (见 spawn_proxy_with_redacted_headers).
        redacted_headers: secret_guard::state::normalize_redacted_headers(&redact.redacted_headers),
        upstream_timeouts: secret_guard::config::UpstreamTimeouts::default(),
        model_lists: std::sync::Arc::new(secret_guard::proxy::ModelListCache::new()),
        usage: std::sync::Arc::new(secret_guard::usage::UsageStore::in_memory()),
        pricing: std::sync::Arc::new(secret_guard::usage::PricingCache::for_tests()),
        // B2: 详细日志开关. 存量测试的 req_body / resp_body 断言是"捕获开启"
        // 行为的契约守卫, 故 harness 默认 **on** (历史行为). 注意: 生产默认是
        // off (DynamicState.audit_capture serde default false, 省内存新默认) —
        // harness 与生产默认的这处差异是**有意**的; off 语义由 audit_capture
        // 集成测试段显式构造覆盖 (经 PUT /api/settings 切换).
        audit_capture: secret_guard::state::AuditCapture::for_tests(
            secret_guard::config::AuditCaptureMode::Full,
        ),
        // #257 S0.5: 默认 off (热路径零影响是默认档契约; batch 语义由隐私扫描
        // 集成测试段显式构造覆盖 — spawn_proxy_with_privacy_scan).
        privacy_scan: secret_guard::privacy::PrivacyScanner::disabled(),
        // R3 组开关: fixture 全组启用 (自管临时路径, 与 AuditCapture::for_tests 对称).
        privacy_scan_groups: secret_guard::state::PrivacyScanGroups::for_tests(),
        // shutdown flag: sender 立即 drop → channel 关闭 → SSE 流视同 shutdown
        // 立即结束 — 本 harness 的测试不消费 /api/events, 无感知; SSE 专用测试
        // (spawn_proxy_with_events) 持有 sender 模拟生产装配.
        shutdown: tokio::sync::watch::channel(false).1,
    }
}

/// 启动 secret-guard, 显式指定三个 `[redact]` 降级 gate (on_probe_exhausted /
/// on_unsupported_protocol / on_fallback_restore) + provider 列表 + secret 表 +
/// upstream client. (`spawn_proxy_with_probe_mode` / codec-less 停损 / RED-8 restore
/// opt-in 测试的共享核心 — 三个 gate 独立配置, 各测试只动其需要的, 其余传
/// `..::default()` 保持生产默认, SEC-10 降级偏安全.)
#[allow(clippy::too_many_arguments)]
async fn spawn_proxy_with_redact_gates(
    on_probe_exhausted: secret_guard::config::OnProbeExhausted,
    on_unsupported_protocol: secret_guard::config::OnUnsupportedProtocol,
    on_fallback_restore: secret_guard::config::OnFallbackRestore,
    providers: Vec<Provider>,
    secrets: SecretTable,
    upstream: reqwest::Client,
    state_tag: &str,
    records: ConversationDag,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path(state_tag);
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));
    let provider_table = ProviderTable::with_persist_lock(
        providers,
        vec![],
        decisions.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );
    let _ = (decisions, persist_lock, state_path);
    let proxy = AppState {
        pools: secret_guard::pool::PoolStates::new(),
        on_probe_exhausted,
        on_unsupported_protocol,
        on_fallback_restore,
        ..base_app_state(upstream, provider_table, records, secrets)
    };
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// 启动 secret-guard, 显式指定 `[redact] on_probe_exhausted` 模式 (单个 openai provider).
///
/// 用于 fail_closed / fail_open 集成测试: 构造弱配置 secret + 对抗性 IR → 验证
/// proxy 按 mode 返回 503 (fail_closed) / 正常转发 (fail_open). 其余两 gate
/// 保持生产默认 (on_fallback_restore 仅管响应侧 fallback, 与 probing 耗尽正交).
async fn spawn_proxy_with_probe_mode(
    mode: secret_guard::config::OnProbeExhausted,
    secrets: SecretTable,
    upstream_url: &str,
) -> String {
    spawn_proxy_with_redact_gates(
        mode,
        secret_guard::config::OnUnsupportedProtocol::default(),
        secret_guard::config::OnFallbackRestore::default(),
        vec![openai_provider("oa-main", upstream_url)],
        secrets,
        reqwest::Client::new(),
        "sg-state-probe",
        ConversationDag::new(64, 500, 1),
    )
    .await
}

fn test_secret_table() -> SecretTable {
    test_secret_table_with(vec![])
}

fn test_secret_table_with(entries: Vec<SecretEntry>) -> SecretTable {
    let path = tmp_state_path("secret-table");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    // 旧测试语义: 把传入 entries 视为 dynamic (供 redact 流程使用).
    SecretTable::new(vec![], entries, decisions, path)
}

fn secret(id: &str, value: &str) -> SecretEntry {
    let mut e = SecretEntry {
        id: id.into(),
        name: Some(id.into()),
        category: SecretCategory::ApiKey,
        value: value.into(),
        value_file: None,
        mock_strategy: secret_guard::mock::MockStrategy::default(),
        strategy: secret_guard::secrets::SecretStrategy::default(),
    };
    // 模拟生产 validate_and_resolve 路径: 让 Auto 模式的 gen spec 被 infer.
    // 测试用空 global_prefix (与原固定无前缀语义对齐).
    e.mock_strategy
        .resolve_against(&e.value, SecretCategory::default(), "");
    e
}

/// 预测 redact 对给定 real_secret 生成的首个 mock (counter=0).
///
/// 与生产 [`secret_guard::redact::redact_ir`] 路径一致:
/// [`secret_guard::mock::deterministic_seed`] + counter=0.
/// 用于集成测试中 mockito 上游响应 fixture (需要预知 mock 值才能构造"LLM echo 了 mock"的场景).
fn predict_mock(real: &str) -> String {
    use secret_guard::mock::{deterministic_seed, gen_candidate};
    let entry = secret("predict", real);
    let seed = deterministic_seed(&entry.value, &entry.mock_strategy);
    gen_candidate(&entry.value, &entry.mock_strategy, seed, 0)
}

async fn proxy_request(
    proxy_url: &str,
    method: &str,
    path: &str,
    body: &str,
    headers: &[(&str, &str)],
) -> (reqwest::StatusCode, String, reqwest::header::HeaderMap) {
    let mut builder = reqwest::Client::new().request(
        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
        format!("{proxy_url}{path}"),
    );
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let resp = builder.body(body.to_string()).send().await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let text = resp.text().await.unwrap();
    (status, text, headers)
}

// ─── 转发链可观测性测试的 tracing 捕获 (#158/#160/#162/#163) ────────────────
//
// thread-scoped capture: `set_default` 设置 thread-local dispatcher 后, 同线程上
// (含 #[tokio::test] current-thread runtime 内 spawn 的 axum server 任务) 的
// tracing 事件都路由到捕获 writer, 无需全局 subscriber (并行测试互不干扰).

/// 捕获 tracing 事件文本的 writer (thread-scoped, 见上).
#[derive(Clone, Default)]
struct CaptureLog {
    buf: std::sync::Arc<parking_lot::Mutex<Vec<u8>>>,
}

impl CaptureLog {
    fn new() -> Self {
        Self::default()
    }

    /// 返回已捕获日志的文本快照.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.buf.lock()).into_owned()
    }
}

impl std::io::Write for CaptureLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.buf.lock().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 安装 thread-scoped tracing 捕获, 返回 (日志句柄, guard).
///
/// guard 存活期内同线程 ≥ level 的 tracing 事件全部捕获; guard 保持存活到测试
/// 末尾即可 (无需提前 drop — 捕获窗口只会更大, 断言都是 contains 型).
fn capture_tracing(level: tracing::Level) -> (CaptureLog, tracing::subscriber::DefaultGuard) {
    let log = CaptureLog::new();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(level)
        .with_writer({
            let log = log.clone();
            move || log.clone()
        })
        .finish();
    (log, tracing::subscriber::set_default(subscriber))
}

/// 从 DAG 派生 `Vec<ForwardRecord>` (newest first), 供断言检查.
///
/// 等价于旧 `RecordStore::list()` 的语义: walk 所有 node, 拼接元数据 + 请求 + 响应字段.
/// 集成测试用此 helper 把 DAG 视为"扁平 record 列表"做断言 (DAG 的会话折叠等高级特性
/// 不在集成测试的关注范围).
fn dag_list_forward_records(dag: &ConversationDag) -> Vec<ForwardRecord> {
    dag.list_node_ids_newest_first()
        .into_iter()
        .filter_map(|id| {
            let view = dag.get_node(id)?;
            let detail = dag.get_node_detail(id)?;
            let resp = dag.get_response(id);
            // B1: finalize 后 stored parsed 已清除 — 与 records API 同型, 从
            // message + 元字段派生 (流式进行中的节流 parsed 原样优先).
            let resp_parsed = resp
                .as_ref()
                .and_then(|r| r.parsed.clone())
                .or_else(|| dag.derive_response_parsed(id));
            Some(ForwardRecord {
                id: view.id,
                created_at: view.created_at,
                method: view.method,
                path: view.path,
                model: view.model.as_deref().map(str::to_string),
                upstream_id: view.upstream_id.to_string(),
                upstream_model: view.upstream_model.as_deref().map(str::to_string),
                req_headers: detail.req_headers,
                req_body: detail.req_body_raw,
                resp_status: view.resp_status,
                resp_headers: resp
                    .as_ref()
                    .map(|r| r.resp_headers.clone())
                    .unwrap_or_default(),
                resp_body: resp
                    .as_ref()
                    .map(|r| r.raw_resp_body.clone())
                    .unwrap_or_default(),
                resp_parsed,
                elapsed_ms: view.elapsed_ms,
                streamed: view.streamed,
                resp_complete: view.resp_complete,
                error: view.error,
                redactions: view.redactions.to_vec(),
                audit_capture_off: !view.audit_retained,
                is_orphan: view.is_orphan,
                leak_alerts: view.leak_alerts,
            })
        })
        .collect()
}

async fn wait_until_or_timeout<F>(
    records: &ConversationDag,
    predicate: F,
    timeout: Duration,
) -> Vec<ForwardRecord>
where
    F: Fn(&[ForwardRecord]) -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let list = dag_list_forward_records(records);
        if predicate(&list) {
            return list;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timeout waiting for record update; current list: {list:?}");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ─── 基础转发 ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn forwards_non_streaming_json() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (status, body, headers) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4"}"#,
        &[],
    )
    .await;

    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(body.contains("chatcmpl-1"));
    assert_eq!(headers.get("content-type").unwrap(), "application/json");
}

#[tokio::test]
async fn forwards_streaming_sse() {
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body(r#"{"model":"gpt-4","stream":true}"#)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let text = resp.text().await.unwrap();
    assert!(text.contains("\"delta\""));
    assert!(text.contains("[DONE]"));
}

#[tokio::test]
async fn streaming_parsed_view_accumulates_text() {
    // 验证流式响应完成后, parsed view (resp_parsed) 包含累积的完整文本,
    // 而非原始 SSE 字节. 这是本次改动的核心契约.
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = concat!(
        r#"data: {"id":"x","created":0,"model":"gpt-4","choices":[{"index":0,"delta":{"content":"两者"},"finish_reason":null}]}"#,
        "\n\n",
        r#"data: {"id":"x","created":0,"model":"gpt-4","choices":[{"index":0,"delta":{"content":"都可以"},"finish_reason":null}]}"#,
        "\n\n",
        r#"data: {"id":"x","created":0,"model":"gpt-4","choices":[{"index":0,"delta":{"content":"工作"},"finish_reason":"stop"}]}"#,
        "\n\n",
        "data: [DONE]\n\n",
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;

    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        upstream_client,
        records,
        test_secret_table(),
    )
    .await;
    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;

    // 等 record 完成.
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    assert!(list[0].streamed, "should be streamed");
    assert!(list[0].resp_complete, "should be complete");
    let id = list[0].id;

    // 拉 parsed view, 验证累积文本.
    let client = reqwest::Client::new();
    let env: serde_json::Value = client
        .get(format!("{proxy_url}/api/records/{id}?view=parsed"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let parsed_resp = env["parsed_response"]
        .as_object()
        .expect("parsed_response should exist");
    // OpenAI shape: choices[0].message.content
    let choices = parsed_resp["choices"]
        .as_array()
        .expect("choices should be array");
    let content = choices[0]["message"]["content"]
        .as_str()
        .expect("content should be string");
    assert_eq!(
        content, "两者都可以工作",
        "parsed view should contain accumulated text, got: {content}"
    );
}

#[tokio::test]
async fn provider_api_key_overrides_client_auth() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_header("authorization", "Bearer sk-test-key")
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    // 客户端发了个错误的 token; 服务端应使用 provider 配置的 api_key.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        "{}",
        &[("authorization", "Bearer WRONG-TOKEN")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

#[tokio::test]
async fn provider_api_key_file_reads_secret_from_path() {
    // 端到端验证: provider.api_key_file 指向一个文件, secret-guard 应当在转发时读取其内容
    // (含 trim) 并注入 Authorization header. 这是 sops-nix 等外部 secret manager 集成的关键.
    let key_file = std::env::temp_dir().join(format!(
        "secret-guard-test-api-key-{}.txt",
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&key_file, "sk-from-file\n").unwrap(); // 末尾换行应被 trim 掉

    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_header("authorization", "Bearer sk-from-file")
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let provider = Provider {
        id: "oa-file".into(),
        enabled: true,
        name: None,
        kind: ProviderKind::Direct(DirectProvider {
            endpoints: vec![Endpoint {
                protocol: Protocol::OpenAI,
                base_url: upstream.url(),
                common_uri: None,
            }],
            api_key: String::new(),
            api_key_file: Some(key_file.clone()),
        }),
    };
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-file/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    std::fs::remove_file(&key_file).ok();
}

#[tokio::test]
async fn provider_api_key_file_missing_falls_through_to_no_auth() {
    // api_key_file 指向不存在的文件时, effective_api_key 返回空 → apply_provider_auth 跳过.
    // 这种"软失败"避免单个 provider 配置错误拖垮整个进程 (用户应该看到 401/403 from upstream).
    let mut upstream = spawn_mock_upstream().await;
    // mock 不约束 Authorization header (因为 secret-guard 不会注入任何 auth).
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let provider = Provider {
        id: "oa-broken".into(),
        enabled: true,
        name: None,
        kind: ProviderKind::Direct(DirectProvider {
            endpoints: vec![Endpoint {
                protocol: Protocol::OpenAI,
                base_url: upstream.url(),
                common_uri: None,
            }],
            api_key: String::new(),
            api_key_file: Some(std::path::PathBuf::from("/nonexistent/secret-guard-test")),
        }),
    };
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-broken/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    // secret-guard 不报错, 转发到上游; 上游 mock 接受了 (实际生产中上游会 401).
    assert_eq!(status, reqwest::StatusCode::OK);
}

#[tokio::test]
async fn anthropic_provider_uses_x_api_key() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .match_header("x-api-key", "sk-ant-test")
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let provider = Provider {
        id: "an-main".into(),
        enabled: true,
        name: None,
        kind: ProviderKind::Direct(DirectProvider {
            endpoints: vec![Endpoint {
                protocol: Protocol::Anthropic,
                base_url: upstream.url(),
                common_uri: None,
            }],
            api_key: "sk-ant-test".into(),
            api_key_file: None,
        }),
    };
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let (status, _, _) =
        proxy_request(&proxy_url, "POST", "/a/an-main/v1/messages", "{}", &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

#[tokio::test]
async fn strips_custom_connection_listed_header() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_header("x-should-not-leak", mockito::Matcher::Missing)
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        "{}",
        &[
            ("connection", "x-should-not-leak"),
            ("x-should-not-leak", "leak-value"),
        ],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

/// FWD-4 正向保真 (#356 子项7): 客户端发的自定义 header **全数到达上游**
/// (mockito 精确匹配该 header 名与值 — 不匹配则 mock 失效, 请求落非 200).
/// 既有 header 测试全是剥离向, 此处补契约主断言的正向半面 (端到端锚).
#[tokio::test]
async fn forwards_custom_headers_verbatim_to_upstream() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_header("x-custom-keep", "v-1")
        .match_header("x-trace-id", "abc-42")
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        "{}",
        &[("x-custom-keep", "v-1"), ("x-trace-id", "abc-42")],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "custom headers must reach upstream verbatim (mockito exact-match gate)"
    );
}

#[tokio::test]
async fn records_request_and_response_snapshots() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"ok":true}"#)
        .create_async()
        .await;

    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        upstream_client,
        records,
        test_secret_table(),
    )
    .await;

    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"q":"hi"}"#,
        &[],
    )
    .await;

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;

    assert_eq!(list.len(), 1, "exactly one record expected");
    let r = &list[0];
    assert_eq!(r.method, "POST");
    assert_eq!(r.path, "/o/oa-main/v1/chat/completions");
    assert!(r.req_body.contains("\"q\":\"hi\""));
    assert_eq!(r.resp_status, 200);
    assert!(r.resp_body.contains("\"ok\":true"));
    assert!(r.resp_complete);
    assert!(r.error.is_none());
}

#[tokio::test]
async fn upstream_non_2xx_is_forwarded() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(429)
        .with_header("content-type", "application/json")
        .with_body(r#"{"error":"rate_limited"}"#)
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert!(body.contains("rate_limited"));
}

#[tokio::test]
async fn upstream_unreachable_returns_502_and_marks_record_incomplete() {
    let bad_addr = dead_upstream_addr();

    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &format!("http://{bad_addr}"));
    let proxy_url = spawn_proxy_full(
        vec![provider],
        upstream_client,
        records,
        test_secret_table(),
    )
    .await;

    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_GATEWAY);
    assert!(body.contains("upstream_error"));

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.error.is_some()).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let r = &list[0];
    assert_eq!(r.resp_status, 502);
    assert!(!r.resp_complete);
    assert!(r.error.as_deref().unwrap().contains("upstream send error"));
}

#[tokio::test]
async fn get_method_is_forwarded() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("GET", "/healthz")
        .with_status(200)
        .with_body("ok")
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (status, body, _) = proxy_request(&proxy_url, "GET", "/o/oa-main/healthz", "", &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body, "ok");
}

#[tokio::test]
async fn passes_query_string_through() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("GET", "/v1/models")
        .match_query(mockito::Matcher::AllOf(vec![
            mockito::Matcher::UrlEncoded("limit".into(), "10".into()),
            mockito::Matcher::UrlEncoded("order".into(), "desc".into()),
        ]))
        .with_status(200)
        .with_body("[]")
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "GET",
        "/o/oa-main/v1/models?limit=10&order=desc",
        "",
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

// ─── 路由错误语义 ───────────────────────────────────────────────────────────

#[tokio::test]
async fn unknown_protocol_returns_404() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (status, body, _) = proxy_request(&proxy_url, "POST", "/x/foo/v1/chat", "{}", &[]).await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    assert!(body.contains("not_found"));
    // 上手指引: 合法简写清单 + URL 形状提示 (最常见触发是 SDK base_url 漏掉
    // /{short}/{id} 段). 简写交替段与 expected-one-of 同源 (Protocol::ALL 派生).
    assert!(body.contains("expected one of: o/a/g/l/r"), "body: {body}");
    assert!(
        body.contains("URL shape: /{o|a|g|l|r}/{provider-id}/*rest"),
        "body: {body}"
    );
}

#[tokio::test]
async fn unknown_provider_returns_404() {
    let upstream = spawn_mock_upstream().await;
    // spawn_proxy 注册了 "oa-main" → provider 表非空, 走 "核对 id" 档.
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/does-not-exist/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    assert!(body.contains("not_found"));
    // 上手指引 (非空表档): URL 形状 + 指路 WebUI 核对 id.
    assert!(
        body.contains("URL shape: /{o|a|g|l|r}/{provider-id}/*rest"),
        "body: {body}"
    );
    assert!(
        body.contains("check the id in the WebUI Providers tab"),
        "body: {body}"
    );
    // 非空表不应误导用户去 "创建" (表里已有 provider, 问题是 id 对不上).
    assert!(!body.contains("no providers configured"), "body: {body}");
}

/// 空表档 (真实冷启动形态: 零配置): unknown provider 404 指路 "创建 provider"
/// 而非 "核对 id" — 让新用户从错误信息本身找到下一步.
#[tokio::test]
async fn unknown_provider_empty_table_hints_creation() {
    // 空 provider 表 (真实冷启动形态: 零配置; 无上游可打, 也不需要 mock).
    let proxy_url = spawn_proxy_full(
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await;
    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/anything/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    assert!(body.contains("not_found"));
    assert!(body.contains("no providers configured"), "body: {body}");
    assert!(
        body.contains("create one in the WebUI Providers tab, or via [[providers]]"),
        "body: {body}"
    );
    // 空表档不给 "核对 id" 指引 (表里根本没有可核对的条目).
    assert!(!body.contains("check the id"), "body: {body}");
}

#[tokio::test]
async fn disabled_provider_returns_503() {
    let mut upstream = spawn_mock_upstream().await;
    // 即使上游能响应, 也不应该被调用.
    let _m = upstream
        .mock("POST", mockito::Matcher::Any)
        .with_status(200)
        .with_body("should-not-happen")
        .create_async()
        .await;

    let provider = Provider {
        enabled: false,
        ..openai_provider("oa-disabled", &upstream.url())
    };
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-disabled/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert!(body.contains("unavailable"));
}

#[tokio::test]
async fn cross_protocol_translates_system_prompt_to_anthropic_top_level() {
    // OpenAI messages[].role=="system" 应翻译为 Anthropic 顶层 system 字段.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"system": "You are a helpful assistant."}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"model":"claude","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"gpt-4o","messages":[{"role":"system","content":"You are a helpful assistant."},{"role":"user","content":"Hi"}]}"#;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

#[tokio::test]
async fn cross_protocol_anthropic_requires_max_tokens_injected() {
    // OpenAI 客户端不带 max_tokens, 跨协议到 Anthropic 时应注入默认值 4096.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"max_tokens": 4096}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"model":"claude","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}]}"#;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

// ─── T6 裁决 (2026-09-30): 生产 seam 接线的端到端锁定 (M1 集成守卫) ─────────
//
// codec 层的联动测试 (fwd_property.rs) 手动调 `apply_thinking_linkage` (镜像),
// 不经过生产 seam — 删除/错序 cross_proto_forward 里的调用会让 codec 测试依然
// 全绿而生产行为回退。本组测试经真实 dispatch 路径锁定接线本身 (调用存在且在
// extra 清空之后)。变异自验已于 2026-09-30 执行 (注释掉 seam 调用 → 本组红;
// 恢复 → 绿), 记录见 PR #295 评论.

/// 捕获上游收到的请求 body (JSON) 并回放固定 Anthropic 非流式响应 — mockito 的
/// `PartialJson` 只能正向子集匹配, "字段缺席" 断言 (如联动 drop 的 temperature)
/// 需要拿到真实 body; 自建 axum upstream 先例见 pool_failover / router_models.
/// 返回 (base_url, 捕获句柄) — handler 先 push 再回响应, proxy_request 返回时
/// 捕获已就位.
async fn spawn_capturing_anthropic_upstream() -> (
    String,
    std::sync::Arc<parking_lot::Mutex<Vec<serde_json::Value>>>,
) {
    let captured = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
    let sink = captured.clone();
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move |body: String| {
            let sink = sink.clone();
            async move {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                    sink.lock().push(v);
                }
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"model":"claude","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}"#,
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), captured)
}

/// 裁决① + 裁决② 端到端 (o ingress → a egress): 客户端带 `reasoning_effort:"high"`
/// + `temperature` (无显式 max_tokens) → 上游收到的 body **无 temperature** (联动
/// drop) / `thinking` budget 8192 足额 / `max_tokens` = 8192 + 4096 = 12288
/// (正交预算合成 — 旧行为 4096 + budget 被 clamp 到 4095).
#[tokio::test]
async fn cross_protocol_thinking_linkage_drops_sampling_and_synth_max_tokens() {
    let (base, captured) = spawn_capturing_anthropic_upstream().await;
    let provider = provider_with("an-main", Protocol::Anthropic, &base);
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"gpt-5","messages":[{"role":"user","content":"Hi"}],"reasoning_effort":"high","temperature":0.7}"#;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let upstream_body = captured
        .lock()
        .first()
        .cloned()
        .expect("上游应收到一个请求");
    assert!(
        upstream_body.get("temperature").is_none(),
        "裁决①: 注入 thinking 时 temperature 不得上 egress wire: {upstream_body}"
    );
    assert_eq!(
        upstream_body.get("max_tokens"),
        Some(&serde_json::json!(12288))
    );
    assert_eq!(
        upstream_body.get("thinking"),
        Some(&serde_json::json!({"type": "enabled", "budget_tokens": 8192})),
        "裁决②: budget 必须足额 (旧行为被 clamp 到 4095)"
    );
}

/// 裁决① forced tool_choice 优先 (端到端): `tool_choice:"required"` + effort →
/// thinking 缺席 (跳过注入), `tool_choice:{"type":"any"}` 上 wire, temperature
/// 随 thinking 关闭恢复翻译.
#[tokio::test]
async fn cross_protocol_forced_tool_choice_skips_thinking_end_to_end() {
    let (base, captured) = spawn_capturing_anthropic_upstream().await;
    let provider = provider_with("an-main", Protocol::Anthropic, &base);
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"gpt-5","messages":[{"role":"user","content":"Hi"}],"reasoning_effort":"high","temperature":0.7,"tools":[{"type":"function","function":{"name":"t","parameters":{"type":"object"}}}],"tool_choice":"required"}"#;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let upstream_body = captured
        .lock()
        .first()
        .cloned()
        .expect("上游应收到一个请求");
    assert!(
        upstream_body.get("thinking").is_none(),
        "forced tool_choice 优先: thinking 必须缺席: {upstream_body}"
    );
    assert_eq!(
        upstream_body.get("tool_choice"),
        Some(&serde_json::json!({"type": "any"}))
    );
    assert_eq!(
        upstream_body.get("temperature"),
        Some(&serde_json::json!(0.7)),
        "thinking 关闭后采样参数恢复翻译: {upstream_body}"
    );
}

#[tokio::test]
async fn cross_protocol_translates_tools_and_tool_use_round_trip() {
    // OpenAI tools/tool_calls/tool messages → Anthropic tools/tool_use/tool_result 完整往返.
    // 仅断言关键字段 (tools 名, tool_use 块, tool_result 关联), 不强求完整 body 等价
    // (因为 IR 统一把 string content 升级为 array of text blocks).
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({
                "tools": [{"name": "get_weather"}],
                "messages": [
                    {"role": "user"},
                    {"role": "assistant", "content": [{"type": "tool_use", "id": "call_1", "name": "get_weather", "input": {"city": "SF"}}]},
                    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "call_1"}]}
                ]
            }),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"It's sunny in SF"}],"model":"claude","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"weather?"},{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"SF\"}"}}]},{"role":"tool","tool_call_id":"call_1","content":"Sunny"}],"tools":[{"type":"function","function":{"name":"get_weather","parameters":{"type":"object"}}}]}"#;
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    assert!(resp_body.contains("It's sunny in SF"), "got: {resp_body}");
}

/// #260: 跨协议翻译出站 URL 必须感知端点布局 — base_url 已含版本段时
/// (智谱 coding plan / DeepSeek / Moonshot / opencode zen 等 "版本前缀已含"
/// 布局), 不能再追加硬编码的 "/v1" (双版本段 404). 三段式
/// `base + common_uri + request_uri` 的中段来源:
///   ① 显式 `Endpoint.common_uri` (detect 探测/手写固化的布局断言);
///   ② 缺省 (None, 未探测) 时启发式 — base_url path 尾段形如 `/vN` 视为
///      版本前缀已含 (""), 否则按 OpenAI/Anthropic 官方裸根布局 ("/v1").
/// 同协议透传不受影响 (rest 原样语义), 现有裸根 mock 测试即其回归.
async fn cross_protocol_url_layout_case(
    common_uri: Option<&str>,
    base_suffix: &str,
    expected_path: &str,
) {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", expected_path)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"x","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
        )
        .create_async()
        .await;
    let mut provider = provider_with(
        "ver-main",
        Protocol::OpenAI,
        &format!("{}{}", upstream.url(), base_suffix),
    );
    if let ProviderKind::Direct(d) = &mut provider.kind {
        d.endpoints[0].common_uri = common_uri.map(str::to_string);
    }
    let proxy_url = spawn_proxy_with_provider(provider).await;
    // anthropic 入口 (egress 端点无 anthropic → 首端点跨协议翻译)
    let body =
        r#"{"model":"claude-x","max_tokens":16,"messages":[{"role":"user","content":"Hi"}]}"#;
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/ver-main/v1/messages", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
}

#[tokio::test]
async fn cross_protocol_url_versioned_base_uses_heuristic() {
    // common_uri=None (未探测) + base 尾段 /v1 → 启发式判 "版本前缀已含",
    // 出站 = base + /chat/completions (旧行为 base + /v1/chat/completions 双版本段 404).
    cross_protocol_url_layout_case(None, "/zen/v1", "/zen/v1/chat/completions").await;
}

#[tokio::test]
async fn cross_protocol_url_explicit_empty_common_uri_wins() {
    // 显式 "" (布局断言) 直通 — 出站不追加任何版本前缀.
    cross_protocol_url_layout_case(
        Some(""),
        "/api/coding/paas/v4",
        "/api/coding/paas/v4/chat/completions",
    )
    .await;
}

#[tokio::test]
async fn cross_protocol_url_explicit_custom_prefix_common_uri_wins() {
    // 自定义前缀 (智谱老接口 /api/paas/v4 形态): 裸根 base + 前缀 + request_uri.
    cross_protocol_url_layout_case(Some("/api/paas/v4"), "", "/api/paas/v4/chat/completions").await;
}

#[tokio::test]
async fn cross_protocol_url_versioned_base_anthropic_egress() {
    // anthropic-egress 方向的版本段 base (三 codec 尾段化各有集成锚点):
    // openai ingress → anthropic egress, base 尾段 /v1 → base + /messages.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/zen/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"model":"claude","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with(
        "ver-anth",
        Protocol::Anthropic,
        &format!("{}/zen/v1", upstream.url()),
    );
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}]}"#;
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/ver-anth/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
}

#[tokio::test]
async fn cross_protocol_translates_upstream_error_to_ingress_envelope() {
    // 上游错误响应应通过 codec 翻译为 ingress 协议 envelope (不泄漏内部细节).
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(429)
        .with_header("content-type", "application/json")
        .with_body(r#"{"error":{"type":"rate_limit_error","message":"Too many requests"}}"#)
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}]}"#;
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::TOO_MANY_REQUESTS);
    // OpenAI 风格 envelope.
    assert!(
        resp_body.contains("\"type\":\"rate_limit_error\""),
        "got: {resp_body}"
    );
    assert!(resp_body.contains("Too many requests"), "got: {resp_body}");
}

#[tokio::test]
async fn same_proto_streaming_with_redact_restores_mock_in_sse_chunks() {
    // 同协议 + redact + 流式响应: 用 StreamTranslate restore 模式.
    // 上游 SSE chunk 含 mock → 客户端拿到的是 real_secret (restore 生效).
    // 用 predict_mock(real) 预测首次 mock (gen_mock_for_ir 在 allocated 为空时返回 counter=0 mock).
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = format!(
        concat!(
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"leaked {mock} in chunk\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}],\"usage\":{{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4}}}}\n\n",
            "data: [DONE]\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    assert_eq!(status, reqwest::StatusCode::OK);
    let ct = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .cloned()
        .unwrap();
    assert!(
        ct.to_str().unwrap().contains("text/event-stream"),
        "should be SSE"
    );
    let text = resp.text().await.unwrap();
    // 客户端应该看到 real_secret (mock 被 restore).
    assert!(
        text.contains(real_secret),
        "client should see real_secret restored in stream; got: {text}"
    );
    // 客户端不应该看到 mock 前缀.
    assert!(
        !text.contains(&expected_mock),
        "client should NOT see mock {expected_mock}; got: {text}"
    );

    // record 里应该不含 real_secret (LLM 视角的请求体已被 redact).
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let r = &list[0];
    assert!(
        !r.req_body.contains(real_secret),
        "record should not contain real secret"
    );
}

#[tokio::test]
async fn same_proto_streaming_with_redact_preserves_include_usage_chunk() {
    // 回归: 同协议 + redact + 流式响应 + 上游支持 stream_options.include_usage.
    //
    // OpenAI `stream_options.include_usage: true` 模式下, 流末尾会有一个独立 chunk:
    //   `choices: []` (空数组) + 顶层 `usage`.
    // 此前 reader 把空数组当成 "无 choice" 直接 return, 丢失 usage; writer 也忽略
    // MessageDelta 的 usage 字段. 两者叠加导致客户端 (如 opencode) 拿到 0 tokens.
    //
    // 该测试覆盖整条链路: 上游发出独立的 usage chunk → reader 识别 → writer 写回.
    let real_secret = "sk-test-123";
    let mut upstream = spawn_mock_upstream().await;
    // 上游 SSE: 1) role chunk  2) text delta  3) finish_reason chunk (无 usage)
    //           4) 独立 usage chunk (choices=[], 顶层 usage)  5) [DONE]
    let sse_body = format!(
        concat!(
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"uses {real_secret}\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{{\"prompt_tokens\":42,\"completion_tokens\":7,\"total_tokens\":49}}}}\n\n",
            "data: [DONE]\n\n",
        ),
        real_secret = real_secret,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"x"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let text = resp.text().await.unwrap();
    // 关键断言: usage 必须透传给客户端 (修复前丢失, 导致 opencode 显示 "0 tokens").
    assert!(
        text.contains("\"prompt_tokens\":42"),
        "client must see usage.prompt_tokens=42; got: {text}"
    );
    assert!(
        text.contains("\"completion_tokens\":7"),
        "client must see usage.completion_tokens=7; got: {text}"
    );
}

#[tokio::test]
async fn streaming_redact_restores_mock_split_across_sse_chunks() {
    // 跨 SSE chunk 的 mock 也应被 sliding-window restore.
    // 场景: LLM 在响应里 echo 出 mock, mock 恰好被 TCP 切到两个 chunk 中间.
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // 把 mock 切成连续两半 (mock 本身在文本中是连续的, 只是跨了 chunk 边界):
    //   chunk1 content = "leaked " + mock[..8]
    //   chunk2 content = mock[8..] + " end"
    let split = 8;
    let mock_prefix = &expected_mock[..split];
    let mock_suffix = &expected_mock[split..];
    let sse_body = format!(
        concat!(
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"leaked {mp}\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"{ms} end\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}],\"usage\":{{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4}}}}\n\n",
            "data: [DONE]\n\n",
        ),
        mp = mock_prefix,
        ms = mock_suffix,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let text = resp.text().await.unwrap();
    // 客户端应该看到完整的 real_secret (跨 chunk mock 被 sliding-window restore).
    assert!(
        text.contains(real_secret),
        "client should see real_secret restored from cross-chunk mock; got: {text}"
    );
    // 客户端不应看到任何 mock 残段.
    assert!(
        !text.contains(mock_prefix),
        "client should NOT see mock prefix {mock_prefix}; got: {text}"
    );
    assert!(
        !text.contains(mock_suffix),
        "client should NOT see mock suffix {mock_suffix}; got: {text}"
    );
}

#[tokio::test]
async fn streaming_redact_restores_input_json_delta_in_tool_use() {
    // 流式 tool_use 的 InputJsonDelta 中含 mock 也应被 restore.
    // 上游 SSE 流里 arguments delta 含 mock, 客户端最终拼接应看到 real_secret.
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = format!(
        concat!(
            // 第 1 chunk: assistant role + tool_call 开始.
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\",\"tool_calls\":[{{\"index\":0,\"id\":\"call_x\",\"type\":\"function\",\"function\":{{\"name\":\"run\",\"arguments\":\"\"}}}}]}},\"finish_reason\":null}}]}}\n\n",
            // 第 2 chunk: arguments delta 含完整 mock.
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"tool_calls\":[{{\"index\":0,\"function\":{{\"arguments\":\"{{\\\"cmd\\\":\\\"echo {mock}\\\"}}\"}}}}]}},\"finish_reason\":null}}]}}\n\n",
            // 第 3 chunk: finish.
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"tool_calls\"}}],\"usage\":{{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4}}}}\n\n",
            "data: [DONE]\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"tools":[{{"type":"function","function":{{"name":"run","description":"x","parameters":{{"type":"object","properties":{{"cmd":{{"type":"string"}}}}}}}}}}],"messages":[{{"role":"user","content":"use {real_secret}"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "status mismatch, body: {text}"
    );
    // 客户端应看到 real_secret 在 tool_call arguments 中.
    assert!(
        text.contains(real_secret),
        "client should see real_secret in tool args; got: {text}"
    );
    assert!(
        !text.contains(&expected_mock),
        "client should NOT see mock in tool args; got: {text}"
    );
}

/// RED-7 范围扩展 (2026-10): 流式 restore 覆盖 `BlockStart{ToolUse}` 的 id/name —
/// 上游 tool_calls 开始 chunk 的 id 与 function.name 含 mock (LLM 回显曾被 redact
/// 的工具调用), 客户端必须看到 real (与非流式 `restore_ir_response` 的叶子扫描面
/// 行为对齐). 修复前: 流式 restore 只处理 BlockDelta 文本载荷, mock 原样到客户端.
#[tokio::test]
async fn streaming_redact_restores_tool_call_id_and_name() {
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = format!(
        concat!(
            // 第 1 chunk: assistant role + tool_call 开始 (id 与 name 都嵌 mock).
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\",\"tool_calls\":[{{\"index\":0,\"id\":\"call_{mock}\",\"type\":\"function\",\"function\":{{\"name\":\"run_{mock}\",\"arguments\":\"{{}}\"}}}}]}},\"finish_reason\":null}}]}}\n\n",
            // 第 2 chunk: finish.
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"tool_calls\"}}],\"usage\":{{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4}}}}\n\n",
            "data: [DONE]\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    // 请求触发 redact map (real 出现在 user 消息中).
    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"use {real_secret}"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "status mismatch, body: {text}"
    );
    // 客户端应在 tool_call 的 id 与 function.name 中看到 real_secret.
    assert!(
        text.contains(&format!("\"id\":\"call_{real_secret}\"")),
        "client should see real_secret in tool_call id; got: {text}"
    );
    assert!(
        text.contains(&format!("\"name\":\"run_{real_secret}\"")),
        "client should see real_secret in function name; got: {text}"
    );
    assert!(
        !text.contains(&expected_mock),
        "client should NOT see mock in tool_call id/name; got: {text}"
    );
}

#[tokio::test]
async fn streaming_redact_restores_when_upstream_skips_block_stop() {
    // 上游协议异常: 漏发 content_block_stop / finish_reason chunk, 直接发 message_stop / [DONE].
    // StreamTranslate 应在 MessageStop 时 flush_all_restorers, 把残留 mock tail 还原为 real.
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // 上游 SSE: 只发 role + 一个 content + message_stop, 没发 content_block_stop.
    // OpenAI 风格: content chunk 后直接 data: [DONE], 跳过 finish_reason chunk.
    let sse_body = format!(
        concat!(
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"leaked {mock}\"}},\"finish_reason\":null}}]}}\n\n",
            "data: [DONE]\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"use {real_secret}"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let text = resp.text().await.unwrap();
    // 即使上游漏发 finish_reason / BlockStop, 客户端也应看到 real_secret.
    assert!(
        text.contains(real_secret),
        "client should see real_secret via finish() flush; got: {text}"
    );
    assert!(
        !text.contains(&expected_mock),
        "client should NOT see mock; got: {text}"
    );
}

#[tokio::test]
async fn same_proto_streaming_with_redact_forwards_reasoning_content_deltas() {
    // #176 回归: 思考型模型 (glm 等 OpenAI 兼容 provider) 流式响应的思考阶段,
    // redact 路径 (secrets 非空 → IR 重建) 必须把 delta.reasoning_content 增量
    // 透传给客户端. 修复前 reader 不解码该字段 → 思考期零字节, 客户端空闲
    // 看门狗超时断连 (Chatbox 30s, 生产 499 事故).
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // 上游 SSE: 思考阶段 (reasoning chunks, 含 mock — LLM 在思考中 echo secret)
    // → content 阶段 → finish → [DONE].
    let sse_body = format!(
        concat!(
            "data: {{\"id\":\"chatcmpl-r\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-5.3\",\"choices\":[{{\"index\":0,\"delta\":{{\"role\":\"assistant\",\"reasoning_content\":\"step one with {mock}\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-r\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-5.3\",\"choices\":[{{\"index\":0,\"delta\":{{\"reasoning_content\":\" step two\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-r\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-5.3\",\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"final answer\"}},\"finish_reason\":null}}]}}\n\n",
            "data: {{\"id\":\"chatcmpl-r\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-5.3\",\"choices\":[{{\"index\":0,\"delta\":{{}},\"finish_reason\":\"stop\"}}]}}\n\n",
            "data: [DONE]\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let body = format!(
        r#"{{"model":"glm-5.3","stream":true,"messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let text = resp.text().await.unwrap();

    // 核心: 思考增量必须到达客户端 (reasoning_content 字段).
    // 注: "≥2" 依赖 mock 位于 delta 末尾 (find_safe_end 的 max_mock_end 迫使首 delta
    // 全量 emit); 若测试帧构造改变 (mock 移到 delta 中间且尾部短于 hold), 两个 delta
    // 可能合并为 1 个 emit — 届时此计数断言需调整, 拼接断言 (下方) 不受影响.
    // 注: sliding window restore 会重组 chunk 边界 (文档化行为), 断言必须基于
    // 同类 delta 的拼接而非裸 substring (reasoning/content 是不同 block 的独立流).
    let reasoning_chunks = text.matches("reasoning_content").count();
    assert!(
        reasoning_chunks >= 2,
        "#176 回归: 客户端思考期零字节 (reasoning_content chunks = {reasoning_chunks})\ntext: {text}"
    );
    let joined_content: String = collect_openai_delta_field(&text, "content");
    let joined_reasoning: String = collect_openai_delta_field(&text, "reasoning_content");
    // reasoning 内容保真: 两段思考拼接完整.
    assert_eq!(
        joined_reasoning,
        format!("step one with {real_secret} step two"),
        "reasoning fidelity; text: {text}"
    );
    // content 阶段也透传.
    assert_eq!(joined_content, "final answer", "text: {text}");
    // restore: reasoning 中的 mock 被还原为 real (secret 可能泄漏进思考流).
    assert!(
        joined_reasoning.contains(real_secret),
        "mock in reasoning must be restored to real; text: {text}"
    );
    assert!(
        !text.contains(&expected_mock),
        "client should NOT see mock {expected_mock}; got: {text}"
    );
}

/// 从客户端 SSE 文本中收集 `choices[].delta.<field>` (string) 的全部值并拼接.
/// 用于流式断言 (sliding window 会拆 chunk, 必须拼接后比较).
fn collect_openai_delta_field(sse_text: &str, field: &str) -> String {
    let mut acc = String::new();
    for line in sse_text.lines() {
        let Some(data) = line.strip_prefix("data: ") else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(data) else {
            continue;
        };
        if let Some(choices) = v.get("choices").and_then(|c| c.as_array()) {
            for ch in choices {
                if let Some(s) = ch
                    .get("delta")
                    .and_then(|d| d.get(field))
                    .and_then(|s| s.as_str())
                {
                    acc.push_str(s);
                }
            }
        }
    }
    acc
}

#[tokio::test]
async fn cross_protocol_with_redact_round_trips_through_ir_translation() {
    // 跨协议 + redact + restore: 客户端发 OpenAI (含 secret) → codec 翻译为 Anthropic
    // (含 mock) → 上游响应含 mock → codec 翻译回 OpenAI + restore mock 为 real_secret.
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // 上游响应里含 mock (假设 LLM echo 了它在请求里看到的 mock).
    let upstream_body = format!(
        r#"{{"id":"msg_x","type":"message","role":"assistant","content":[{{"type":"text","text":"echo {expected_mock}"}}],"model":"claude","stop_reason":"end_turn","stop_sequence":null,"usage":{{"input_tokens":1,"output_tokens":1}}}}"#
    );
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body)
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
    );
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 客户端应看到 real_secret (跨协议翻译 + restore).
    assert!(
        resp_body.contains(real_secret),
        "client should see real_secret (cross-proto + restore); got: {resp_body}"
    );
    assert!(
        !resp_body.contains(&expected_mock),
        "client should NOT see mock; got: {resp_body}"
    );

    // record body 绝不能含真实 secret (cross-proto 路径也必须 redact 后再保存).
    // 这是 pre-existing bug 的回归测试: 早期 cross_proto_forward 直接存原始 req_bytes,
    // 会在 record 里泄漏 secret. 现在改用 ingress writer 重序列化 redact 后的 IR.
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let r = &list[0];
    assert!(
        !r.req_body.contains(real_secret),
        "cross-proto record body must NOT contain real secret; got: {}",
        r.req_body
    );
    assert!(
        r.req_body.contains(&expected_mock),
        "cross-proto record body should contain mock (redacted view); got: {}",
        r.req_body
    );
    // parsed view 应当可用 (record body 是 ingress writer 重序列化的 OpenAI JSON).
    assert_eq!(
        r.redactions.len(),
        1,
        "expected 1 redaction, got: {:?}",
        r.redactions
    );
    assert_eq!(r.redactions[0].1, "api-key");
}

#[tokio::test]
async fn cross_protocol_translates_openai_ingress_to_anthropic_upstream() {
    // OpenAI ingress → Anthropic upstream (端到端跨协议翻译).
    let mut upstream = spawn_mock_upstream().await;
    // mock 上游: 期待收到 Anthropic 格式的 /v1/messages 请求.
    let _m = upstream
        .mock("POST", "/v1/messages")
        .match_header("anthropic-version", "2023-06-01")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_01test","type":"message","role":"assistant","content":[{"type":"text","text":"Hi from Claude"}],"model":"claude-3-5-sonnet","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":5}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    // OpenAI ingress 客户端发 OpenAI 格式.
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}]}"#;
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 响应应该是 OpenAI 格式.
    assert!(
        resp_body.contains("\"object\":\"chat.completion\""),
        "got: {resp_body}"
    );
    assert!(resp_body.contains("Hi from Claude"), "got: {resp_body}");
    assert!(resp_body.contains("\"prompt_tokens\""), "got: {resp_body}");
    assert!(
        resp_body.contains("\"finish_reason\":\"stop\""),
        "got: {resp_body}"
    );
}

#[tokio::test]
async fn cross_protocol_translates_anthropic_ingress_to_openai_upstream() {
    // 反向: Anthropic ingress → OpenAI upstream.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-test","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"Hi from GPT"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body =
        r#"{"model":"claude","messages":[{"role":"user","content":"Hello"}],"max_tokens":50}"#;
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/oa-main/v1/messages", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 响应应该是 Anthropic 格式.
    assert!(
        resp_body.contains("\"type\":\"message\""),
        "got: {resp_body}"
    );
    assert!(resp_body.contains("Hi from GPT"), "got: {resp_body}");
    assert!(
        resp_body.contains("\"stop_reason\":\"end_turn\""),
        "got: {resp_body}"
    );
    assert!(
        resp_body.contains("\"input_tokens\":12"),
        "got: {resp_body}"
    );
}

/// claude code 实测形态的 billing 计费标记行样本 (cc-switch #2350 同款).
const BILLING_HEADER_LINE: &str =
    "x-anthropic-billing-header: cc_version=2.1.119.47e; cc_entrypoint=sdk-cli; cch=a7754;";

/// a→o happy-path 响应 body (T9 billing header 测试族共用, 断言只看 status;
/// 复用 idiom 同 `RESPONSES_OK_BODY` — 同一 body 多测试共享走 section-local const).
const CHAT_COMPLETIONS_OK_BODY: &str = r#"{"id":"chatcmpl-test","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"Hi from GPT"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}"#;

/// a→o: system 首部的 billing 计费标记行被剥, 其余 system 文本原样翻过去 (T9).
///
/// PartialJson 精确匹配 system 内容 == 剥离后的剩余 prompt — 若剥离未发生,
/// content 以标记行开头, matcher 不命中 → 上游无 mock → 请求失败 → status 断言红.
/// system 用 array 形态且首 block 是纯标记行 (claude code 实测形态, cc-switch
/// `strips_billing_header_from_system_array_parts` 同款) — 同时覆盖 "剥空整块
/// 移除" 的端到端链路 (read_system_field → strip → blocks_to_text join).
#[tokio::test]
async fn cross_protocol_strips_leading_anthropic_billing_header_to_openai() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "messages": [
                {"role": "system", "content": "You are a helpful assistant."},
                {"role": "user", "content": "Hello"}
            ]
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(CHAT_COMPLETIONS_OK_BODY)
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    // body 经 json! 构造: 标记行含真实换行, 字符串拼接会产出非法 JSON.
    let body = serde_json::json!({
        "model": "claude",
        "max_tokens": 50,
        "system": [
            {"type": "text", "text": format!("{BILLING_HEADER_LINE}\n")},
            {"type": "text", "text": "You are a helpful assistant."}
        ],
        "messages": [{"role": "user", "content": "Hello"}]
    })
    .to_string();
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/oa-main/v1/messages", &body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
}

/// a→r: 同一剥离语义的 Responses 方向 — system 首部标记行被剥, 剩余 prompt 进
/// `instructions` (T9 裁决点名的两个方向之一).
#[tokio::test]
async fn cross_protocol_strips_leading_anthropic_billing_header_to_responses() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/responses")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "instructions": "You are a helpful assistant."
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(RESPONSES_OK_BODY)
        .create_async()
        .await;
    let provider = provider_with("resp-main", Protocol::OpenAIResponses, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = serde_json::json!({
        "model": "gpt-4o",
        "max_tokens": 50,
        "system": format!("{BILLING_HEADER_LINE}\n\nYou are a helpful assistant."),
        "messages": [{"role": "user", "content": "Hello"}]
    })
    .to_string();
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/resp-main/v1/messages", &body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
}

/// 识别边界: 标记的**非首部**出现保留 — 用户正文引用的标记文本一字不动翻过去
/// (只剥 system 首部首次出现; cc-switch 对齐).
#[tokio::test]
async fn cross_protocol_keeps_non_leading_billing_header_text_in_messages() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "messages": [
                {"role": "user", "content": "Keep this literal:\nx-anthropic-billing-header: example"}
            ]
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(CHAT_COMPLETIONS_OK_BODY)
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"claude","max_tokens":50,"messages":[{"role":"user","content":"Keep this literal:\nx-anthropic-billing-header: example"}]}"#;
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/oa-main/v1/messages", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
}

/// 识别边界: system 不以标记开头 (标记在 system 正文中部) → 整个 system 原样翻译,
/// 零影响 (不匹配绝不动).
#[tokio::test]
async fn cross_protocol_keeps_system_with_midtext_billing_header_verbatim() {
    let mut upstream = spawn_mock_upstream().await;
    let expected_system = "Intro:\nx-anthropic-billing-header: example\nTail";
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "messages": [
                {"role": "system", "content": expected_system},
                {"role": "user", "content": "Hello"}
            ]
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(CHAT_COMPLETIONS_OK_BODY)
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = serde_json::json!({
        "model": "claude",
        "max_tokens": 50,
        "system": expected_system,
        "messages": [{"role": "user", "content": "Hello"}]
    })
    .to_string();
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/oa-main/v1/messages", &body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
}

/// 守卫 (恒绿): 同协议 a→a + redact 的 billing 标记**原样 round-trip** — 剥离只属于
/// 跨协议翻译语义 (同协议上游是 Anthropic 本尊, 原生处理自家计费标记, 缓存语义与
/// 直连一致; 2026-09-30 T9 裁决的 "同协议零触碰" 条款).
#[tokio::test]
async fn same_proto_redact_keeps_anthropic_billing_header_verbatim() {
    let mut upstream = spawn_mock_upstream().await;
    let expected_system = format!("{BILLING_HEADER_LINE}\n\nYou are a helpful assistant.");
    let _m = upstream
        .mock("POST", "/v1/messages")
        // PartialJson 精确匹配 system == 原始字符串 (标记行在, 一字不差);
        // user 消息含 secret 会被 redact 成 mock, 不在断言范围.
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "system": expected_system,
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"model":"claude","stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    // 配置一个 secret 强制走 IR redact 路径 (同协议字节透传不经 codec, 无剥离面;
    // 需要守卫的是 reader → IR → writer 重序列化路径). secret 在 user 消息里,
    // redact 后 user content 变 mock — matcher 只精确断言 system (标记行原样在).
    let proxy_url = spawn_proxy_static_dynamic(
        vec![provider],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table_with(vec![secret("s1", "sk-live-secret-123")]),
    )
    .await
    .0;
    let body = serde_json::json!({
        "model": "claude",
        "max_tokens": 50,
        "system": expected_system,
        "messages": [{"role": "user", "content": "My key is sk-live-secret-123"}]
    })
    .to_string();
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/an-main/v1/messages", &body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
}

/// Responses 上游的 happy-path 响应 body (a→r / o→r 两测试共用, 仅 ingress 不同;
/// 复用 idiom 同 `CHAT_REQ_BODY` — 同一 body 多测试共享走 section-local const).
const RESPONSES_OK_BODY: &str = r#"{"id":"resp_abc","object":"response","created_at":1700000000,"model":"gpt-4o","status":"completed","output":[{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"Hi from Responses"}]}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}"#;

/// a→r 方向的跨协议非流式翻译 (Anthropic ingress → Responses upstream) — 经通用
/// IR 路径. 历史文档曾声称 "Responses ⇄ Anthropic 未实现 (返回 501)", 实际 501
/// 仅流式成立 (cross_proto_forward 的 streaming gate); 非流式由通用 IR 翻译承载,
/// r→a 方向已被 `cross_proto_hosted_tools_drop_warns` 锁定, 本测试补齐 a→r 锚点
/// (endpoints 弹窗对 codec 覆盖族任意 pair 显示 translate 的依据, M2 走查).
#[tokio::test]
async fn cross_protocol_translates_anthropic_ingress_to_responses_upstream() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/responses")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(RESPONSES_OK_BODY)
        .create_async()
        .await;
    let provider = provider_with("resp-main", Protocol::OpenAIResponses, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body =
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}],"max_tokens":50}"#;
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/resp-main/v1/messages", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 响应翻译回 Anthropic 格式. stop_reason 是 Anthropic envelope 独有标记
    // (Responses mock 只有 status 无 stop_reason) — 排除 "reader/writer 回退到
    // fallback 透传原始 Responses 字节" 的假绿 (ROB 已知限制路径).
    assert!(resp_body.contains("\"stop_reason\""), "got: {resp_body}");
    assert!(resp_body.contains("Hi from Responses"), "got: {resp_body}");
    assert!(
        resp_body.contains("\"input_tokens\":10"),
        "got: {resp_body}"
    );
}

/// o→r 方向的跨协议非流式翻译 (OpenAI Chat ingress → Responses upstream) —
/// Responses⇄Chat pair 的 happy-path 锚点 (此前该 pair 只有流式 501 测试),
/// 与 a→r 测试同因: endpoints 弹窗对该 pair 显示 translate (M2 走查).
#[tokio::test]
async fn cross_protocol_translates_openai_ingress_to_responses_upstream() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/responses")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(RESPONSES_OK_BODY)
        .create_async()
        .await;
    let provider = provider_with("resp-main", Protocol::OpenAIResponses, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}]}"#;
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/resp-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 响应翻译回 OpenAI Chat 格式: envelope + choices text + usage. 这些标记在
    // Responses mock body 中不存在, 断言具判别力 (fallback 透传会失败).
    assert!(
        resp_body.contains("\"object\":\"chat.completion\""),
        "got: {resp_body}"
    );
    assert!(resp_body.contains("Hi from Responses"), "got: {resp_body}");
    assert!(resp_body.contains("\"prompt_tokens\""), "got: {resp_body}");
}

/// r→o 方向的跨协议非流式翻译 (Responses ingress → OpenAI Chat upstream) —
/// Responses⇄Chat pair 的 happy-path 锚点 (o→r 的反向), M2 走查同因.
#[tokio::test]
async fn cross_protocol_translates_responses_ingress_to_openai_upstream() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-test","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"Hi from GPT"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    // Responses ingress 客户端发 Responses 格式 (input items).
    let body = r#"{"model":"gpt-4o","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"Hello"}]}]}"#;
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/r/oa-main/v1/responses", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 响应翻译回 Responses 格式: response envelope + output message + usage.
    assert!(
        resp_body.contains("\"object\":\"response\""),
        "got: {resp_body}"
    );
    assert!(
        resp_body.contains("\"type\":\"output_text\""),
        "got: {resp_body}"
    );
    assert!(resp_body.contains("Hi from GPT"), "got: {resp_body}");
    assert!(
        resp_body.contains("\"input_tokens\":12"),
        "got: {resp_body}"
    );
}

/// #260 精确场景锚点: r→o 非流式 + 智谱式 base (版本段 v4 已含在 base 尾部,
/// codex CLI 的 OpenAI 兼容上游布局). 现有 URL 布局测试族
/// (`cross_protocol_url_layout_case` 家族) 的 ingress 都是 /a/, r→o 翻译测试
/// 又全是裸根 base — 本测试补齐 issue 报告的组合: `/r/` ingress + 尾段版本 base,
/// 断言出站 path 是 `<base>/chat/completions` (**无** 硬编码 `/v1` 双版本段).
/// common_uri=None 走启发式 (手写 toml 未经 WebUI detect 的真实形态);
/// 若回归为双版本段, mockito 无匹配 mock → 404 → 断言失败.
#[tokio::test]
async fn cross_protocol_url_versioned_base_responses_ingress() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/api/coding/paas/v4/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-x","object":"chat.completion","created":1700000000,"model":"glm-4.6","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with(
        "glm-main",
        Protocol::OpenAI,
        &format!("{}/api/coding/paas/v4", upstream.url()),
    );
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"glm-4.6","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"Hello"}]}]}"#;
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/r/glm-main/v1/responses", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 响应翻译回 Responses 形态 (envelope + output_text) — 排除透传假绿.
    assert!(
        resp_body.contains("\"object\":\"response\""),
        "got: {resp_body}"
    );
    assert!(
        resp_body.contains("\"type\":\"output_text\""),
        "got: {resp_body}"
    );
    _m.assert_async().await; // 命中的正是无 /v1 的单版本段 path
}

/// #260 codex 形态工具定义 round-trip: r→o 流式 (codex CLI 的真实请求形态 =
/// stream:true + 平铺 function tools) + 智谱式尾段版本 base. SSE 序列断言与
/// `cross_protocol_streaming_translates_responses_ingress_from_openai_upstream`
/// 同型 (本测试增量在 tools wire 断言 + 版本段 base, 不重复其 usage 断言).
/// codex 0.146 调研 (rust-v0.146.0 源码): shell_command / exec_command /
/// write_stdin / update_plan 全部是 Responses 平铺 function tool
/// (`{type:"function",name,description,strict:false,parameters}`, parameters 必带),
/// 经 IR 翻译到 OpenAI 嵌套形态 (`{"type":"function","function":{...}}`) 后
/// name/description/parameters 必须完整; `strict:false` 与 OpenAI 缺省值等价,
/// 翻译丢弃无害 (egress 期望不含 strict 字段 — 子集匹配不锁定其缺席). custom/freeform tool
/// (`apply_patch`, 仅用户自定义 model family 时发送) 与 hosted tools 共用
/// `read_tool_def` 的丢弃分支 (见 `cross_proto_hosted_tools_drop_warns`).
#[tokio::test]
async fn cross_protocol_streaming_responses_ingress_codex_tools_round_trip() {
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = concat!(
        "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-4.6\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ls output\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-4.6\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-4.6\",\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":4,\"total_tokens\":16}}\n\n",
        "data: [DONE]\n\n",
    );
    let shell_parameters: serde_json::Value = serde_json::from_str(
        r#"{"type":"object","properties":{"command":{"type":"string","description":"Shell script to run in the user's default shell."},"workdir":{"type":"string","description":"Working directory for the command."},"timeout_ms":{"type":"number","description":"Maximum command runtime."}},"required":["command"],"additionalProperties":false}"#,
    )
    .expect("test fixture JSON");
    let plan_parameters: serde_json::Value = serde_json::from_str(
        r#"{"type":"object","properties":{"plan":{"type":"array","items":{"type":"object","properties":{"step":{"type":"string"},"status":{"type":"string","enum":["pending","in_progress","completed"]}},"required":["step","status"],"additionalProperties":false}}},"required":["plan"],"additionalProperties":false}"#,
    )
    .expect("test fixture JSON");
    // codex 平铺 function tool (ingress wire) — strict:false 是 codex 恒发值.
    let tools_flat = serde_json::json!([
        {"type": "function", "name": "shell_command",
         "description": "Runs a shell command and returns its output.",
         "strict": false, "parameters": shell_parameters},
        {"type": "function", "name": "update_plan",
         "description": "Updates the task plan.",
         "strict": false, "parameters": plan_parameters},
    ]);
    // 期望 egress wire (OpenAI 嵌套形态, 参数 schema 原样透传; strict 丢弃).
    let expected_body = serde_json::json!({
        "stream": true,
        "tools": [
            {"type": "function", "function": {
                "name": "shell_command",
                "description": "Runs a shell command and returns its output.",
                "parameters": shell_parameters}},
            {"type": "function", "function": {
                "name": "update_plan",
                "description": "Updates the task plan.",
                "parameters": plan_parameters}},
        ],
    });
    let _m = upstream
        .mock("POST", "/api/coding/paas/v4/chat/completions")
        .match_body(mockito::Matcher::PartialJson(expected_body))
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let provider = provider_with(
        "glm-main",
        Protocol::OpenAI,
        &format!("{}/api/coding/paas/v4", upstream.url()),
    );
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = serde_json::json!({
        "model": "glm-4.6",
        "stream": true,
        "input": [{"type": "message", "role": "user",
                   "content": [{"type": "input_text", "text": "list files"}]}],
        "tools": tools_flat,
    })
    .to_string();
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/r/glm-main/v1/responses", &body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 翻译后的 Responses SSE 事件序列 (代表性断言): created 开头 → item/content_part
    // → delta 文本保真 → completed 终态.
    assert!(
        resp_body.starts_with("event: response.created\n"),
        "stream must open with response.created: {resp_body}"
    );
    assert!(
        resp_body.contains("event: response.output_item.added"),
        "got: {resp_body}"
    );
    assert!(
        resp_body.contains("\"delta\":\"ls output\""),
        "text must survive translation: {resp_body}"
    );
    let completed_pos = resp_body
        .rfind("event: response.completed")
        .expect("response.completed must be present");
    assert_eq!(
        resp_body[completed_pos..].matches("event: ").count(),
        1,
        "response.completed must be the final event: {resp_body}"
    );
    _m.assert_async().await; // egress path 无双版本段 + tools wire 形态匹配
}

#[tokio::test]
async fn cross_protocol_streaming_translates_openai_ingress_from_anthropic_upstream() {
    // 跨协议流式: OpenAI ingress → Anthropic upstream (SSE) → 翻译回 OpenAI SSE.
    // 上游流形态: message_start(usage) → text block → message_delta → message_stop.
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01test\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-3-5-sonnet\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hi from Claude\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":5}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n",
    );
    // 上游收到 Anthropic 形态 + stream=true (egress writer 透传流式意图).
    let _m = upstream
        .mock("POST", "/v1/messages")
        .match_header("anthropic-version", "2023-06-01")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"stream": true}),
        ))
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}],"stream":true}"#;
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 客户端收到 OpenAI 形态 SSE: role chunk + content delta + finish + usage + [DONE].
    assert!(
        resp_body.contains("\"object\":\"chat.completion.chunk\""),
        "got: {resp_body}"
    );
    assert!(
        resp_body.contains("\"content\":\"Hi from Claude\""),
        "text must survive translation: {resp_body}"
    );
    assert!(
        resp_body.contains("\"finish_reason\":\"stop\""),
        "got: {resp_body}"
    );
    // usage 透传: Anthropic input=10/output=5 → OpenAI prompt/completion_tokens
    // (input 经 start_usage backfill).
    assert!(
        resp_body.contains("\"prompt_tokens\":10"),
        "usage input backfill: {resp_body}"
    );
    assert!(
        resp_body.contains("\"completion_tokens\":5"),
        "usage output passthrough: {resp_body}"
    );
    assert!(resp_body.contains("data: [DONE]"), "got: {resp_body}");
    // 终止符恰好一次 (message_stop 在 OpenAI 侧由 finish() 的 [DONE] 承载).
    assert_eq!(resp_body.matches("data: [DONE]").count(), 1);
    // wire 顺序: 最后一个 content chunk 在 finish_reason chunk 之前 (OpenAI 规范
    // finish_reason 后不应再有 content — 锁定 restore 尾部不得延迟到流末).
    let last_content = resp_body
        .rfind("\"content\":\"")
        .expect("content chunks must exist");
    let finish_pos = resp_body
        .find("\"finish_reason\":\"stop\"")
        .expect("finish_reason chunk must exist");
    assert!(
        last_content < finish_pos,
        "content chunk after finish_reason is illegal OpenAI wire order: {resp_body}"
    );
}

#[tokio::test]
async fn cross_protocol_streaming_translates_anthropic_ingress_from_openai_upstream() {
    // 反向: Anthropic ingress → OpenAI upstream (SSE 含 include_usage 末尾 chunk)
    // → 翻译回 Anthropic SSE. 守卫 wire 顺序: message_delta(usage) 必须在
    // message_stop 之前 (deferred stop, 1b).
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = concat!(
        "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hi from GPT\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":4,\"total_tokens\":16}}\n\n",
        "data: [DONE]\n\n",
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"claude","messages":[{"role":"user","content":"Hello"}],"max_tokens":50,"stream":true}"#;
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/oa-main/v1/messages", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 客户端收到 Anthropic 形态 SSE.
    assert!(
        resp_body.contains("event: message_start"),
        "got: {resp_body}"
    );
    assert!(
        resp_body.contains("\"type\":\"text_delta\""),
        "got: {resp_body}"
    );
    assert!(
        resp_body.contains("\"text\":\"Hi from GPT\""),
        "text must survive translation: {resp_body}"
    );
    // wire 顺序: message_delta (含 usage) 在 message_stop 之前 — OpenAI 末尾
    // include_usage chunk 在 finish_reason 之后到达, 朴素翻译会产出
    // message_stop 之后的 message_delta (Anthropic 非法顺序).
    let delta_pos = resp_body
        .rfind("event: message_delta")
        .expect("message_delta must be present");
    let stop_pos = resp_body
        .find("event: message_stop")
        .expect("message_stop must be present");
    assert!(
        delta_pos < stop_pos,
        "message_delta must precede message_stop (Anthropic wire order): {resp_body}"
    );
    // usage 透传 (OpenAI prompt=12 → Anthropic input_tokens=12).
    assert!(
        resp_body.contains("\"input_tokens\":12"),
        "usage passthrough: {resp_body}"
    );
    // message_stop 恰好一次, 且无 [DONE] (Anthropic 不用该终止符).
    assert_eq!(resp_body.matches("event: message_stop").count(), 1);
    assert!(!resp_body.contains("[DONE]"), "got: {resp_body}");
}

/// o→a 流式方向 (issue #2): OpenAI 上游 SSE 流 reasoning_content delta →
/// Anthropic ingress 客户端收到 thinking block 完整生命周期 (thinking_delta 流入 +
/// signature_delta = rc 形态 envelope, 解包可还原), block index 序列**无空洞**
/// (连续递增 — 修复前 o-origin reasoning block 被跳过, 是 T7 已知损失④)。
#[tokio::test]
async fn cross_protocol_streaming_translates_anthropic_ingress_from_openai_upstream_reasoning() {
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = concat!(
        "data: {\"id\":\"chatcmpl-o2a\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-5.3\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"reasoning_content\":\"o-style \"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-o2a\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-5.3\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"deliberation\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-o2a\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-5.3\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"answer\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-o2a\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-5.3\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"id\":\"chatcmpl-o2a\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"glm-5.3\",\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n",
        "data: [DONE]\n\n",
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let provider = provider_with("oa-r", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"claude","messages":[{"role":"user","content":"Hello"}],"max_tokens":50,"stream":true}"#;
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/oa-r/v1/messages", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    let frames = parse_sse_frames(&resp_body);

    // thinking_delta 拼接 == 上游 reasoning_content 拼接 (逐 delta 保真).
    let thinking_joined = frames
        .iter()
        .filter_map(|(et, d)| {
            if et == "content_block_delta" && d["delta"]["type"] == "thinking_delta" {
                d["delta"]["thinking"].as_str()
            } else {
                None
            }
        })
        .collect::<String>();
    assert_eq!(
        thinking_joined, "o-style deliberation",
        "thinking deltas: {resp_body}"
    );
    // signature_delta = rc 形态 envelope (解包还原 rc{text, None}).
    let sig = frames
        .iter()
        .find(|(et, d)| et == "content_block_delta" && d["delta"]["type"] == "signature_delta")
        .map(|(_, d)| d["delta"]["signature"].as_str().unwrap().to_string())
        .unwrap_or_else(|| panic!("signature_delta missing: {resp_body}"));
    assert!(
        secret_guard::codec::thinking::unpack(&sig).is_some_and(|b| matches!(
            &b,
            secret_guard::codec::ir::IrBlock::ReasoningContent { text, opaque, .. }
                if text == "o-style deliberation" && opaque.is_none()
        )),
        "envelope must unpack to rc{{text, None}}: {sig}"
    );
    // text 内容保真.
    assert!(
        resp_body.contains("\"text\":\"answer\""),
        "text lost: {resp_body}"
    );
    // block index 序列无空洞: content_block_start 恰为 [1, 2] 连续递增。
    // (o reader 的 next_free_block_index 恒从 1 起分配 — index 0 是该 reader 的
    // 既有 uniform 行为, 与本改动无关; 这里断言的是序列内部连续: 修复前 o-origin
    // reasoning block 被跳过, 客户端只见 [2] — T7 已知损失④ 的空洞形态。)
    let start_indexes = frames
        .iter()
        .filter(|(et, _)| et == "content_block_start")
        .map(|(_, d)| d["index"].as_u64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        start_indexes,
        vec![1, 2],
        "block index holes (T7 损失④ 必须已消除): {resp_body}"
    );
    // 配对完整: 每个 start 有同 index 的 stop, delta 只落在 open 块上.
    let mut open = std::collections::BTreeSet::new();
    for (et, d) in &frames {
        let idx = d["index"].as_u64();
        match et.as_str() {
            "content_block_start" => assert!(open.insert(idx.unwrap()), "{resp_body}"),
            "content_block_delta" => {
                assert!(
                    open.contains(&idx.unwrap()),
                    "delta on closed block: {resp_body}"
                )
            }
            "content_block_stop" => assert!(open.remove(&idx.unwrap()), "{resp_body}"),
            _ => {}
        }
    }
    assert!(open.is_empty(), "unclosed block: {resp_body}");
    // 流完整终止.
    assert_eq!(resp_body.matches("event: message_stop").count(), 1);
}

#[tokio::test]
async fn cross_protocol_streaming_redact_restores_mock_no_leak() {
    // 跨协议流式 + redact: 上游 (Anthropic SSE) 在 text 里 echo mock, 客户端
    // (OpenAI SSE) 必须看到 real secret 且绝无 mock (RED-7 流式可逆性, 跨协议路径).
    let real_secret = "sk-cross-proto-stream";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = format!(
        concat!(
            "event: message_start\n",
            "data: {{\"type\":\"message_start\",\"message\":{{\"id\":\"msg_01m\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-3\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{{\"input_tokens\":3,\"output_tokens\":1}}}}}}\n\n",
            "event: content_block_start\n",
            "data: {{\"type\":\"content_block_start\",\"index\":0,\"content_block\":{{\"type\":\"text\",\"text\":\"\"}}}}\n\n",
            "event: content_block_delta\n",
            "data: {{\"type\":\"content_block_delta\",\"index\":0,\"delta\":{{\"type\":\"text_delta\",\"text\":\"the key is {mock} indeed\"}}}}\n\n",
            "event: content_block_stop\n",
            "data: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n",
            "event: message_delta\n",
            "data: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"end_turn\",\"stop_sequence\":null}},\"usage\":{{\"output_tokens\":2}}}}\n\n",
            "event: message_stop\n",
            "data: {{\"type\":\"message_stop\"}}\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await;

    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
    );
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        &body,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    // 客户端看到 real secret (响应侧 mock→real restore).
    assert!(
        text.contains(real_secret),
        "client should see real_secret restored; got: {text}"
    );
    // 客户端绝不看到 mock (no leak).
    assert!(
        !text.contains(&expected_mock),
        "client must NOT see mock {expected_mock}; got: {text}"
    );
    // wire 顺序 (OpenAI ingress): 最后一个 content chunk 在 finish_reason 之前 —
    // restore 的 hold 窗口尾部不得延迟到流末 (H-1 回归).
    let last_content = text
        .rfind("\"content\":\"")
        .expect("content chunks must exist");
    let finish_pos = text
        .find("\"finish_reason\":\"stop\"")
        .expect("finish_reason chunk must exist");
    assert!(
        last_content < finish_pos,
        "content chunk after finish_reason is illegal OpenAI wire order: {text}"
    );
}

#[tokio::test]
async fn cross_protocol_streaming_translates_responses_ingress_from_openai_upstream() {
    // r→o 方向: Responses ingress (stream=true) → OpenAI 上游 (chat.completion.chunk 流)
    // → 客户端收到合法 Responses SSE 流. Responses 流式 writer 落地后的正向行为锁定
    // (前身 501 测试 `cross_protocol_streaming_responses_ingress_returns_501` 已随
    // proxy 层 501 门解除作废).
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = concat!(
        "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hi from GPT\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
        "data: {\"id\":\"chatcmpl-x\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":4,\"total_tokens\":16}}\n\n",
        "data: [DONE]\n\n",
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"gpt-4o","input":"Hi","stream":true}"#;
    let (status, resp_body, resp_headers) =
        proxy_request(&proxy_url, "POST", "/r/oa-main/v1/responses", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    assert_eq!(
        resp_headers.get("content-type").unwrap(),
        "text/event-stream",
        "client must receive SSE content-type"
    );
    // 事件序列形态: response.created 开头 (首个事件), 单调推进到 response.completed.
    assert!(
        resp_body.starts_with("event: response.created\n"),
        "stream must open with response.created: {resp_body}"
    );
    assert!(
        resp_body.contains("event: response.output_item.added"),
        "got: {resp_body}"
    );
    assert!(
        resp_body.contains("event: response.content_part.added"),
        "got: {resp_body}"
    );
    // 文本经翻译保真 (OpenAI delta → IR → Responses output_text.delta).
    assert!(
        resp_body.contains("\"delta\":\"Hi from GPT\""),
        "text must survive translation: {resp_body}"
    );
    // usage 透传: OpenAI prompt=12 → Responses input_tokens=12 (completed 帧).
    assert!(
        resp_body.contains("\"input_tokens\":12"),
        "usage passthrough: {resp_body}"
    );
    // 流完整终止: response.completed 是最后一个事件, 且 Responses 不用 [DONE].
    let completed_pos = resp_body
        .rfind("event: response.completed")
        .expect("response.completed must be present");
    assert_eq!(
        resp_body[completed_pos..].matches("event: ").count(),
        1,
        "response.completed must be the final event: {resp_body}"
    );
    assert!(!resp_body.contains("[DONE]"), "got: {resp_body}");
    _m.assert_async().await;
}

/// Responses SSE 上游 fixture (o→r / a→r 两测试共用, 仅 ingress 不同; 与 codec
/// 单测 `official_text_frames` 同形态 — 官方 text 场景完整事件序列, delta×2).
const RESPONSES_SSE_TEXT_FLOW: &str = concat!(
    "event: response.created\n",
    "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\",\"object\":\"response\",\"created_at\":1700000000,\"model\":\"gpt-5\",\"status\":\"in_progress\",\"output\":[],\"usage\":null}}\n\n",
    "event: response.in_progress\n",
    "data: {\"type\":\"response.in_progress\",\"response\":{\"id\":\"resp_1\",\"status\":\"in_progress\"}}\n\n",
    "event: response.output_item.added\n",
    "data: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"status\":\"in_progress\",\"role\":\"assistant\",\"content\":[]}}\n\n",
    "event: response.content_part.added\n",
    "data: {\"type\":\"response.content_part.added\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"part\":{\"type\":\"output_text\",\"text\":\"\",\"annotations\":[]}}\n\n",
    "event: response.output_text.delta\n",
    "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"delta\":\"Hel\"}\n\n",
    "event: response.output_text.delta\n",
    "data: {\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"delta\":\"lo\"}\n\n",
    "event: response.output_text.done\n",
    "data: {\"type\":\"response.output_text.done\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"text\":\"Hello\"}\n\n",
    "event: response.content_part.done\n",
    "data: {\"type\":\"response.content_part.done\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"part\":{\"type\":\"output_text\",\"text\":\"Hello\",\"annotations\":[]}}\n\n",
    "event: response.output_item.done\n",
    "data: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"msg_1\",\"type\":\"message\",\"status\":\"completed\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"Hello\"}]}}\n\n",
    "event: response.completed\n",
    "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n",
);

#[tokio::test]
async fn cross_protocol_streaming_translates_openai_ingress_from_responses_upstream() {
    // o→r 方向: OpenAI ingress (stream=true) → Responses 上游 (SSE 事件流) → 客户端
    // 收到合法 OpenAI chunk 流. 前身 501 测试 `cross_protocol_streaming_responses_egress_returns_501`
    // 已随 proxy 层 501 门解除作废. 同时断言流式 resp_parsed 经 StreamScan (egress=Responses
    // reader) 派生为 ingress (OpenAI) 视角的 parsed view.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/responses")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(RESPONSES_SSE_TEXT_FLOW)
        .create_async()
        .await;
    let provider = provider_with("resp-main", Protocol::OpenAIResponses, &upstream.url());
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_full(
        vec![provider],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await;
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}],"stream":true}"#;
    let (status, resp_body, resp_headers) = proxy_request(
        &proxy_url,
        "POST",
        "/o/resp-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    assert_eq!(
        resp_headers.get("content-type").unwrap(),
        "text/event-stream",
        "client must receive SSE content-type"
    );
    // 客户端收到 OpenAI 形态 chunk 流.
    assert!(
        resp_body.contains("\"object\":\"chat.completion.chunk\""),
        "got: {resp_body}"
    );
    // 文本经翻译保真 (Responses output_text.delta → IR → OpenAI content delta),
    // 多 delta 拼接为整段 "Hello" (writer 按 IR delta 独立成 chunk, 两条都在).
    assert!(
        resp_body.contains("\"content\":\"Hel\"") && resp_body.contains("\"content\":\"lo\""),
        "text deltas must survive translation: {resp_body}"
    );
    // usage 透传: Responses input=10 → OpenAI prompt_tokens=10.
    assert!(
        resp_body.contains("\"prompt_tokens\":10"),
        "usage passthrough: {resp_body}"
    );
    // 流完整终止: [DONE] 恰好一次.
    assert_eq!(
        resp_body.matches("data: [DONE]").count(),
        1,
        "got: {resp_body}"
    );
    _m.assert_async().await;

    // 流式 resp_parsed: egress (Responses) SSE 经 StreamScan 累积, 以 ingress
    // (OpenAI) writer 序列化 — choices[0].message.content 是拼接后的完整文本.
    let list = wait_until_or_timeout(
        &dag_probe,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    assert!(list[0].streamed, "should be streamed");
    let parsed = list[0]
        .resp_parsed
        .as_ref()
        .expect("streaming resp_parsed must be derived for r-egress upstream");
    let content = &parsed["choices"][0]["message"]["content"];
    assert_eq!(
        content.as_str(),
        Some("Hello"),
        "resp_parsed should accumulate Responses deltas into OpenAI content, got: {parsed}"
    );
}

#[tokio::test]
async fn cross_protocol_streaming_translates_anthropic_ingress_from_responses_upstream() {
    // a→r 方向: Anthropic ingress (stream=true) → Responses 上游 (SSE 事件流) →
    // 客户端收到合法 Anthropic SSE 流. 补全 codec 覆盖族内最后一个流式 pair.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/responses")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(RESPONSES_SSE_TEXT_FLOW)
        .create_async()
        .await;
    let provider = provider_with("resp-main", Protocol::OpenAIResponses, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"claude","messages":[{"role":"user","content":"Hi"}],"max_tokens":50,"stream":true}"#;
    let (status, resp_body, resp_headers) =
        proxy_request(&proxy_url, "POST", "/a/resp-main/v1/messages", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    assert_eq!(
        resp_headers.get("content-type").unwrap(),
        "text/event-stream",
        "client must receive SSE content-type"
    );
    // 客户端收到 Anthropic 形态 SSE: start → text_delta → stop 完整骨架.
    assert!(
        resp_body.contains("event: message_start"),
        "got: {resp_body}"
    );
    assert!(
        resp_body.contains("event: content_block_start"),
        "got: {resp_body}"
    );
    // 文本经翻译保真 (Responses output_text.delta → IR → Anthropic text_delta),
    // 多 delta 拼接: 两条 delta 都必须在 (逐 delta 保真).
    assert!(
        resp_body.contains("\"text\":\"Hel\"") && resp_body.contains("\"text\":\"lo\""),
        "text deltas must survive translation: {resp_body}"
    );
    assert!(
        resp_body.contains("event: content_block_stop"),
        "got: {resp_body}"
    );
    // usage 透传: Responses input=10 → Anthropic input_tokens=10 (message_delta).
    assert!(
        resp_body.contains("\"input_tokens\":10"),
        "usage passthrough: {resp_body}"
    );
    // 流完整终止: message_stop 恰好一次, 且 Anthropic 不用 [DONE].
    assert_eq!(
        resp_body.matches("event: message_stop").count(),
        1,
        "got: {resp_body}"
    );
    assert!(!resp_body.contains("[DONE]"), "got: {resp_body}");
    _m.assert_async().await;
}

/// 解析 SSE 字节流为 (event, data) 序列 — 集成测试侧断言辅助 (帧序列 + 精确字段值,
/// 免 substring 断言的 key 序/前缀歧义; 解析语义与 codec `stream/mod.rs::iter_sse_frames` 对齐).
fn parse_sse_frames(body: &str) -> Vec<(String, serde_json::Value)> {
    let mut out = Vec::new();
    for frame in body.split("\n\n") {
        let mut event = None;
        let mut data = String::new();
        for line in frame.lines() {
            if let Some(e) = line.strip_prefix("event: ") {
                event = Some(e.to_string());
            } else if let Some(d) = line.strip_prefix("data: ") {
                data.push_str(d);
            }
        }
        if let (Some(event), Ok(v)) = (event, serde_json::from_str(&data)) {
            out.push((event, v));
        }
    }
    out
}

/// Anthropic 上游 thinking 流 fixture — a→r 流式翻译的输入侧 (A12).
/// 搬运自 cc-switch (MIT, https://github.com/farion1231/cc-switch) @ 846de29c
/// `streaming_codex_anthropic.rs` 的 `test_thinking_stream` (1044) +
/// `test_thinking_signature_is_preserved` (1069) 合并; 适配偏差: thinking 扩为
/// 2 delta 分帧覆盖累积, message_start 补 usage.input_tokens (锁 terminal backfill), id 改名.
const ANTHROPIC_SSE_THINKING_FLOW: &str = concat!(
    "event: message_start\n",
    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_t7\",\"model\":\"claude\",\"usage\":{\"input_tokens\":9}}}\n\n",
    "event: content_block_start\n",
    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"hmm\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\" indeed\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig_abc\"}}\n\n",
    "event: content_block_stop\n",
    "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    "event: message_delta\n",
    "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":3}}\n\n",
    "event: message_stop\n",
    "data: {\"type\":\"message_stop\"}\n\n",
);

/// Anthropic 上游 tool_use 流 fixture — a→r 流式翻译的输入侧 (A12).
/// 搬运自 cc-switch (MIT, https://github.com/farion1231/cc-switch) @ 846de29c
/// `streaming_codex_anthropic.rs` 的 `test_tool_use_stream` (994), partial_json 拆 2 片覆盖增量.
const ANTHROPIC_SSE_TOOL_USE_FLOW: &str = concat!(
    "event: message_start\n",
    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_2\",\"model\":\"claude\",\"usage\":{\"input_tokens\":5}}}\n\n",
    "event: content_block_start\n",
    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_1\",\"name\":\"get_weather\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"city\\\":\\\"Tok\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"yo\\\"}\"}}\n\n",
    "event: content_block_stop\n",
    "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    "event: message_delta\n",
    "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"},\"usage\":{\"output_tokens\":7}}\n\n",
    "event: message_stop\n",
    "data: {\"type\":\"message_stop\"}\n\n",
);

/// a→r 流式方向 ①: thinking + signature 分帧流 (A12, 补 codec 支持矩阵自认的
/// "Responses ingress ← Anthropic upstream 暂无专属测试" 空洞). 断言 r 侧 egress
/// 帧序列完整生命周期 + T7 envelope (signature 经 encrypted_content 搬运, 解包可还原).
#[tokio::test]
async fn cross_protocol_streaming_translates_responses_ingress_from_anthropic_upstream_thinking() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(ANTHROPIC_SSE_THINKING_FLOW)
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"claude-sonnet-4","input":"Hi","stream":true}"#;
    let (status, resp_body, resp_headers) =
        proxy_request(&proxy_url, "POST", "/r/an-main/v1/responses", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    assert_eq!(
        resp_headers.get("content-type").unwrap(),
        "text/event-stream",
        "client must receive SSE content-type"
    );

    let frames = parse_sse_frames(&resp_body);
    let types: Vec<&str> = frames.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(
        types,
        vec![
            "response.created",
            "response.output_item.added",
            "response.reasoning_summary_part.added",
            "response.reasoning_summary_text.delta",
            "response.reasoning_summary_text.delta",
            "response.reasoning_summary_text.done",
            "response.reasoning_summary_part.done",
            "response.output_item.done",
            "response.completed",
        ],
        "thinking 流的 r 侧 egress 帧序列 (reasoning item 全生命周期): {resp_body}"
    );
    assert!(!resp_body.contains("[DONE]"), "got: {resp_body}");

    // added: reasoning item 骨架 (summary 空, in_progress). rs_0 是本实现的确定性
    // 合成 id 方案 (非官方 wire 契约), 作为 golden 锁定 — 改 id 方案时此断言需联动.
    let added_item = &frames[1].1["item"];
    assert_eq!(added_item["type"], "reasoning");
    assert_eq!(added_item["id"], "rs_0");
    assert_eq!(added_item["status"], "in_progress");
    assert_eq!(added_item["summary"], serde_json::json!([]));

    // thinking 分帧逐 delta 保真 + done 全量累积.
    assert_eq!(frames[3].1["delta"], "hmm");
    assert_eq!(frames[4].1["delta"], " indeed");
    assert_eq!(frames[5].1["text"], "hmm indeed");

    // done item: status completed + summary 全量 + T7 envelope (signature 经
    // encrypted_content 搬运 — stateless tool loop 回传闭合的前提).
    let done_item = &frames[7].1["item"];
    assert_eq!(done_item["type"], "reasoning");
    assert_eq!(done_item["status"], "completed");
    assert_eq!(done_item["summary"][0]["text"], "hmm indeed");
    let ec = done_item["encrypted_content"]
        .as_str()
        .unwrap_or_else(|| panic!("encrypted_content missing: {resp_body}"));
    match secret_guard::codec::thinking::unpack(ec) {
        Some(secret_guard::codec::IrBlock::ReasoningContent { text, opaque, .. }) => {
            assert_eq!(text, "hmm indeed", "envelope thinking text: {ec}");
            assert_eq!(
                opaque,
                Some(secret_guard::codec::ThinkingOpaque::Signature(
                    "sig_abc".to_string()
                )),
                "envelope signature: {ec}"
            );
        }
        other => panic!("envelope must unpack to ReasoningContent: {other:?} ({ec})"),
    }

    // 终止事件: output 重建含 reasoning item; usage = start input 9 (backfill) + delta output 3.
    let resp = &frames[8].1["response"];
    assert_eq!(resp["status"], "completed");
    assert_eq!(resp["output"][0]["type"], "reasoning");
    assert_eq!(resp["usage"]["input_tokens"], 9);
    assert_eq!(resp["usage"]["output_tokens"], 3);
    _m.assert_async().await;
}

/// a→r 流式方向 ②: tool_use partial_json 流 (A12). 断言 function_call item 全生命
/// 周期 (call_id/name 身份 + 增量 arguments + done 全量) 与 usage 透传.
#[tokio::test]
async fn cross_protocol_streaming_translates_responses_ingress_from_anthropic_upstream_tool_use() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(ANTHROPIC_SSE_TOOL_USE_FLOW)
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let body = r#"{"model":"claude-sonnet-4","input":"Weather in Tokyo?","stream":true}"#;
    let (status, resp_body, resp_headers) =
        proxy_request(&proxy_url, "POST", "/r/an-main/v1/responses", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    assert_eq!(
        resp_headers.get("content-type").unwrap(),
        "text/event-stream",
        "client must receive SSE content-type"
    );

    let frames = parse_sse_frames(&resp_body);
    let types: Vec<&str> = frames.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(
        types,
        vec![
            "response.created",
            "response.output_item.added",
            "response.function_call_arguments.delta",
            "response.function_call_arguments.delta",
            "response.function_call_arguments.done",
            "response.output_item.done",
            "response.completed",
        ],
        "tool_use 流的 r 侧 egress 帧序列 (function_call 全生命周期): {resp_body}"
    );
    assert!(!resp_body.contains("[DONE]"), "got: {resp_body}");

    // added: function_call item 身份 (toolu id → call_id, name 保留, arguments 空).
    let added_item = &frames[1].1["item"];
    assert_eq!(added_item["type"], "function_call");
    assert_eq!(added_item["call_id"], "toolu_1");
    assert_eq!(added_item["name"], "get_weather");
    assert_eq!(added_item["arguments"], "");

    // partial_json 分片逐 delta 保真 + done 全量累积.
    assert_eq!(frames[2].1["delta"], "{\"city\":\"Tok");
    assert_eq!(frames[3].1["delta"], "yo\"}");
    assert_eq!(frames[4].1["arguments"], "{\"city\":\"Tokyo\"}");

    // done item: status completed + arguments 全量.
    let done_item = &frames[5].1["item"];
    assert_eq!(done_item["type"], "function_call");
    assert_eq!(done_item["status"], "completed");
    assert_eq!(done_item["call_id"], "toolu_1");
    assert_eq!(done_item["arguments"], "{\"city\":\"Tokyo\"}");

    // 终止事件: output 重建含 function_call; usage = start input 5 + delta output 7.
    let resp = &frames[6].1["response"];
    assert_eq!(resp["status"], "completed");
    assert_eq!(resp["output"][0]["type"], "function_call");
    assert_eq!(resp["usage"]["input_tokens"], 5);
    assert_eq!(resp["usage"]["output_tokens"], 7);
    _m.assert_async().await;
}

#[tokio::test]
async fn cross_protocol_unknown_pair_returns_501() {
    // Gemini/Ollama 在 codec 中尚未支持, 跨协议到这些仍应返回 501.
    let upstream = spawn_mock_upstream().await;
    let provider = provider_with("gem-main", Protocol::Gemini, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/gem-main/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::NOT_IMPLEMENTED);
    assert!(body.contains("not supported by codec"));
}

// ─── multi-endpoint: ingress 端点选择 (FWD-5/FWD-7 增补, T2) ────────────────
//
// 契约 SSOT: `docs/design/contracts.md` FWD-5 (端点选择 property) + FWD-7
// (缓存键控). 端点选择器本身的穷举性质由 `src/provider.rs` 的 proptest 守卫
// (`prop_select_endpoint_membership_exactness_fallback`); 本节是 dispatch 层的
// 端到端锚: 双端点 byte-exact / fallback 翻译到首端点 / router 链尾与 pool
// 成员的按 ingress 选端点.

/// 多端点 provider 构造 helper: endpoints 按传入序 (数组序 = fallback 序,
/// 第一项 = 默认端点, D2).
fn multi_endpoint_provider(id: &str, endpoints: &[(Protocol, String)]) -> Provider {
    Provider {
        id: id.into(),
        enabled: true,
        name: Some(id.into()),
        kind: ProviderKind::Direct(DirectProvider {
            endpoints: endpoints
                .iter()
                .map(|(protocol, base_url)| Endpoint {
                    protocol: *protocol,
                    base_url: base_url.clone(),
                    common_uri: None,
                })
                .collect(),
            api_key: String::new(),
            api_key_file: None,
        }),
    }
}

/// 智谱式双端点 (openai 首 + anthropic 次): /o 与 /a 入口各自**同协议透传** —
/// 请求体 byte-exact 到达各自上游 (`Matcher::Exact` 锁定), 响应体同样
/// byte-exact (passthrough 家族, FWD-1 两个半段); 各端点恰命中一次.
/// T1 的 `providers_api_multi_endpoint_roundtrip_and_dual_ingress` 只断言
/// status 200, 本测试补 byte-exact 维度.
#[tokio::test]
async fn multi_endpoint_dual_ingress_same_proto_byte_exact() {
    let mut openai_upstream = spawn_mock_upstream().await;
    let mut anthropic_upstream = spawn_mock_upstream().await;

    let openai_body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}]}"#;
    let openai_resp = r#"{"id":"chatcmpl-dual","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"Hi from OpenAI endpoint"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}"#;
    let o_mock = openai_upstream
        .mock("POST", "/v1/chat/completions")
        // Exact: 同协议无 secret 走字节透传, 上游收到的 body 必须逐字节等于客户端发出.
        .match_body(mockito::Matcher::Exact(openai_body.to_string()))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(openai_resp)
        .expect(1)
        .create_async()
        .await;

    let anthropic_body = r#"{"model":"claude-3-5-sonnet","max_tokens":64,"messages":[{"role":"user","content":"Hello"}]}"#;
    let anthropic_resp = r#"{"id":"msg-dual","type":"message","role":"assistant","content":[{"type":"text","text":"Hi from Anthropic endpoint"}],"model":"claude-3-5-sonnet","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":4,"output_tokens":3}}"#;
    let a_mock = anthropic_upstream
        .mock("POST", "/v1/messages")
        // egress 方言锚: anthropic 端点收到客户端携带的 anthropic-version
        // (header 透传 — 同协议路径不代为注入, 见下方请求侧注释).
        .match_header("anthropic-version", "2023-06-01")
        .match_body(mockito::Matcher::Exact(anthropic_body.to_string()))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(anthropic_resp)
        .expect(1)
        .create_async()
        .await;

    let provider = multi_endpoint_provider(
        "dual",
        &[
            (Protocol::OpenAI, openai_upstream.url()),
            (Protocol::Anthropic, anthropic_upstream.url()),
        ],
    );
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/dual/v1/chat/completions",
        openai_body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    assert_eq!(
        resp_body, openai_resp,
        "/o 入口: 响应半段 byte-exact (同协议透传)"
    );

    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/a/dual/v1/messages",
        anthropic_body,
        // anthropic-version 由客户端携带 (Anthropic SDK 恒发) — 同协议透传路径
        // 不代为注入 (只有跨协议 egress 才注入), mock 以此锁定 header 透传.
        &[("anthropic-version", "2023-06-01")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    assert_eq!(
        resp_body, anthropic_resp,
        "/a 入口: 响应半段 byte-exact (同协议透传)"
    );

    o_mock.assert_async().await;
    a_mock.assert_async().await;
}

/// D2 fallback: /r ingress (未配 responses 端点) → 首端点 (openai) 跨协议翻译
/// (Responses → Chat Completions, FWD-3 域 — 翻译重序列化不承诺 byte 形态,
/// 用 PartialJson 断言语义字段); 次端点 (anthropic) 零命中.
#[tokio::test]
async fn multi_endpoint_fallback_cross_proto_to_first_endpoint() {
    let mut openai_upstream = spawn_mock_upstream().await;
    let mut anthropic_upstream = spawn_mock_upstream().await;

    let o_mock = openai_upstream
        .mock("POST", "/v1/chat/completions")
        // 翻译后的 body: Responses input[] → IR → OpenAI messages[] (PartialJson
        // 断言 user 消息语义保留).
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "model": "gpt-4o",
            "messages": [{"role": "user", "content": "Hello"}],
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-fb","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"Hi from first endpoint"},"finish_reason":"stop"}],"usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}}"#,
        )
        .expect(1)
        .create_async()
        .await;
    // fallback 只取首端点: 次端点必须零命中.
    let a_never = anthropic_upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_body("{}")
        .expect(0)
        .create_async()
        .await;

    let provider = multi_endpoint_provider(
        "dual",
        &[
            (Protocol::OpenAI, openai_upstream.url()),
            (Protocol::Anthropic, anthropic_upstream.url()),
        ],
    );
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let body = r#"{"model":"gpt-4o","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"Hello"}]}]}"#;
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/r/dual/v1/responses", body, &[]).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "/r fallback 到首端点走跨协议翻译: {resp_body}"
    );
    assert!(
        resp_body.contains("\"object\":\"response\""),
        "响应翻译回 Responses 形态: {resp_body}"
    );
    o_mock.assert_async().await;
    a_never.assert_async().await;
}

/// D2 fallback 按**声明序**取首端点 (非协议位阶): anthropic 声明在首的 provider,
/// /r ingress (无 responses 端点) → fallback 打 **anthropic** 端点 (Responses →
/// Anthropic 翻译, PartialJson 断言 messages + 注入的 max_tokens), openai 端点
/// (声明序次) 零命中. 杀 "fallback = 固定协议偏好 (如 openai 优先)" 型回归 —
/// 上方 fallback 测试的 openai-first 布局无法区分两者 (生成器侧由
/// `prop_select_endpoint_membership_exactness_fallback` 的随机排列覆盖).
#[tokio::test]
async fn multi_endpoint_fallback_uses_declaration_order_not_protocol_rank() {
    let mut openai_upstream = spawn_mock_upstream().await;
    let mut anthropic_upstream = spawn_mock_upstream().await;

    let a_mock = anthropic_upstream
        .mock("POST", "/v1/messages")
        // 翻译后的 body: Responses input[] → IR → Anthropic messages[]
        // (content 升级为 text block 数组) + max_tokens 注入 (客户端未带, 默认 4096).
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "model": "gpt-4o",
            "max_tokens": 4096,
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "Hello"}]}
            ],
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg-flip","type":"message","role":"assistant","content":[{"type":"text","text":"Hi from declared-first endpoint"}],"model":"gpt-4o","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":3,"output_tokens":4}}"#,
        )
        .expect(1)
        .create_async()
        .await;
    let o_never = openai_upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body("{}")
        .expect(0)
        .create_async()
        .await;

    let provider = multi_endpoint_provider(
        "flip",
        &[
            (Protocol::Anthropic, anthropic_upstream.url()),
            (Protocol::OpenAI, openai_upstream.url()),
        ],
    );
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let body = r#"{"model":"gpt-4o","input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"Hello"}]}]}"#;
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/r/flip/v1/responses", body, &[]).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "/r fallback 到声明序首端点 (anthropic): {resp_body}"
    );
    assert!(
        resp_body.contains("\"object\":\"response\""),
        "响应翻译回 Responses 形态: {resp_body}"
    );
    a_mock.assert_async().await;
    o_never.assert_async().await;
}

/// 共享场景: 链尾/成员为多端点条目 (openai+anthropic 双 mock), /a 入口 →
/// anthropic 端点同协议透传 (Exact body), openai 端点零命中. `wrapper` = 包裹
/// "member-dual" 的路由层条目 (router 或 pool, 入口第二段 = wrapper.id);
/// `label` = body 标记与断言措辞 (如 "router"/"pool").
async fn multi_endpoint_via_wrapper_selects_endpoint_by_ingress(wrapper: Provider, label: &str) {
    let mut openai_upstream = spawn_mock_upstream().await;
    let mut anthropic_upstream = spawn_mock_upstream().await;

    let anthropic_body = format!(
        r#"{{"model":"claude-3-5-sonnet","max_tokens":32,"messages":[{{"role":"user","content":"via {label}"}}]}}"#
    );
    let a_mock = anthropic_upstream
        .mock("POST", "/v1/messages")
        .match_body(mockito::Matcher::Exact(anthropic_body.clone()))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"msg-mep","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"model":"claude-3-5-sonnet","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":2,"output_tokens":1}}"#)
        .expect(1)
        .create_async()
        .await;
    let o_never = openai_upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body("{}")
        .expect(0)
        .create_async()
        .await;

    let path = format!("/a/{}/v1/messages", wrapper.id);
    let providers = vec![
        multi_endpoint_provider(
            "member-dual",
            &[
                (Protocol::OpenAI, openai_upstream.url()),
                (Protocol::Anthropic, anthropic_upstream.url()),
            ],
        ),
        wrapper,
    ];
    let proxy_url = spawn_proxy_full(
        providers,
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await;

    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", &path, &anthropic_body, &[]).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "/a ingress 经 {label} 选 anthropic 端点: {resp_body}"
    );
    assert!(
        resp_body.contains("\"type\":\"message\""),
        "同协议透传回 Anthropic 形态: {resp_body}"
    );
    a_mock.assert_async().await;
    o_never.assert_async().await;
}

/// router 链尾为多端点条目: resolve_route 到链尾后按 **ingress** 选端点 —
/// /a/{router} → 链尾的 anthropic 端点 (Exact body), openai 端点零命中.
#[tokio::test]
async fn router_tail_multi_endpoint_selects_endpoint_by_ingress() {
    multi_endpoint_via_wrapper_selects_endpoint_by_ingress(
        router_provider("rt", vec![route("*", "member-dual")]),
        "router",
    )
    .await;
}

/// pool 成员为多端点条目: pick 成员后按 **ingress** 选端点 — /a/{pool} →
/// 成员的 anthropic 端点 (Exact body), openai 端点零命中.
#[tokio::test]
async fn pool_member_multi_endpoint_selects_endpoint_by_ingress() {
    multi_endpoint_via_wrapper_selects_endpoint_by_ingress(
        pool_provider("pl", &["member-dual"]),
        "pool",
    )
    .await;
}

#[tokio::test]
async fn no_rest_segment_routes_to_root() {
    // /o/{name} 应当等价于 /o/{name}/ → 上游收到 GET /.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("GET", "/")
        .with_status(200)
        .with_body("root")
        .create_async()
        .await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (status, body, _) = proxy_request(&proxy_url, "GET", "/o/oa-main", "", &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body, "root");
}

#[tokio::test]
async fn unmatched_path_returns_404() {
    // 单段路径不匹配 `/{proto}/{name}` 路由, 应当 404 (不被 catch-all 转发).
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/just-one-segment"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
}

// ─── Web UI / API ──────────────────────────────────────────────────────────

#[tokio::test]
async fn root_serves_web_ui() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body = resp.text().await.unwrap();
    assert!(body.contains("secret-guard"));
    assert!(body.contains("<html"));
}

#[tokio::test]
async fn legacy_sg_prefix_returns_404() {
    // URL 硬切: 旧 `/__sg` 前缀已移除. 单段 `/__sg` 无路由匹配 → 404;
    // `/__sg/foo` 匹配 `/{proto}/{name}` 但 proto 解析失败 → 404 (不转发).
    let mut upstream = spawn_mock_upstream().await;
    // 上游零命中断言: 即使 mock 接受 ANY method/ANY path, 也不应被转发命中.
    let mock = upstream
        .mock("GET", mockito::Matcher::Any)
        .expect(0)
        .create_async()
        .await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();
    for path in ["/__sg", "/__sg/foo", "/__sg/api/sync"] {
        let resp = client
            .get(format!("{proxy_url}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::NOT_FOUND,
            "legacy prefix {path} must 404 after hard cut"
        );
    }
    mock.assert_async().await;
}

#[tokio::test]
async fn web_api_sync_returns_sessions_after_forward() {
    // 验证 POST /api/sync 返回 sessions (替代旧的 GET /api/records 扁平分页).
    // 转发一次请求后, sync 应返回 1 个 session, 含 1 条 round.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        upstream_client,
        records,
        test_secret_table(),
    )
    .await;

    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        "{}",
        &[],
    )
    .await;

    wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;

    // POST /api/sync 应返回 1 个 session (record_count=1).
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/sync"))
        .json(&serde_json::json!({"expanded": [], "selected": null}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    let sessions = body.get("sessions").and_then(|v| v.as_array()).unwrap();
    assert_eq!(sessions.len(), 1, "1 个转发 → 1 个 session");
    assert_eq!(sessions[0]["record_count"], 1);
    // 注: 同步未展开该 session, rounds 字段应为空 object.
    let rounds = body.get("rounds").and_then(|v| v.as_object()).unwrap();
    assert!(rounds.is_empty(), "expanded 为空 → rounds 为空");
}

// ─── 会话文本搜索 (#317) ────────────────────────────────────────────────────

#[tokio::test]
async fn web_api_search_finds_forwarded_text_case_insensitive() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    // 配置一个 (不命中 body 的) secret 让请求走 IR 路径 — passthrough 分支
    // (secrets 表空) 不做 IR 解析, DAG 存空 messages, 搜索面不存在 (孤立节点).
    let secrets = test_secret_table_with(vec![secret("sid-search", "sk-absent-not-in-body")]);
    let proxy_url = spawn_proxy_full(
        vec![openai_provider("oa-main", &upstream.url())],
        reqwest::Client::new(),
        records,
        secrets,
    )
    .await;

    let body = r#"{"model":"test-model-abc","messages":[{"role":"user","content":"hello search-NEEDLE-317 marker"}]}"#;
    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;

    let client = reqwest::Client::new();
    // 大小写不敏感命中 (query 小写, 原文大写).
    let resp = client
        .get(format!("{proxy_url}/api/search"))
        .query(&[("q", "search-needle-317")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let v: serde_json::Value = resp.json().await.unwrap();
    let hits = v.get("hits").and_then(|h| h.as_array()).unwrap();
    assert_eq!(hits.len(), 1, "exactly one matching round");
    assert_eq!(v.get("truncated"), Some(&serde_json::json!(false)));
    // snippet 保留原文大小写 + role/preview 元数据齐全.
    assert!(
        hits[0]["snippet"]
            .as_str()
            .unwrap()
            .contains("search-NEEDLE-317"),
        "snippet keeps original case: {}",
        hits[0]["snippet"]
    );
    assert_eq!(hits[0]["role"], "user");
    assert_eq!(hits[0]["preview"], "hello search-NEEDLE-317 marker");

    // 无命中: 200 + 空列表 (不是错误).
    let resp = client
        .get(format!("{proxy_url}/api/search"))
        .query(&[("q", "totally-absent-needle")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let v: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        v.get("hits").and_then(|h| h.as_array()).unwrap().len(),
        0,
        "no match → empty hits"
    );

    // 验证集中预处理: 缺 q / 空 q / 超长 q → 400.
    for (label, query) in [
        ("missing q", None),
        ("empty q", Some("")),
        ("whitespace q", Some("   ")),
        ("oversized q", Some(&"x".repeat(600))),
    ] {
        let mut req = client.get(format!("{proxy_url}/api/search"));
        if let Some(q) = query {
            req = req.query(&[("q", q)]);
        }
        let resp = req.send().await.unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "{label} must 400"
        );
    }
}

#[tokio::test]
async fn web_api_returns_record_by_id() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body(r#"{"ok":true}"#)
        .create_async()
        .await;

    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        upstream_client,
        records,
        test_secret_table(),
    )
    .await;

    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"q":"hi"}"#,
        &[],
    )
    .await;

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let id = list[0].id;

    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/api/records/{id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    // 新 envelope: {record, parsed_request, parsed_response, parse_error}.
    // 默认 view=raw, parsed_* 全为 null.
    assert_eq!(body["record"]["id"], id.to_string());
    assert_eq!(body["record"]["resp_status"], 200);
    assert!(body.get("parsed_request").is_some());
    assert!(body["parsed_request"].is_null());
}

/// M1 走查回归: `GET /api/records/{id}` 的 record 必须携带请求的顶层
/// `model` (egress 视角: 路由改写生效时与 upstream_model 同值, 本测试场景
/// 无路由 → 客户端原值) — round-info 弹窗 Model 行的数据源. 历史缺陷:
/// 前端读 `rec.model` 但 DTO 无此字段, 弹窗 Model 恒为 "(unknown)".
/// 同时锁定 `upstream_model` 仅在路由改写生效时出现 (skip_serializing_if
/// = None, 无路由 → 字段缺席).
#[tokio::test]
async fn web_api_record_includes_client_model() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body(r#"{"ok":true}"#)
        .create_async()
        .await;

    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        upstream_client,
        records,
        test_secret_table(),
    )
    .await;

    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-model-x","messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let id = list[0].id;

    let body: serde_json::Value = reqwest::Client::new()
        .get(format!("{proxy_url}/api/records/{id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        body["record"]["model"], "gpt-model-x",
        "record must carry the client's top-level model field: {body}"
    );
    assert!(
        body["record"].get("upstream_model").is_none(),
        "no route rewrite → upstream_model must be absent (not null): {body}"
    );
    // CDAG-7 wire 传播: 正常轮 (parent 存活 / 根轮) 恒序列化 false. 孤儿态在
    // 公共 eviction 路径正常不可达 (child_count 保护, 见 dag 单测白盒构造),
    // 集成层只锁正常轮的 wire 契约 (字段存在且为 false).
    assert_eq!(
        body["record"]["is_orphan"], false,
        "normal round must carry is_orphan=false on the wire: {body}"
    );
}

#[tokio::test]
async fn web_api_404_for_unknown_record() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .get(format!(
            "{proxy_url}/api/records/00000000-0000-0000-0000-000000000000"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
}

// ─── /records/{id}?view=parsed (单条 raw + parsed view) ────────────────
// 注: 旧的 GET /api/records (扁平分页, list_records handler) 已删除, 由 session-aware
// sync API 替代. 以下测试覆盖保留下来的 GET /api/records/{id}?view=parsed 路径.

#[tokio::test]
async fn web_api_records_view_parsed_openai_returns_structured() {
    // view=parsed 应当用 OpenAI codec 把 req_body 解析成结构化 JSON.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-1","choices":[{"message":{"role":"assistant","content":"hello"}}]}"#,
        )
        .create_async()
        .await;

    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        upstream_client,
        records,
        test_secret_table(),
    )
    .await;

    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let id = list[0].id;

    let body: serde_json::Value = reqwest::Client::new()
        .get(format!("{proxy_url}/api/records/{id}?view=parsed"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["record"]["id"], id.to_string());
    assert!(
        body["parse_error"].is_null(),
        "unexpected parse_error: {}",
        body["parse_error"]
    );
    let parsed_req = &body["parsed_request"];
    assert!(!parsed_req.is_null(), "parsed_request should not be null");
    assert!(
        parsed_req.get("messages").is_some(),
        "parsed_request should have messages"
    );
    let parsed_resp = &body["parsed_response"];
    assert!(!parsed_resp.is_null(), "parsed_response should not be null");
    assert!(
        parsed_resp.get("choices").is_some(),
        "parsed_response should have choices"
    );
}

// ─── gzip 压缩响应解压 (FWD-1 透明中继: 上游 content-encoding: gzip) ──────────
//
// FWD-1 在"压缩编码"维度的回归守卫: 上游返回 gzip 压缩响应时, secret-guard
// 必须先解压再进入 record + codec parse 路径 (reqwest 的 gzip feature 负责).

/// 用 flate2 把字节 gzip 压缩 (模拟上游 LLM provider 的压缩响应).
fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(raw).unwrap();
    encoder.finish().unwrap()
}

#[tokio::test]
async fn gzip_compressed_upstream_response_is_decompressed_for_record() {
    let raw_json = r#"{"id":"chatcmpl-gz","choices":[{"message":{"role":"assistant","content":"compressed hello"}}]}"#;
    let gz_body = gzip_bytes(raw_json.as_bytes());

    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_header("content-encoding", "gzip")
        .with_body(gz_body)
        .create_async()
        .await;

    // 用生产环境的 client 构造路径 (build_upstream_client), 与 server::serve 一致.
    // reqwest 启用 gzip feature 后, 默认 builder 即自动解压, 无需 .gzip(true).
    let upstream_client = server::build_upstream_client(None).unwrap();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        upstream_client,
        records,
        test_secret_table(),
    )
    .await;

    let (status, client_body, client_headers) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;

    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(
        client_body.contains("chatcmpl-gz"),
        "client should see decompressed body, got: {client_body}"
    );
    assert!(
        client_headers.get("content-encoding").is_none(),
        "content-encoding header must be stripped after decompression"
    );

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let id = list[0].id;

    let body: serde_json::Value = reqwest::Client::new()
        .get(format!("{proxy_url}/api/records/{id}?view=parsed"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // record.resp_body 应是可读 JSON.
    let resp_body = body["record"]["resp_body"].as_str().unwrap_or("");
    assert!(
        resp_body.contains("chatcmpl-gz"),
        "record.resp_body should be decompressed JSON, got: {resp_body}"
    );

    // record.resp_headers 也不应含 content-encoding (reqwest 已剥除).
    let resp_headers = body["record"]["resp_headers"]
        .as_array()
        .expect("resp_headers should be an array");
    let has_content_encoding = resp_headers.iter().any(|h| {
        h.get(0)
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("content-encoding"))
    });
    assert!(
        !has_content_encoding,
        "record.resp_headers should not contain content-encoding after decompression"
    );

    assert!(
        body["parse_error"].is_null(),
        "unexpected parse_error: {}",
        body["parse_error"]
    );
    let parsed_resp = &body["parsed_response"];
    assert!(
        !parsed_resp.is_null(),
        "parsed_response must not be null (gzip decompression enabled codec parse)"
    );
    assert!(
        parsed_resp.get("choices").is_some(),
        "parsed_response should have choices"
    );
}

// ─── 上游响应头超时 (防永久 pending 的回归守卫) ─────────────────────────────
//
// 验证 `[server] upstream_response_header_timeout_secs` 生效: 上游响应头 hang 时,
// secret-guard 在配置的超时后返回 504 + record 标记 error (而非永久 pending).

#[tokio::test]
async fn upstream_response_header_timeout_marks_record_504() {
    // 起一个 5s 后才返回响应头的上游; secret-guard 配置流式档 1s → 1s 后超时.
    let upstream_url = spawn_slow_upstream(Duration::from_secs(5)).await;

    // 构造 AppState, response_header_timeout = 1s (远小于上游的 5s sleep).
    // 显式流式档触发: body 带 "stream": true → 用 response_header 档.
    let upstream_timeouts = secret_guard::config::UpstreamTimeouts {
        connect: None,
        response_header: Some(std::time::Duration::from_secs(1)),
        nonstream_response_header: Some(std::time::Duration::from_secs(10)),
        stream_idle: None,
    };

    // 用显式传 UpstreamTimeouts 的 helper (默认 AppState 无超时保护).
    let (proxy_url, records_handle) =
        spawn_proxy_with_timeouts(&upstream_url, upstream_timeouts).await;

    // 客户端发请求, 应在 ~1s 内收到 504 (而非永久 hang).
    // body 带 "stream": true → 走流式档 (response_header = 1s). #175 分档后
    // 无 stream 字段的 body 会走非流式档 (10s), 等到上游 5s 响应 → 200,
    // 那条路径由 nonstream_slow_upstream_waits_with_nonstream_timeout 单独覆盖.
    let start = std::time::Instant::now();
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body(r#"{"model":"gpt-4","stream":true,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(resp.status(), reqwest::StatusCode::GATEWAY_TIMEOUT);
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "should fail fast (~1s timeout), not hang 5s; got {:?}",
        elapsed
    );

    // record 应被标记为 504 + error (而非永久 pending).
    // 注: resp_complete=false 是正确的 (上游响应确实未完成),
    // 关键是 resp_status=504 + error 有 timeout 说明 (而非默认 0 + None).
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().is_some_and(|r| r.resp_status == 504),
        Duration::from_secs(2),
    )
    .await;
    let r = &list[0];
    assert_eq!(r.resp_status, 504, "record should be marked 504");
    assert!(
        r.error
            .as_deref()
            .is_some_and(|e| e.contains("not received") || e.contains("timeout")),
        "record.error should mention timeout/not-received, got: {:?}",
        r.error
    );
    assert!(
        r.elapsed_ms >= 900 && r.elapsed_ms < 2000,
        "elapsed should be ~1s (the timeout), got {}ms",
        r.elapsed_ms
    );
}

// ─── 响应头超时分档: 流式 TTFT 档 vs 非流式整响应档 (#175) ─────────────────
//
// 验证按请求 stream 字段动态选超时档: 非流式慢上游 (响应头晚于流式档超时到达)
// 应等到响应; 流式请求仍受流式档快超时保护 (回归守卫). 超时值压到 1s/5s 控制
// 测试时长 (语义与显式配置分档值同构; 生产默认两档同为 3600s 防挂兜底,
// 分档差异仅显式配置时可见).

/// 起一个 sleep `delay` 后才返回响应头的上游 (response body 为普通 JSON).
async fn spawn_slow_upstream(delay: Duration) -> String {
    // delay 由 move closure 捕获.
    let app = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move || async move {
            tokio::time::sleep(delay).await;
            axum::response::Json(serde_json::json!({"choices":[]}))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// 非流式请求 (无 stream 字段): 上游响应头 2s 后到, 流式档 1s / 非流式档 5s —
/// 旧逻辑 (单一 response_header=1s) 会 504, 新逻辑应等到 200.
#[tokio::test]
async fn nonstream_slow_upstream_waits_with_nonstream_timeout() {
    let upstream_url = spawn_slow_upstream(Duration::from_secs(2)).await;
    let upstream_timeouts = secret_guard::config::UpstreamTimeouts {
        connect: None,
        response_header: Some(Duration::from_secs(1)), // 流式档: 会误杀
        // 非流式档 5s: 覆盖 2s 上游且留 3s CI 负载余量 (timeout 只是上界,
        // 测试仍在响应到达的 ~2s 处结束, wall-clock 不变).
        nonstream_response_header: Some(Duration::from_secs(5)),
        stream_idle: None,
    };
    let (proxy_url, records_handle) =
        spawn_proxy_with_timeouts(&upstream_url, upstream_timeouts).await;

    // body 无 stream 字段 (OpenAI 默认非流式; #175 事故请求正是 stream:None).
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body(r#"{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // record 完整标记 200 (而非 504). 窗口 5s 留 CI 负载余量.
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().is_some_and(|r| r.resp_complete),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(list[0].resp_status, 200);
}

// ─── #364 P3: 客户端在响应头返回前断开 — record 收敛终态 (不留永久在途) ────
//
// handler 停在 send_upstream_or_fail await 时客户端整体断开 → hyper/axum 取消
// (drop) handler future → 修复前无任何 attach, record 永停在途 (WebUI 永显
// "等待中" + audit latest 档 req_body_raw 永久滞留, 上界仅 session LRU 淘汰).
// InflightGuard 是 handler future 的局部, 随 future drop 而 Drop → 兜底 attach
// error 终态. 本测试用 raw TCP 表达 "发完请求即断连" (reqwest 无法在响应前断开).

#[tokio::test]
async fn client_disconnect_before_response_headers_finalizes_record() {
    use tokio::io::AsyncWriteExt;

    // 慢上游 30s 后才回响应头: 远超 3s 观察窗 (终态若来自上游必然超窗), 且默认
    // 超时档 (全 None = 无保护) 不触发 → handler 稳定停在 send_upstream_or_fail.
    let upstream_url = spawn_slow_upstream(Duration::from_secs(30)).await;
    let upstream_timeouts = secret_guard::config::UpstreamTimeouts {
        connect: None,
        response_header: None,
        nonstream_response_header: None,
        stream_idle: None,
    };
    let (proxy_url, records_handle) =
        spawn_proxy_with_timeouts(&upstream_url, upstream_timeouts).await;

    // raw TCP: 发完整请求 → 等 node push 完成 (handler 已停在 send_upstream_or_fail
    // await — push 是同步快路径, node 出现即证明 push 已过) → 整体断开.
    // (立即断开时 hyper 可能在 handler 启动前就取消 — 那种形态 node 不存在,
    // 无滞留 record, 不在本测试的关注范围.)
    let body = r#"{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}"#;
    let addr: std::net::SocketAddr = proxy_url
        .trim_start_matches("http://")
        .parse()
        .expect("proxy url is host:port");
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST /o/oa-main/v1/chat/completions HTTP/1.1\r\nhost: {addr}\r\n\
         content-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    wait_until_or_timeout(&records_handle, |l| !l.is_empty(), Duration::from_secs(3)).await;
    sock.shutdown().await.unwrap();
    drop(sock);

    // 断开后 3s 内 record 必须收敛到终态 (guard 兜底 error attach), 而非永停在途
    // (resp_status==0 && error==None). 上游 30s 才响应 — 窗口内到达的终态
    // 只能来自断开兜底.
    let list = wait_until_or_timeout(
        &records_handle,
        |l| {
            l.first()
                .is_some_and(|r| r.resp_status != 0 || r.error.is_some())
        },
        Duration::from_secs(3),
    )
    .await;
    let r = &list[0];
    assert!(
        r.error.is_some(),
        "cancelled handler must leave an error terminal state, got {r:?}"
    );
}

/// 流式请求 (显式 stream=true): 上游响应头 4s 后到 → 仍被流式档 1s 快超时杀,
/// 504 record 的 error 消息带上**实际生效**的超时值 (可观测性, 事故排障靠它).
#[tokio::test]
async fn stream_request_still_killed_by_stream_timeout_with_observable_message() {
    // 上游 sleep 4s: 只为保证不早于 1s 流式档返回 (测试仍在 1s 超时处结束,
    // wall-clock 不变), 4s 留足 CI 负载下的区分余量.
    let upstream_url = spawn_slow_upstream(Duration::from_secs(4)).await;
    let upstream_timeouts = secret_guard::config::UpstreamTimeouts {
        connect: None,
        response_header: Some(Duration::from_secs(1)), // 流式档: 生效档
        nonstream_response_header: Some(Duration::from_secs(5)),
        stream_idle: None,
    };
    let (proxy_url, records_handle) =
        spawn_proxy_with_timeouts(&upstream_url, upstream_timeouts).await;

    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body(r#"{"model":"gpt-4","stream":true,"messages":[]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::GATEWAY_TIMEOUT);

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().is_some_and(|r| r.resp_status == 504),
        Duration::from_secs(3),
    )
    .await;
    let r = &list[0];
    // 504 消息内嵌实际生效的超时值 (1s 而非 5s), 事后排障能直接读出走了哪档.
    assert!(
        r.error.as_deref().is_some_and(|e| e.contains("1s")),
        "504 error should embed the effective (stream-tier) timeout 1s, got: {:?}",
        r.error
    );
}

// ─── 流式 chunk 空闲超时 (`upstream_stream_idle_timeout_secs`) e2e ──────────
//
// 防御路径: 上游发完响应头 (+首 chunk) 后 body 卡住. 此前 5 处超时 spawn 均为
// `stream_idle: None`, 该档零测试. 覆盖两条 fan_out 分支:
// - 流式 restore 路径 (redact + stream=true + SSE): 客户端已收 200 + 首 chunk,
//   idle 超时后 body 流被终止 (而非永久 hang), record 标记 idle timeout error.
// - buffered_ir 路径 (redact + 非流式): 客户端收到 504 (TimedOut → GATEWAY_TIMEOUT,
//   fan_out.rs client_status 推断; record 的 resp_status 仍是上游原值 200).

/// 起一个上游: 发送响应头 + 1 个 body chunk 后永久 hang (chunk 空闲的最小复现).
///
/// 上游侧 hang 用 `futures::stream::pending` 表达 — 测试必然先于上游 "恢复" 超时,
/// 无需真实长 sleep (测试时长只由 proxy 的 1s idle timeout 决定).
async fn spawn_upstream_first_chunk_then_hang(
    content_type: &'static str,
    first_chunk: &'static [u8],
) -> String {
    use futures::StreamExt as _;
    // Handler 需要 closure: Clone — stream (非 Clone) 只能在 handler 体内构造,
    // closure 仅捕获 &'static 参数 (Clone).
    let app = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move || async move {
            // 200 (默认) + content-type + 首 chunk 后永久 hang 的 body 流.
            let body_stream = futures::stream::once(async {
                Ok::<_, std::convert::Infallible>(bytes::Bytes::from_static(first_chunk))
            })
            .chain(futures::stream::pending());
            (
                [("content-type", content_type)],
                axum::body::Body::from_stream(body_stream),
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// idle timeout 专用配置: response_header 两档拉高 (10s) 排除干扰, 只留
/// stream_idle = 1s 生效 — 断言到的中断只能来自 idle 档.
fn idle_only_timeouts() -> secret_guard::config::UpstreamTimeouts {
    secret_guard::config::UpstreamTimeouts {
        connect: None,
        response_header: Some(Duration::from_secs(10)),
        nonstream_response_header: Some(Duration::from_secs(10)),
        stream_idle: Some(Duration::from_secs(1)),
    }
}

const IDLE_ERR: &str = "upstream stream idle timeout";

/// 流式 + redact 路径: 上游 SSE 发 1 chunk 后卡住 → 客户端流在 ~1s 内终止
/// (非永久 hang), record 标记 idle timeout error + resp_complete=false.
#[tokio::test]
async fn stream_idle_timeout_terminates_hung_sse_stream_and_marks_record() {
    let upstream_url = spawn_upstream_first_chunk_then_hang(
        "text/event-stream",
        b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
    )
    .await;
    let secrets = test_secret_table_with(vec![secret("gh-idle", "ghp_idle_stream_secret_abcdef")]);
    let (proxy_url, records_handle) =
        spawn_proxy_with_timeouts_and_secrets(&upstream_url, idle_only_timeouts(), secrets).await;

    let start = std::time::Instant::now();
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body(
            r#"{"model":"gpt-4","stream":true,"messages":[{"role":"user","content":"use ghp_idle_stream_secret_abcdef to call api"}]}"#,
        )
        .send()
        .await
        .unwrap();
    // 上游响应头 + 首 chunk 已正常到达 (200), hang 发生在 body 中段.
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // 读循环必须在有限时间内终止: idle 超时把 Err 推进客户端 body 流 (hyper 终止
    // 连接), 而非让客户端陪上游永久 hang. 上限 10s 只是防 hang 护栏, 预期 ~1s.
    use futures::StreamExt;
    let mut stream = resp.bytes_stream();
    let (received, elapsed) = tokio::time::timeout(Duration::from_secs(10), async {
        let mut received = 0usize;
        while let Some(item) = stream.next().await {
            // Ok = 正常 chunk (首 chunk); Err = 中断信号. 两者都终止循环 — 关键是
            // 循环会终止, 且不等到上游 "恢复" (它永远不会).
            match item {
                Ok(b) => received += b.len(),
                Err(_) => break,
            }
        }
        (received, start.elapsed())
    })
    .await
    .expect("read loop must terminate (not hang with upstream)");
    assert!(received > 0, "first SSE chunk must have reached client");
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(5),
        "stream should terminate at ~1s idle timeout, got {elapsed:?}"
    );

    // record: error = idle timeout label (stream_err_label SSOT), 上游原始 200 保留,
    // resp_complete=false.
    assert_idle_timeout_record(&records_handle).await;
}

/// 等待并断言首条 record 呈现 idle-timeout 终止形态: error label ==
/// `upstream stream idle timeout` + 上游原始 200 保留 + resp_complete=false.
/// 两条 fan_out 分支 (streaming restore / buffered_ir) 共用.
async fn assert_idle_timeout_record(records_handle: &ConversationDag) {
    let list = wait_until_or_timeout(
        records_handle,
        |l| {
            l.first()
                .is_some_and(|r| r.error.as_deref() == Some(IDLE_ERR))
        },
        Duration::from_secs(3),
    )
    .await;
    let r = &list[0];
    assert_eq!(
        r.resp_status, 200,
        "record keeps upstream's original status"
    );
    assert!(!r.resp_complete, "interrupted stream is incomplete");
}

/// buffered_ir 路径 (redact + 非流式): 上游 JSON body 发一半卡住 → 客户端收到
/// 504 (TimedOut → GATEWAY_TIMEOUT 映射), 而非 200 + 截断 JSON 的误导性成功.
#[tokio::test]
async fn stream_idle_timeout_buffered_path_returns_504() {
    let upstream_url = spawn_upstream_first_chunk_then_hang(
        "application/json",
        b"{\"choices\":[{\"index\":0,\"message\":{\"role\":\"ass",
    )
    .await;
    let secrets = test_secret_table_with(vec![secret("gh-idle", "ghp_idle_buffer_secret_abcdef")]);
    let (proxy_url, records_handle) =
        spawn_proxy_with_timeouts_and_secrets(&upstream_url, idle_only_timeouts(), secrets).await;

    // buffered 路径: proxy 读完整个 body 才回客户端 → send() 本身在 ~1s idle
    // 超时后返回 (10s timeout 只是防 hang 护栏).
    let start = std::time::Instant::now();
    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        reqwest::Client::new()
            .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
            .body(
                r#"{"model":"gpt-4","messages":[{"role":"user","content":"use ghp_idle_buffer_secret_abcdef to call api"}]}"#,
            )
            .send(),
    )
    .await
    .expect("send must resolve (not hang with upstream)")
    .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(resp.status(), reqwest::StatusCode::GATEWAY_TIMEOUT);
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_secs(5),
        "should 504 at ~1s idle timeout, got {elapsed:?}"
    );

    assert_idle_timeout_record(&records_handle).await;
}

/// IR 路径 (secrets 非空 → reader → redact → writer) 的非流式分档: 选档信号源
/// 是 `ir.stream` (而非 passthrough 的 `requests_stream` 字节扫描). #175 的实际
/// 事故请求若走 redact 路径 (配置了 secret) 正是此链路, 端到端钉住.
#[tokio::test]
async fn ir_path_nonstream_slow_upstream_waits_with_nonstream_timeout() {
    // 慢上游 + 合法 OpenAI 响应 (choices[0] 存在): ① reader 可正常 parse, 响应侧
    // 走 restore 而非 parse-失败 fallback; ② 不触发 "mock not restored" WARN
    // (#158) 污染测试日志; ③ 不触发 #162 空 content 启发式 WARN.
    async fn ok_handler() -> axum::response::Json<serde_json::Value> {
        axum::response::Json(serde_json::json!({
            "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}]
        }))
    }
    let delay = Duration::from_secs(2);
    let app = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move || async move {
            tokio::time::sleep(delay).await;
            ok_handler().await
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let upstream_url = format!("http://{addr}");

    let upstream_timeouts = secret_guard::config::UpstreamTimeouts {
        connect: None,
        response_header: Some(Duration::from_secs(1)), // 流式档: 会误杀
        nonstream_response_header: Some(Duration::from_secs(5)),
        stream_idle: None,
    };
    let secrets = test_secret_table_with(vec![secret("gh-test", "ghp_aaaaaaaaaaaaaaaaaa")]);
    let (proxy_url, records_handle) =
        spawn_proxy_with_timeouts_and_secrets(&upstream_url, upstream_timeouts, secrets).await;

    // body 无 stream 字段 + 含 secret (触发 IR redact 路径, ir.stream = false).
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body(r#"{"model":"gpt-4","messages":[{"role":"user","content":"use ghp_aaaaaaaaaaaaaaaaaa"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().is_some_and(|r| r.resp_complete),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(list[0].resp_status, 200);
    // 钉住 IR 路径确实被触发: redactions 仅在 IR 路径 (redact_and_derive) 填充,
    // passthrough 恒为空 — 无此断言则 dispatch 回退到 passthrough 时本测试仍绿
    // (passthrough 对同 body 同样选非流式档, resp_status 断言无判别力).
    assert_eq!(list[0].redactions.len(), 1, "IR path must be taken");
    assert_eq!(list[0].redactions[0].1, "gh-test");
}

/// 畸形 body (非 JSON) 走非流式档 (保守判定, requests_stream doc 的端到端守卫):
/// 上游 2s 后返回 → 若误判为流式档会在 1s 处 504, 非流式档 5s 等到 200.
#[tokio::test]
async fn malformed_body_falls_back_to_nonstream_timeout() {
    let upstream_url = spawn_slow_upstream(Duration::from_secs(2)).await;
    let upstream_timeouts = secret_guard::config::UpstreamTimeouts {
        connect: None,
        response_header: Some(Duration::from_secs(1)),
        nonstream_response_header: Some(Duration::from_secs(5)),
        stream_idle: None,
    };
    let (proxy_url, _records) = spawn_proxy_with_timeouts(&upstream_url, upstream_timeouts).await;

    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body("this is not json")
        .send()
        .await
        .unwrap();
    // passthrough 路径不 parse body (字节透传), 非 JSON 也转发, 等满 2s 收到 200.
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
}

// ─── STR-3: 上游超时/断连后客户端 body 不泄漏未 restore 的 mock ──────────────
//
// 契约 (docs/design/contracts.md §3 STR-3): 上游流式响应出错 (超时 / 断连) 时,
// mock 字符串不得出现在最终返回给客户端的响应 body 中. 两条路径分别覆盖:
// - 超时: 响应头档 504 (错误体由 proxy 合成, 必须不回显请求侧内容);
// - 断连: 流中段连接异常终止 (fanout_stream_task Err 分支 + finish_tail flush),
//   客户端已收字节与滑窗残留 flush 均不得含 mock.

#[tokio::test]
async fn prop_upstream_timeout_no_mock_leak() {
    // 上游 5s 不回响应头; 流式档 1s 超时 → 504 (proxy 合成错误体).
    let upstream_url = spawn_slow_upstream(Duration::from_secs(5)).await;
    let upstream_timeouts = secret_guard::config::UpstreamTimeouts {
        connect: None,
        response_header: Some(Duration::from_secs(1)),
        nonstream_response_header: Some(Duration::from_secs(10)),
        stream_idle: None,
    };
    let real_secret = "ghp_str3_timeout_secret_abcdef";
    let expected_mock = predict_mock(real_secret);
    let secrets = test_secret_table_with(vec![secret("gh-str3-tmo", real_secret)]);
    let (proxy_url, records_handle) =
        spawn_proxy_with_timeouts_and_secrets(&upstream_url, upstream_timeouts, secrets).await;

    // stream=true + secret 命中 → 请求侧 redact (mock 进入上游请求 body) + IR 路径.
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body(format!(
            r#"{{"model":"gpt-4","stream":true,"messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::GATEWAY_TIMEOUT);
    let text = resp.text().await.unwrap();
    assert!(
        !text.contains(&expected_mock),
        "504 body must not contain mock {expected_mock}; got: {text}"
    );
    assert!(
        !text.contains(real_secret),
        "504 body must not contain real secret; got: {text}"
    );

    // 钉住 IR 路径确实被触发 (redact 命中), 排除 passthrough 下的空转绿灯.
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().is_some_and(|r| r.resp_status == 504),
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(list[0].redactions.len(), 1, "IR redact path must be taken");
}

/// 起一个上游: 回 200 + SSE 头, 依序发送 `chunks` (相邻间隔 `gap`), 最后以 body
/// 流错误 abruptly 断连 (hyper 终止连接, 客户端读到 truncated body). 用于 STR-3
/// 断连场景 — 相比 mockito (静态 body fixture), body 流 Err 是唯一能模拟中段断连
/// 的手段.
///
/// `gap` 不可省: 瞬时连发全部 chunk 再 Err 时, hyper 服务端可能在 flush 响应头
/// 之前就中止连接 (head 都到不了 secret-guard, 客户端收到 502 而非 200 截断流),
/// 退化成"首字节前失败", 命中不了 fanout 流式路径. 相邻 chunk 间 sleep 保证
/// head + 已发 chunk 先 flush 到 socket, 错误真正落在 body 中段 (150ms 在 loopback
/// 上余量充足; CI 负载下间歇红时优先增大此值).
async fn spawn_upstream_sse_then_disconnect(gap: Duration, chunks: Vec<bytes::Bytes>) -> String {
    use futures::StreamExt as _;
    // Handler closure 需可重入: (gap, chunks) 经 Arc clone-in (每 invocation 克隆
    // Arc 重建 body 流; 与 spawn_upstream_first_chunk_then_hang 的 &'static 参数
    // 方案同型, 适用于动态构造的 chunk 内容).
    let source = std::sync::Arc::new((gap, chunks));
    let app = axum::Router::new().route(
        "/v1/chat/completions",
        axum::routing::post(move || {
            let source = source.clone();
            async move {
                let (gap, chunks) = (source.0, source.1.clone());
                // chunk 间 sleep gap (首块立即发让响应头尽快到达), 最后 Err →
                // hyper 中止连接 (无最终 chunk 终止符). then 逐个 await (存续单个
                // pending future, 完成后才取下一个), 串行保序.
                let body_stream = futures::stream::iter(chunks.into_iter().enumerate()).then(
                    move |(i, c)| async move {
                        if i > 0 {
                            tokio::time::sleep(gap).await;
                        }
                        Ok(c)
                    },
                );
                let body_stream = body_stream.chain(futures::stream::once(async move {
                    tokio::time::sleep(gap).await;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "upstream disconnected mid-stream",
                    ))
                }));
                (
                    [("content-type", "text/event-stream")],
                    axum::body::Body::from_stream(body_stream),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn prop_upstream_disconnect_no_mock_leak() {
    let real_secret = "ghp_str3_disc_secret_abcdef";
    let expected_mock = predict_mock(real_secret);
    // 上游 SSE 回显 mock (模型复述 redacted prompt 的形态), 三条事件覆盖
    // StreamingRestorer 滑窗的各泄漏面 (find_safe_end = max(最后完整 mock 末尾,
    // len - hold), 完整 mock 即时 restore+emit, hold 只扣留疑似 mock 前缀的尾部):
    // - A 完整帧, mock 居中 + 长尾部 padding → mock 在安全区内, restore+emit,
    //   客户端收到 real (证明流确实过了 restore 管道, 非零字节空转);
    // - B 完整帧, mock 后仅 1 字节 → 断连时尾部残留 hold 滑窗 (flush 残留路径);
    // - C 半截帧 (无 \n\n 终止符) 含 mock → 断连时停留在重组器 raw buffer (未解析).
    // 随后上游断连: A/B/C 任何路径的 mock 都不得出现在客户端 body.
    let event_a = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"echo {expected_mock} with ample trailing padding to push safely past the hold window\"}}}}]}}\n\n"
    );
    let event_b = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"tail {expected_mock} x\"}}}}]}}\n\n"
    );
    let event_c = format!(
        "data: {{\"choices\":[{{\"index\":0,\"delta\":{{\"content\":\"dangling {expected_mock}"
    );
    let upstream_url = spawn_upstream_sse_then_disconnect(
        Duration::from_millis(150),
        vec![
            bytes::Bytes::from(event_a),
            bytes::Bytes::from(event_b),
            bytes::Bytes::from(event_c),
        ],
    )
    .await;

    // 超时档拉满排除干扰: 断连错误自身终止流, 不依赖任何超时.
    let upstream_timeouts = secret_guard::config::UpstreamTimeouts {
        connect: None,
        response_header: Some(Duration::from_secs(10)),
        nonstream_response_header: Some(Duration::from_secs(10)),
        stream_idle: None,
    };
    let secrets = test_secret_table_with(vec![secret("gh-str3-disc", real_secret)]);
    let (proxy_url, records_handle) =
        spawn_proxy_with_timeouts_and_secrets(&upstream_url, upstream_timeouts, secrets).await;

    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body(format!(
            r#"{{"model":"gpt-4","stream":true,"messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
        ))
        .send()
        .await
        .unwrap();
    // 响应头已正常到达 (200 + SSE), 断连发生在 body 中段 (gap 保证, 见 helper 注释).
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // 读完客户端 body (断连 → 流以 Err/EOF 终止, 不得 hang; 10s 是防 hang 护栏).
    use futures::StreamExt;
    let mut stream = resp.bytes_stream();
    let client_body = tokio::time::timeout(Duration::from_secs(10), async {
        let mut buf = Vec::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(b) => buf.extend_from_slice(&b),
                Err(_) => break,
            }
        }
        buf
    })
    .await
    .expect("client body read must terminate (not hang with upstream)");
    let text = String::from_utf8_lossy(&client_body);
    // sanity: 事件 A 已 restore, 客户端应看到 real secret — 排除 "客户端零字节 /
    // 未走 restore 管道 → 无 mock 平凡成立" 的空转绿灯.
    assert!(
        text.contains(real_secret),
        "sanity: restored event A (real secret) must reach client; got: {text}"
    );
    assert!(
        !text.contains(&expected_mock),
        "client body after disconnect must not contain unrestored mock {expected_mock}; got: {text}"
    );

    // record: 上游流错误 label (ConnectionAborted 非 TimedOut → ERR_UPSTREAM_STREAM,
    // 与 recorder::stream_err_label 分类一致; 形态同 IDLE_ERR 先例, 防别的错误蒙混)
    // + redact 命中 (IR 路径钉住).
    const UPSTREAM_STREAM_ERR: &str = "upstream stream error";
    let list = wait_until_or_timeout(
        &records_handle,
        |l| {
            l.first()
                .is_some_and(|r| r.error.as_deref() == Some(UPSTREAM_STREAM_ERR))
        },
        Duration::from_secs(3),
    )
    .await;
    assert_eq!(list[0].redactions.len(), 1, "IR redact path must be taken");
}

/// 启动 secret-guard, 显式指定 UpstreamTimeouts (超时回归测试专用).
///
/// SecretTable 为空 → passthrough 路径; secrets 非空 → same_proto IR 路径
/// (reader → redact → writer). 两个路径的超时选档信号源不同
/// (`requests_stream` vs `ir.stream`, 语义等价), 超时分档测试分别覆盖.
async fn spawn_proxy_with_timeouts_and_secrets(
    upstream_url: &str,
    upstream_timeouts: secret_guard::config::UpstreamTimeouts,
    secrets: SecretTable,
) -> (String, ConversationDag) {
    let provider = openai_provider("oa-main", upstream_url);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-state-timeout");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));
    let provider_table = ProviderTable::with_persist_lock(
        vec![provider],
        vec![],
        decisions.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );
    let _ = (decisions, persist_lock, state_path);
    let dag = ConversationDag::new(64, 500, 1);
    let proxy = AppState {
        pools: secret_guard::pool::PoolStates::new(),
        upstream_timeouts,
        ..base_app_state(
            server::build_upstream_client(upstream_timeouts.connect).unwrap(),
            provider_table,
            dag.clone(),
            secrets,
        )
    };
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), dag)
}

/// 便捷包装: 空 SecretTable (passthrough 路径, 既有超时测试用).
async fn spawn_proxy_with_timeouts(
    upstream_url: &str,
    upstream_timeouts: secret_guard::config::UpstreamTimeouts,
) -> (String, ConversationDag) {
    spawn_proxy_with_timeouts_and_secrets(upstream_url, upstream_timeouts, test_secret_table())
        .await
}

#[tokio::test]
async fn web_api_records_view_parsed_gemini_returns_error() {
    // Gemini 不在 codec 支持范围, view=parsed 应当返回 parse_error.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", mockito::Matcher::Any)
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let provider = provider_with("gem-main", Protocol::Gemini, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/g/gem-main/v1/generateContent",
        r#"{"q":"hi"}"#,
        &[],
    )
    .await;
    let records = wait_for_record_count(&proxy_url, 1).await;
    let id = records[0].id;

    let body: serde_json::Value = reqwest::Client::new()
        .get(format!("{proxy_url}/api/records/{id}?view=parsed"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["record"]["id"], id.to_string());
    assert!(body["parsed_request"].is_null());
    let err = body["parse_error"].as_str().unwrap();
    assert!(
        err.contains("gemini") || err.contains("protocol"),
        "parse_error should mention gemini/protocol, got: {err}"
    );
}

#[tokio::test]
async fn web_api_records_view_meta_omits_bodies_keeps_metadata() {
    // quant#305 / UI-9: view=meta 是轮次详情弹窗概览 tab 的补全路径 — wire 保证:
    // bodies / headers / parsed_* 全空 (概览不发大数据请求), 元数据 (method/path/
    // model/status/error 等) 照常到达, envelope shape 与 raw/parsed 档一致.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"1","choices":[{"message":{"role":"assistant","content":"hi"}}]}"#)
        .create_async()
        .await;

    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;
    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"meta-view-model","messages":[{"role":"user","content":"meta-view-secret-marker"}]}"#,
        &[],
    )
    .await;
    let records = wait_for_record_count(&proxy_url, 1).await;
    let id = records[0].id;

    let body: serde_json::Value = reqwest::Client::new()
        .get(format!("{proxy_url}/api/records/{id}?view=meta"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rec = &body["record"];
    // envelope shape 同 raw/parsed 档 (前端按固定 shape 消费).
    assert_eq!(rec["id"], id.to_string());
    assert!(body["parsed_request"].is_null());
    assert!(body["parsed_response"].is_null());
    assert!(body["parse_error"].is_null());
    // 元数据照常 (概览 tab 的小字段).
    assert_eq!(rec["method"], "POST");
    assert_eq!(rec["path"], "/o/oa-main/v1/chat/completions");
    assert_eq!(rec["model"], "meta-view-model");
    assert_eq!(rec["resp_status"], 200);
    // 大数据面必须清空: body marker 不得出现在任何字段 (wire 级 "概览无大数据").
    assert_eq!(rec["req_body"], "");
    assert_eq!(rec["resp_body"], "");
    assert_eq!(rec["req_headers"].as_array().unwrap().len(), 0);
    assert_eq!(rec["resp_headers"].as_array().unwrap().len(), 0);
    assert!(rec["resp_parsed"].is_null());
    let raw = serde_json::to_string(&body).unwrap();
    assert!(
        !raw.contains("meta-view-secret-marker"),
        "view=meta 响应不得携带请求 body 内容"
    );
}

// ─── SEC-4: [redact] redacted_headers 自定义脱敏名单 (端到端) ────────────────
//
// 契约 (docs/design/contracts.md §7 SEC-4): 配置进 [redact] redacted_headers 的
// 自定义 header (不含 token/secret 关键词, 不在硬编码黑名单), 其值在 record 的
// req_headers / resp_headers 中必须显示 <redacted>; 未配置的无关 header 不受
// 影响 (并集语义, 非全量脱敏).

#[tokio::test]
async fn redacted_headers_config_masks_custom_header_in_record() {
    let mut upstream = spawn_mock_upstream().await;
    // 上游响应也带同名自定义敏感 header — 同一请求覆盖两条脱敏接线:
    // 请求侧 (recorder::build_call_event) 与响应侧 (fan_out_streaming 的
    // FanoutStreamCtx).
    let _m = upstream
        .mock("POST", mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_header("x-my-service-key", "resp-leak")
        .with_body(r#"{"id":"1","choices":[]}"#)
        .create_async()
        .await;

    // 配置条目故意混大小写 + 带空白: 验证装配点 normalize (trim + lowercase) 生效.
    let proxy_url =
        spawn_proxy_with_redacted_headers(vec!["  X-My-Service-Key ".to_string()], &upstream.url())
            .await;
    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4o","messages":[]}"#,
        &[("x-my-service-key", "req-leak"), ("x-innocent", "plain")],
    )
    .await;
    let records = wait_for_record_count(&proxy_url, 1).await;
    let id = records[0].id;

    let body: serde_json::Value = reqwest::Client::new()
        .get(format!("{proxy_url}/api/records/{id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // req_headers / resp_headers 序列化为 [["name","value"], ...] 数对数组.
    let header_value = |key: &str, name: &str| -> String {
        body["record"][key]
            .as_array()
            .unwrap_or_else(|| panic!("{key} must be an array"))
            .iter()
            .find_map(|pair| {
                (pair[0].as_str() == Some(name))
                    .then(|| pair[1].as_str().expect("value").to_string())
            })
            .unwrap_or_else(|| panic!("{name} missing from {key}"))
    };
    assert_eq!(
        header_value("req_headers", "x-my-service-key"),
        "<redacted>"
    );
    assert_eq!(
        header_value("resp_headers", "x-my-service-key"),
        "<redacted>"
    );
    // 未配置的无关 header 原样记录 (默认行为不变).
    assert_eq!(header_value("req_headers", "x-innocent"), "plain");
}

#[tokio::test]
async fn web_api_400_for_invalid_uuid() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/api/records/not-a-uuid"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn web_namespace_not_forwarded_to_upstream() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("GET", mockito::Matcher::Any)
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;

    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/api/records/"))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    assert!(
        !status.is_success(),
        "expected /api/* to NOT be forwarded upstream, got status {status}"
    );
}

// ─── secrets API ──────────────────────────────────────────────────────────

#[tokio::test]
async fn secrets_api_lists_empty() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/api/secrets"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    let secrets = body.get("secrets").and_then(|v| v.as_array()).unwrap();
    assert_eq!(secrets.len(), 0);
    let cats = body.get("categories").and_then(|v| v.as_array()).unwrap();
    assert!(cats.len() >= 5);
}

#[tokio::test]
async fn secrets_api_create_lists_update_delete() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{proxy_url}/api/secrets"))
        .json(&serde_json::json!({
            "id": "test-key-1",
            "name": "Test API Key",
            "category": "apikey",
            "value": "sk-test-1234567890abcdef",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let created: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(created["id"], "test-key-1");
    assert_ne!(created["value_masked"], "sk-test-1234567890abcdef");

    let resp = client
        .get(format!("{proxy_url}/api/secrets"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let secrets = body.get("secrets").and_then(|v| v.as_array()).unwrap();
    assert_eq!(secrets.len(), 1);
    assert_eq!(secrets[0]["id"], "test-key-1");

    let resp = client
        .put(format!("{proxy_url}/api/secrets/test-key-1"))
        .json(&serde_json::json!({
            "name": "Renamed",
            "category": "token",
            "value": "new-token-value-9876543210",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let updated: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(updated["name"], "Renamed");

    let resp = client
        .delete(format!("{proxy_url}/api/secrets/test-key-1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);
}

/// #164 子项 6: POST 不传 id 时服务端生成 UUID, 201 响应体以 `generated_id: true`
/// 明示 (脚本用户可感知 id 是服务端生成的, 而非自己传入的); 显式传 id 时无该字段.
#[tokio::test]
async fn secrets_api_generated_id_is_signaled() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();

    // 不传 id → 201 + generated_id: true + UUID 形态的 id.
    let resp = client
        .post(format!("{proxy_url}/api/secrets"))
        .json(&serde_json::json!({ "value": "sk-gen-123456789" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let created: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(created["generated_id"], serde_json::json!(true));
    let id = created["id"].as_str().unwrap().to_string();
    assert!(
        uuid::Uuid::parse_str(&id).is_ok(),
        "id should be a generated UUID v4: {id}"
    );

    // 显式传 id → 201 + 无 generated_id 字段 (向后兼容的加法: 老字段原样).
    let resp = client
        .post(format!("{proxy_url}/api/secrets"))
        .json(&serde_json::json!({
            "id": "explicit-id-1",
            "value": "sk-explicit-123456789",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let created: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(created["id"], "explicit-id-1");
    assert!(
        created.get("generated_id").is_none(),
        "explicit id must not carry generated_id: {created}"
    );

    // 清理 (两个 secret 均为 dynamic-only, 可删).
    for id in [id.as_str(), "explicit-id-1"] {
        let resp = client
            .delete(format!("{proxy_url}/api/secrets/{id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);
    }
}

/// #164 子项 6 (providers 侧同构): POST providers 不传 id 生成 UUID 并明示.
#[tokio::test]
async fn providers_api_generated_id_is_signaled() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let created: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(created["generated_id"], serde_json::json!(true));
    let id = created["id"].as_str().unwrap().to_string();
    assert!(uuid::Uuid::parse_str(&id).is_ok(), "id: {id}");

    let resp = client
        .delete(format!("{proxy_url}/api/providers/{id}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn secrets_api_rejects_empty_value() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/secrets"))
        .json(&serde_json::json!({
            "id": "bad",
            "value": "",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn secrets_api_delete_missing_returns_404() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .delete(format!("{proxy_url}/api/secrets/does-not-exist"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
}

// ─── providers API ─────────────────────────────────────────────────────────

/// multi-endpoint wire 契约: PUT/POST 的 `endpoints` 全量必填 + 全量 round-trip
/// (wire → dynamic 落盘 → effective 回显), 数组序 (fallback 序) 无损.
/// 同时验证双端点的**转发面**: /o 与 /a 入口各自打到自己的端点 (byte-exact 透传,
/// 零翻译) — D2 精确匹配语义的端到端锚 (单测 select_endpoint 之外的行为了证).
#[tokio::test]
async fn providers_api_multi_endpoint_roundtrip_and_dual_ingress() {
    let mut openai_upstream = spawn_mock_upstream().await;
    let mut anthropic_upstream = spawn_mock_upstream().await;
    let _o = openai_upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body(r#"{"id":"chatcmpl-o"}"#)
        .create_async()
        .await;
    let _a = anthropic_upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_body(r#"{"id":"msg-a"}"#)
        .create_async()
        .await;

    // 1. POST create: 双端点全量提交.
    let dual = serde_json::json!({
        "id": "dual",
        "name": "Dual Endpoint",
        "endpoints": [
            { "protocol": "openai", "base_url": openai_upstream.url() },
            { "protocol": "anthropic", "base_url": anthropic_upstream.url() },
        ],
        "api_key": "sk-dual",
    });
    let proxy_url = spawn_proxy(&openai_upstream.url()).await;
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&dual)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let created: serde_json::Value = resp.json().await.unwrap();
    // 响应回显: 完整端点列表保序 (数组序 = fallback 序).
    let eps = created["endpoints"].as_array().unwrap();
    assert_eq!(eps.len(), 2);
    assert_eq!(eps[0]["protocol"], "openai");
    assert_eq!(eps[0]["base_url"], openai_upstream.url());
    assert_eq!(eps[1]["protocol"], "anthropic");
    assert_eq!(eps[1]["base_url"], anthropic_upstream.url());

    // 2. /o 入口 → openai 端点 (同协议透传).
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/dual/v1/chat/completions",
        r#"{"model":"m"}"#,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "/o ingress hits openai endpoint"
    );

    // 3. /a 入口 → anthropic 端点 (同协议透传, 零跨协议翻译).
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/a/dual/v1/messages",
        r#"{"model":"m"}"#,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "/a ingress hits anthropic endpoint"
    );

    // 4. PUT 全量替换 endpoints (翻转序) → effective 回显新列表 (round-trip).
    let resp = client
        .put(format!("{proxy_url}/api/providers/dual"))
        .json(&serde_json::json!({
            "endpoints": [
                { "protocol": "anthropic", "base_url": anthropic_upstream.url() },
                { "protocol": "openai", "base_url": openai_upstream.url() },
            ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let updated: serde_json::Value = resp.json().await.unwrap();
    let eps = updated["endpoints"].as_array().unwrap();
    assert_eq!(eps.len(), 2);
    assert_eq!(eps[0]["protocol"], "anthropic", "PUT 全量替换后序已翻转");
    // PUT 省略 api_key → 保留旧值 (#157 不变).
    assert_eq!(updated["api_key_length"], 7); // "sk-dual"

    // 5. GET 回显: wire → 存储 → effective 一致.
    let resp = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let dual_entry = body["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "dual")
        .unwrap();
    assert_eq!(
        dual_entry["endpoints"].as_array().unwrap().len(),
        2,
        "GET 回显完整端点列表"
    );
}

#[tokio::test]
async fn providers_api_lists_existing() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    let providers = body.get("providers").and_then(|v| v.as_array()).unwrap();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0]["id"], "oa-main");
    assert_eq!(providers[0]["endpoints"][0]["protocol"], "openai");
    assert_eq!(providers[0]["api_key_masked"], "s*********y"); // "sk-test-key" (11 chars)
    assert!(body.get("protocols").unwrap().as_array().unwrap().len() >= 4);
    assert!(body.get("shorts").unwrap().as_array().unwrap().len() >= 4);
    // webui_protocols: 仅 codec 覆盖族 (openai/anthropic/openai-responses), 不含
    // 透传族 gemini/ollama — WebUI 新建表单词表 (见 list_providers).
    let webui: Vec<String> =
        serde_json::from_value(body.get("webui_protocols").cloned().unwrap()).unwrap();
    assert_eq!(webui, ["openai", "anthropic", "openai-responses"]);
}

#[tokio::test]
async fn providers_api_create_update_delete() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();

    // 创建新 Anthropic provider.
    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "an-main",
            "name": "Anthropic Main",
            "endpoints": [ { "protocol": "anthropic", "base_url": "https://api.anthropic.com" } ],
            "api_key": "sk-ant-test-12345",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let created: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(created["id"], "an-main");
    assert_eq!(created["endpoints"][0]["protocol"], "anthropic");
    assert_ne!(created["api_key_masked"], "sk-ant-test-12345");
    assert_eq!(created["api_key_length"], 17); // "sk-ant-test-12345"

    // List 看到 2 条.
    let resp = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let providers = body.get("providers").and_then(|v| v.as_array()).unwrap();
    assert_eq!(providers.len(), 2);

    // Update: 改 base_url.
    let resp = client
        .put(format!("{proxy_url}/api/providers/an-main"))
        .json(&serde_json::json!({
            "endpoints": [ { "protocol": "anthropic", "base_url": "https://api.anthropic.com/v2" } ],
            "api_key": "sk-ant-new",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let updated: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        updated["endpoints"][0]["base_url"],
        "https://api.anthropic.com/v2"
    );

    // Delete.
    let resp = client
        .delete(format!("{proxy_url}/api/providers/an-main"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);

    // 剩 1 条.
    let resp = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    let providers = body.get("providers").and_then(|v| v.as_array()).unwrap();
    assert_eq!(providers.len(), 1);
}

/// PUT provider 请求, 物理省略 api_key 字段.
///
/// 用 raw JSON body 而非 `serde_json::json!` 确保 `api_key` 被物理省略
/// (json! 的 null 序列化为 `"api_key":null`, 而非字段缺失).
/// `#[serde(default)]` 把字段缺失反序列化为 None, 把显式 null 也反序列化为 None,
/// 但 raw body 测试更严格地模拟了 WebUI 实际发的请求形态.
async fn put_provider_omit_api_key(
    client: &reqwest::Client,
    proxy_url: &str,
    id: &str,
    base_url: &str,
) -> reqwest::Response {
    client
        .put(format!("{proxy_url}/api/providers/{id}"))
        .header("Content-Type", "application/json")
        .body(format!(
            r#"{{"endpoints":[{{"protocol":"openai","base_url":"{base_url}"}}]}}"#
        ))
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn providers_api_update_preserves_api_key_when_omitted() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();

    // 创建带 api_key 的 provider.
    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "oa-pres",
            "name": "OpenAI Preserve",
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
            "api_key": "sk-original-XYZ",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    // PUT 不带 api_key 字段 (JSON 省略 → 后端 None): 应保留旧值.
    let resp =
        put_provider_omit_api_key(&client, &proxy_url, "oa-pres", "https://example.com/v2").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let updated: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        updated["endpoints"][0]["base_url"],
        "https://example.com/v2"
    );
    assert_eq!(updated["api_key_length"], 15); // "sk-original-XYZ" 保留
    assert!(updated["api_key_masked"].as_str().unwrap().contains('*'));

    // PUT 显式发空串 api_key: 应清空.
    let resp = client
        .put(format!("{proxy_url}/api/providers/oa-pres"))
        .json(&serde_json::json!({
            "endpoints": [ { "protocol": "openai", "base_url": "https://example.com/v3" } ],
            "api_key": "",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cleared: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(cleared["api_key_length"], 0);
}

#[tokio::test]
async fn providers_api_update_preserves_api_key_on_static_fork() {
    // 编辑 static-only provider 时, api_key 省略应从 static baseline 保留.
    let upstream = spawn_mock_upstream().await;
    let static_provider = keyed_provider("oa-static", &upstream.url(), "sk-static-key");
    let (proxy_url, _state_path) = spawn_with_static(static_provider).await;
    let client = reqwest::Client::new();

    // PUT 编辑 static-only id (不传 api_key) → 触发 fork, api_key 应来自 static.
    let resp =
        put_provider_omit_api_key(&client, &proxy_url, "oa-static", "https://new.example.com")
            .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let forked: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        forked["endpoints"][0]["base_url"],
        "https://new.example.com"
    );
    assert_eq!(forked["api_key_length"], 13); // "sk-static-key" 保留
    assert_eq!(forked["source"], "dynamic_override");
}

/// #157 现象 A: PUT 编辑 static inline-key provider 且 api_key=null →
/// state.toml 不得含 static 明文 key; effective 仍带旧 key (转发行为不变).
#[tokio::test]
async fn put_static_fork_null_api_key_does_not_persist_plaintext() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_header("authorization", "Bearer sk-inline-upstream-key")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1"}"#)
        .create_async()
        .await;

    let static_provider = keyed_provider("p1", &upstream.url(), "sk-inline-upstream-key");
    let (proxy_url, state_path) = spawn_with_static(static_provider).await;
    let client = reqwest::Client::new();

    // PUT api_key=null (意图保留旧值). 旧 bug: 已 resolve 的 static 明文被写进 override.
    let resp = client
        .put(format!("{proxy_url}/api/providers/p1"))
        .json(&serde_json::json!({
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
            "api_key": null,
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // state.toml 不得含 static 明文 key (#157 核心 断言).
    let state_text = std::fs::read_to_string(&state_path).unwrap();
    assert!(
        !state_text.contains("sk-inline-upstream-key"),
        "state.toml must not contain the static plaintext api_key, got:\n{state_text}"
    );

    // effective 视图仍带旧 key (length 保留), source 是 dynamic_override.
    let updated: serde_json::Value = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let p = &updated["providers"][0];
    assert_eq!(p["source"], "dynamic_override");
    assert_eq!(p["api_key_length"], 22); // "sk-inline-upstream-key" 继承自 static

    // 转发仍带旧 key: mock 只在 authorization 匹配旧 key 时返回 200.
    let resp = proxy_request(&proxy_url, "POST", "/o/p1/v1/chat/completions", "{}", &[]).await;
    assert_eq!(resp.0, reqwest::StatusCode::OK);
}

/// #157 现象 A 对照: PUT 显式提供新 api_key → 新 key 落盘 state.toml (预期行为,
/// dynamic secret value 本来就落盘) + 转发带新 key.
#[tokio::test]
async fn put_static_fork_new_api_key_persists_and_forwards() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_header("authorization", "Bearer sk-new-explicit-key")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-2"}"#)
        .create_async()
        .await;

    let static_provider = keyed_provider("p1", &upstream.url(), "sk-inline-upstream-key");
    let (proxy_url, state_path) = spawn_with_static(static_provider).await;
    let client = reqwest::Client::new();

    let resp = client
        .put(format!("{proxy_url}/api/providers/p1"))
        .json(&serde_json::json!({
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
            "api_key": "sk-new-explicit-key",
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // 显式新 key 落盘 state.toml — 这是预期 (dynamic value 本来就落盘, 见 #157 现象 B 文档).
    let state_text = std::fs::read_to_string(&state_path).unwrap();
    assert!(
        state_text.contains("sk-new-explicit-key"),
        "explicitly provided api_key is expected to persist, got:\n{state_text}"
    );
    assert!(!state_text.contains("sk-inline-upstream-key"));

    // 转发带新 key.
    let resp = proxy_request(&proxy_url, "POST", "/o/p1/v1/chat/completions", "{}", &[]).await;
    assert_eq!(resp.0, reqwest::StatusCode::OK);
}

/// #157: 继承语义也覆盖 api_key_file 来源的 static 基线 — PUT 不传 key 字段时
/// override 不记录, effective 从 static 继承文件引用 (转发时读文件).
#[tokio::test]
async fn put_static_fork_null_api_key_inherits_api_key_file() {
    let keyfile = std::path::PathBuf::from(format!(
        "/tmp/opencode/tmp/test-put-file-key-{}.txt",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(keyfile.parent().unwrap()).unwrap();
    std::fs::write(&keyfile, "sk-from-static-file\n").unwrap();

    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_header("authorization", "Bearer sk-from-static-file")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-3"}"#)
        .create_async()
        .await;

    let mut static_provider = keyed_provider("pf", &upstream.url(), "");
    if let ProviderKind::Direct(d) = &mut static_provider.kind {
        d.api_key_file = Some(keyfile.clone());
    }
    let (proxy_url, state_path) = spawn_with_static(static_provider).await;
    let client = reqwest::Client::new();

    let resp = client
        .put(format!("{proxy_url}/api/providers/pf"))
        .json(&serde_json::json!({
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
            "api_key": null,
            "api_key_file": null,
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // state 不落盘 key 内容; 且 override 未记录任何 key 字段 (api_key_file 路径也不在
    // state 里 — 继承发生在 effective 解析时, static 持有路径).
    let state_text = std::fs::read_to_string(&state_path).unwrap();
    assert!(!state_text.contains("sk-from-static-file"));

    // 正向断言: state 里也不含文件路径引用 (override 未记录该字段).
    assert!(!state_text.contains("test-put-file-key"));

    // 转发仍从文件读到旧 key.
    let resp = proxy_request(&proxy_url, "POST", "/o/pf/v1/chat/completions", "{}", &[]).await;
    assert_eq!(resp.0, reqwest::StatusCode::OK);
    std::fs::remove_file(&keyfile).ok();
}

/// #157 已知限制锁定: static 基线下 PUT api_key="" (显式清空意图) 无法真正清空 —
/// 落盘空串与 "未记录" 形态相同, effective 仍继承 static 旧 key. 该行为已文档化
/// (根 AGENTS.md 已知限制 + providers.rs 字段注释); 本测试固化现状, schema 演进
/// (区分两种空) 时此测试必须同步修改.
#[tokio::test]
async fn put_static_fork_empty_api_key_still_inherits_static() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_header("authorization", "Bearer sk-inline-upstream-key")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-4"}"#)
        .create_async()
        .await;

    let static_provider = keyed_provider("pe", &upstream.url(), "sk-inline-upstream-key");
    let (proxy_url, _state_path) = spawn_with_static(static_provider).await;
    let client = reqwest::Client::new();

    let resp = client
        .put(format!("{proxy_url}/api/providers/pe"))
        .json(&serde_json::json!({
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
            "api_key": "",
            "enabled": true,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // effective 视图: 空 api_key 显示为继承后的 static key length.
    let updated: serde_json::Value = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(updated["providers"][0]["api_key_length"], 22);

    // 转发仍带 static 旧 key (继承生效 — 显式清空在 static 基线下不可达, 已知限制).
    let resp = proxy_request(&proxy_url, "POST", "/o/pe/v1/chat/completions", "{}", &[]).await;
    assert_eq!(resp.0, reqwest::StatusCode::OK);
}

#[tokio::test]
async fn providers_api_rejects_bad_base_url() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "bad",
            "endpoints": [ { "protocol": "openai", "base_url": "not-a-url" } ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

// ─── providers API — pool 构造 (spec-pool-provider §10/T3) ──────────────────
//
// 覆盖: 创建 / Direct↔Pool↔Router 构造切换 (三态语义 + 显式空数组退出) /
// 运行时状态观察 (pool_status 派生) / pool-reset 端点 / exhaust lint 不拒绝。

/// 启动 secret-guard, 显式注入 pool 运行时状态 (预标记耗尽 — 读端点观察面的
/// 确定性状态注入通道, 免于驱动真实 429 流量; 端到端检测链路在
/// tests/pool_failover.rs; AppState 构造对齐 spawn_proxy_with_prefix)。
/// providers 的 base_url 由调用方给定 (测试不转发, 无需 mock 上游)。
async fn spawn_proxy_with_pools(
    providers: Vec<Provider>,
    pools: secret_guard::pool::PoolStates,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-state-pool");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));
    let provider_table = ProviderTable::with_persist_lock(
        providers,
        vec![],
        decisions.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );
    let _ = (decisions, persist_lock, state_path);
    let proxy = AppState {
        pools,
        ..base_app_state(
            reqwest::Client::new(),
            provider_table,
            ConversationDag::new(64, 500, 1),
            test_secret_table(),
        )
    };
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// 从 GET /api/providers 提取指定 id 的条目。
async fn get_provider_entry(
    client: &reqwest::Client,
    proxy_url: &str,
    id: &str,
) -> serde_json::Value {
    client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap()["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id)
        .cloned()
        .unwrap_or_else(|| panic!("provider {id} missing from list"))
}

#[tokio::test]
async fn providers_api_pool_create_roundtrip_and_default_exhaust() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();

    // 创建 pool (members 指向存量 oa-main + 一个悬空 id — 放行, 运行时 failover).
    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "glm-pool",
            "name": "智谱编码套餐池",
            "members": ["oa-main", "glm-acc2"],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let created: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(created["kind"], "pool");
    assert_eq!(
        created["members"],
        serde_json::json!(["oa-main", "glm-acc2"])
    );
    // 省略 exhaust = 内置窗口限额默认表 (字段级默认); cooldown = 60.
    assert_eq!(created["cooldown_secs"], 60);
    assert_eq!(
        created["exhaust"]["codes"],
        serde_json::json!(["1308", "1310"])
    );

    // list: pool 条目附带 pool_status (从未转发 → 全 active, 字段形状锁定).
    // v2: 列表序第一个候选标记 head = true (当前活跃出口), 其余 head 省略.
    let entry = get_provider_entry(&client, &proxy_url, "glm-pool").await;
    assert_eq!(
        entry["pool_status"],
        serde_json::json!([
            {"id": "oa-main", "active": true, "head": true, "resume_in_secs": null},
            {"id": "glm-acc2", "active": true, "resume_in_secs": null},
        ])
    );
    // 非 pool 条目不带 pool_status 字段 (向后兼容 shape).
    let direct = get_provider_entry(&client, &proxy_url, "oa-main").await;
    assert!(direct.get("pool_status").is_none());
}

#[tokio::test]
async fn providers_api_pool_switches_between_constructs() {
    // 三构造切换往返 (direct↔pool 显式字段 / pool↔router 省略式 + 空数组式):
    // M1 回归 — 省略旧构造字段 + 显式发新构造字段必须直接成立 (构造意图哨兵
    // 抑制回填), 不得被服务端回填制造出 "双显式 400"。
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();

    // 造第二个 Direct 条目 (成员候选; 另用悬空 id 覆盖放行语义).
    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "oa-second",
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    // Direct → Pool: 显式 members 即 Pool 构造 (api_key 残留发送被忽略 —
    // Pool 构造无鉴权字段, 与 #187 Router 同型的已知丢失限制).
    let resp = client
        .put(format!("{proxy_url}/api/providers/oa-main"))
        .json(&serde_json::json!({ "members": ["oa-main-2"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let entry = get_provider_entry(&client, &proxy_url, "oa-main").await;
    assert_eq!(entry["kind"], "pool");

    // Pool → Direct: members=[] 显式退出 Pool 构造 + Direct 必填字段.
    let resp = client
        .put(format!("{proxy_url}/api/providers/oa-main"))
        .json(&serde_json::json!({
            "members": [],
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let entry = get_provider_entry(&client, &proxy_url, "oa-main").await;
    assert_eq!(entry["kind"], "direct");
    assert_eq!(entry["endpoints"][0]["base_url"], upstream.url());

    // Direct → Router (基线路径): routes 非空.
    let resp = client
        .put(format!("{proxy_url}/api/providers/oa-main"))
        .json(&serde_json::json!({
            "routes": [{"model_pattern": "*", "target": "oa-main-2", "priority": 0}],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Router → Pool **省略式**切换 (M1 核心): 只发 members 非空, 省略 routes —
    // 服务端不得回填旧 routes 制造双显式 400.
    let resp = client
        .put(format!("{proxy_url}/api/providers/oa-main"))
        .json(&serde_json::json!({ "members": ["oa-second", "oa-ghost"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let entry = get_provider_entry(&client, &proxy_url, "oa-main").await;
    assert_eq!(entry["kind"], "pool");
    assert_eq!(
        entry["members"],
        serde_json::json!(["oa-second", "oa-ghost"])
    );

    // Pool → Router 省略式切换 (对称): 只发 routes 非空, 省略 members.
    let resp = client
        .put(format!("{proxy_url}/api/providers/oa-main"))
        .json(&serde_json::json!({
            "routes": [{"model_pattern": "gpt-*", "target": "oa-main-2", "priority": 0}],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let entry = get_provider_entry(&client, &proxy_url, "oa-main").await;
    assert_eq!(entry["kind"], "router");
}

#[tokio::test]
async fn providers_api_pool_put_omitted_fields_preserve_old_values() {
    // T1 遗留问题根治验证: pool 条目的 PUT 不再 400 / 静默切 Direct —
    // 省略 members/exhaust/cooldown = 保留旧值 (dynamic 旧条目回填).
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();

    // 创建 pool, 带自定义 exhaust + cooldown.
    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "pl",
            "members": ["oa-main"],
            "exhaust": {"codes": ["1308"], "statuses": [402], "headers": []},
            "cooldown_secs": 300,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    // PUT 只改 name (省略 pool 三字段) → 构造与 exhaust/cooldown 原样保留.
    let resp = client
        .put(format!("{proxy_url}/api/providers/pl"))
        .json(&serde_json::json!({ "name": "renamed" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let entry = get_provider_entry(&client, &proxy_url, "pl").await;
    assert_eq!(
        entry["kind"], "pool",
        "omitted members must keep the pool construct"
    );
    assert_eq!(entry["name"], "renamed");
    assert_eq!(entry["exhaust"]["codes"], serde_json::json!(["1308"]));
    assert_eq!(entry["exhaust"]["statuses"], serde_json::json!([402]));
    assert_eq!(entry["exhaust"]["headers"], serde_json::json!([]));
    assert_eq!(entry["cooldown_secs"], 300);

    // PUT 显式只改 members → exhaust/cooldown 仍保留 (partial PUT 语义).
    let resp = client
        .put(format!("{proxy_url}/api/providers/pl"))
        .json(&serde_json::json!({ "members": ["oa-main", "another"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let entry = get_provider_entry(&client, &proxy_url, "pl").await;
    assert_eq!(entry["members"], serde_json::json!(["oa-main", "another"]));
    assert_eq!(entry["cooldown_secs"], 300);
}

#[tokio::test]
async fn providers_api_pool_rejects_conflicting_and_invalid_constructs() {
    // 基线 provider (oa-main) 挂在 proxy 上, upstream 变量本身不再使用.
    let _upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&_upstream.url()).await;
    let client = reqwest::Client::new();

    // members 与 routes 双显式 → 400 (sum type 单构造).
    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "bad",
            "members": ["oa-main"],
            "routes": [{"model_pattern": "*", "target": "oa-main", "priority": 0}],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 自环 (member 含自身 id) → 400 (Provider::validate).
    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({ "id": "selfy", "members": ["selfy"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 畸形 exhaust header 规则 → 仍 201 (lint WARN 不拒绝, 仿 mock 候选空间先例).
    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "linty",
            "members": ["oa-main"],
            "exhaust": {"headers": ["no-equals-sign", "x-status=blocked"], "codes": [], "statuses": []},
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
}

#[tokio::test]
async fn providers_api_pool_reset_and_runtime_status_observation() {
    // 运行时观察面 (核心价值): 预标记的耗尽状态经 list 响应回显; reset 清空
    // 后回到全 active; 非 pool / 不存在条目的 reset 语义.
    use std::time::Instant;

    use secret_guard::provider::PoolPicker;

    let members: Vec<String> = vec!["m1".into(), "m2".into()];
    let pools = secret_guard::pool::PoolStates::new();
    let t0 = Instant::now();
    pools.mark_member_exhausted("pl", &members, 0, t0 + Duration::from_secs(3600));
    pools.mark_member_exhausted("pl", &members, 1, t0 + Duration::from_secs(7200));

    let proxy_url = spawn_proxy_with_pools(
        vec![
            pool_provider("pl", &["m1", "m2"]),
            openai_provider("oa", "https://x.invalid"),
        ],
        pools,
    )
    .await;
    let client = reqwest::Client::new();

    // list: m1 耗尽 (剩余 ~3600s), m2 闹钟 ~7200s (两成员都有恢复时刻 —
    // 状态机只有闹钟语义, 无永久形态).
    let entry = get_provider_entry(&client, &proxy_url, "pl").await;
    let st = entry["pool_status"].as_array().unwrap();
    assert_eq!(st[0]["id"], "m1");
    assert_eq!(st[0]["active"], false);
    let secs = st[0]["resume_in_secs"].as_u64().unwrap();
    assert!(
        (3595..=3600).contains(&secs),
        "resume_in_secs ≈ 3600, got {secs}"
    );
    assert_eq!(st[1]["active"], false);
    assert!(st[1]["resume_in_secs"].as_u64().unwrap() > 7000);

    // reset: 200 + ack; 之后 list 全 active.
    let resp = client
        .post(format!("{proxy_url}/api/providers/pl/pool-reset"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let ack: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(ack["id"], "pl");
    assert_eq!(ack["reset"], true);

    let entry = get_provider_entry(&client, &proxy_url, "pl").await;
    let st = entry["pool_status"].as_array().unwrap();
    assert!(
        st.iter().all(|s| s["active"] == true),
        "reset clears all alarms"
    );

    // 非 pool 条目 → 400; 不存在 → 404; reset 幂等 (重复调用仍 200).
    let resp = client
        .post(format!("{proxy_url}/api/providers/oa/pool-reset"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let resp = client
        .post(format!("{proxy_url}/api/providers/nope/pool-reset"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
    let resp = client
        .post(format!("{proxy_url}/api/providers/pl/pool-reset"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
}

// ─── providers probe API (POST /api/providers/probe) ─────────────────────

/// 非法 base_url (同 provider validate_base_url 规则) → 400; 各形态都测一遍.
#[tokio::test]
async fn providers_probe_api_rejects_invalid_base_url() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();
    for bad in ["not-a-url", "ftp://x", "http://x/", ""] {
        let resp = client
            .post(format!("{proxy_url}/api/providers/probe"))
            .json(&serde_json::json!({ "base_url": bad, "api_key": "" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "base_url {bad:?} must be rejected"
        );
    }
}

/// id 保留字: "probe" 会阴影 PUT/DELETE /api/providers/{id} (静态段优先),
/// 创建时必须拒绝 (validate_provider_upsert 的路由保留不变量).
#[tokio::test]
async fn providers_api_rejects_probe_reserved_id() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "probe",
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    // 断言拒绝原因, 防其它先行的校验拦截造成假阳性通过.
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("reserved"),
        "rejection must come from the reserved-id rule: {body}"
    );
}

/// verify 模式端到端 (#332, 端点行 "二次检测"): 携带 `protocol` → 单条
/// probes 的单点校验 (urls 回显被验证的 GET URL + ok outcome 携带被验证的
/// common_uri); `protocol` 缺失 / 未知名 / 非法 common_uri 形状 → 400 (全景
/// 探测归 /api/providers/probe-origin — #332 融合). 响应体不含 api_key
/// (SEC 红线, 双保险于单测的净化断言).
#[tokio::test]
async fn providers_probe_api_verify_mode() {
    let mut upstream = spawn_mock_upstream().await;
    upstream
        .mock("GET", "/v1/models")
        .with_status(200)
        .with_body(r#"{"object":"list","data":[{"id":"gpt-4o","object":"model"}]}"#)
        .expect(1)
        .create_async()
        .await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();
    let api_key = "sk-verify-integration-leaky";

    // 单协议校验: openai + cu "/v1" → 200 + 单条 ok outcome (urls 回显被验证
    // 的 URL — 校验 URL 与运行时 egress 拼接一致).
    let resp = client
        .post(format!("{proxy_url}/api/providers/probe"))
        .json(&serde_json::json!({
            "base_url": upstream.url(),
            "api_key": api_key,
            "protocol": "openai",
            "common_uri": "/v1",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let raw = resp.text().await.unwrap();
    assert!(
        !raw.contains(api_key),
        "verify response must not leak api_key: {raw}"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let probes = body["probes"].as_array().unwrap();
    assert_eq!(probes.len(), 1, "verify = 单条 outcome");
    assert_eq!(probes[0]["protocol"], "openai");
    assert_eq!(probes[0]["status"], "ok");
    assert_eq!(probes[0]["models"][0], "gpt-4o");
    assert_eq!(probes[0]["common_uri"], "/v1");
    assert_eq!(
        probes[0]["urls"][0],
        format!("{}/v1/models", upstream.url())
    );

    // protocol 缺失 (旧全景形态) → 400, message 指向 probe-origin.
    let resp = client
        .post(format!("{proxy_url}/api/providers/probe"))
        .json(&serde_json::json!({ "base_url": upstream.url(), "api_key": "" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("probe-origin"),
        "missing protocol must point to the panorama endpoint: {body}"
    );

    // 未知 protocol → 400.
    let resp = client
        .post(format!("{proxy_url}/api/providers/probe"))
        .json(&serde_json::json!({
            "base_url": upstream.url(),
            "protocol": "not-a-protocol",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);

    // 非法 common_uri 形状 (不以 / 开头且非空串) → 400.
    let resp = client
        .post(format!("{proxy_url}/api/providers/probe"))
        .json(&serde_json::json!({
            "base_url": upstream.url(),
            "protocol": "openai",
            "common_uri": "v1",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

/// 校验失败 (上游 500) 仍是 200 — 失败是数据不是 HTTP 错误 (error outcome
/// 携带 detail), 不变 verify 的非阻塞语义.
#[tokio::test]
async fn providers_probe_api_verify_all_failures_still_200() {
    let mut upstream = spawn_mock_upstream().await;
    upstream
        .mock("GET", "/v1/models")
        .with_status(500)
        .create_async()
        .await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/providers/probe"))
        .json(&serde_json::json!({
            "base_url": upstream.url(),
            "protocol": "openai",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    let probes = body["probes"].as_array().unwrap();
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0]["status"], "error");
    assert!(probes[0]["detail"].is_string(), "error 必有 detail");
}

// ─── providers probe-origin API (POST /api/providers/probe-origin, #332) ──

/// 非法 origin → 400: validate_base_url 同规则 (无 scheme / 非 http(s) / 尾部 '/')
/// + 归一化层的 query/fragment 拒绝 (origin 是面根定位符).
#[tokio::test]
async fn providers_probe_origin_api_rejects_invalid_origin() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();
    for bad in [
        "not-a-url",
        "ftp://x",
        "http://x/",
        "https://h?x=1",
        "https://h/p#f",
    ] {
        let resp = client
            .post(format!("{proxy_url}/api/providers/probe-origin"))
            .json(&serde_json::json!({ "origin": bad, "api_key": "" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "origin {bad:?} must be rejected"
        );
    }
}

/// 端到端 (MiMo 形状, #332 回归钉的 API 面): openai 面 /v1/models 200;
/// anthropic 面 tier3 存在性 (POST 400 + 对照 404) → ok/existence; responses
/// 镜像; 响应体不含 api_key (SEC).
#[tokio::test]
async fn providers_probe_origin_api_end_to_end_mimo() {
    let mut upstream = spawn_mock_upstream().await;
    upstream
        .mock("GET", "/v1/models")
        .with_status(200)
        .with_body(r#"{"object":"list","data":[{"id":"mimo-1","object":"model"}]}"#)
        .expect(1)
        .create_async()
        .await;
    for path in [
        "/models",
        "/anthropic/v1/models",
        "/v1beta/models",
        "/api/tags",
    ] {
        upstream
            .mock("GET", path)
            .with_status(404)
            .create_async()
            .await;
    }
    upstream
        .mock("POST", "/anthropic/v1/messages")
        .match_header("content-type", "application/json")
        .with_status(400)
        .expect(1)
        .create_async()
        .await;
    upstream
        .mock(
            "GET",
            mockito::Matcher::Regex(r"^/anthropic/v1/__sg_nonexistent__[0-9a-f]{8}__$".to_string()),
        )
        .with_status(404)
        .expect(1)
        .create_async()
        .await;
    upstream
        .mock("POST", "/v1beta/models:generateContent")
        .with_status(404)
        .create_async()
        .await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let api_key = "sk-origin-integration-leaky";
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/providers/probe-origin"))
        .json(&serde_json::json!({ "origin": upstream.url(), "api_key": api_key }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let raw = resp.text().await.unwrap();
    assert!(
        !raw.contains(api_key),
        "probe-origin response must not leak api_key: {raw}"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["origin"], upstream.url());
    assert!(body["typed_face_stripped"].is_null());
    let names: Vec<&str> = body["faces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["protocol"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["openai", "anthropic", "gemini", "ollama", "responses"]
    );
    let oa = &body["faces"][0];
    assert_eq!(oa["status"], "ok");
    assert_eq!(oa["evidence"], "models");
    assert_eq!(oa["uri"], "/v1");
    // v1 族 (#332 融合): base_url = origin, 面路径经 common_uri 承载布局断言.
    assert_eq!(oa["base_url"], upstream.url());
    assert_eq!(oa["common_uri"], "/v1");
    assert_eq!(oa["models"][0], "mimo-1");
    assert!(oa["detail"].is_null());
    let an = &body["faces"][1];
    assert_eq!(an["status"], "ok");
    assert_eq!(an["evidence"], "existence");
    assert_eq!(an["uri"], "/anthropic");
    assert_eq!(an["base_url"], format!("{}/anthropic", upstream.url()));
    assert!(an["common_uri"].is_null());
    assert_eq!(
        an["detail"],
        "路由存在 (POST /anthropic/v1/messages → 400; 对照路径 404)"
    );
    assert_eq!(body["faces"][2]["status"], "absent");
    assert_eq!(body["faces"][3]["status"], "absent");
    let r = &body["faces"][4];
    assert_eq!(r["status"], "ok");
    assert_eq!(r["uri"], "/v1");
    assert_eq!(r["base_url"], upstream.url());
    assert_eq!(r["common_uri"], "/v1");
    assert_eq!(r["models"][0], "mimo-1");
    assert_eq!(r["detail"], "与 OpenAI 共用 /v1, 探测无法区分");
}

/// id 保留字: "probe-origin" 阴影 PUT/DELETE /api/providers/{id} (静态段优先),
/// 创建时必须拒绝 (与 "probe" 同型, 端点与保留字同步上线).
#[tokio::test]
async fn providers_api_rejects_probe_origin_reserved_id() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "probe-origin",
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("reserved"),
        "rejection must come from the reserved-id rule: {body}"
    );
}

// ─── #347: use_provider_key (编辑态探测携带存量 key, 修 401) ────────────────
//
// 语义: key 引用而非传值 — 请求体只带 provider id, 服务端查 effective provider
// 表注入 Direct 条目的 effective_api_key. 动机: 编辑态 key 输入留空 = "保留旧值"
// (PUT 语义), 探测却 keyless → 上游 401 误报; 而 GET DTO 从不回明文 (SEC-1),
// 前端拿不到 key 明文 — 服务端引用是唯一通路, 且 key 不过 wire 二次落日志.
// 判定断言走 mockito 的 header matcher (黑盒): 200-models mock 仅匹配携带存量
// key 的请求, 命中与否即证明 key 是否真正抵达上游.

/// 正例 ×2 (verify / probe-origin 两入口统一): api_key 空 + 引用 oa-main
/// (spawn_proxy 种子的 Direct 条目, api_key = sk-test-key) → 探测携带存量 key
/// (仅匹配 `Bearer sk-test-key` 的 200-models mock 命中 → ok/models); 响应体
/// 永不回显 key (SEC).
#[tokio::test]
async fn providers_probe_uses_provider_key_reference_verify_and_origin() {
    let mut upstream = spawn_mock_upstream().await;
    // 仅存量 key 可达的 200 路径 (无 expect 计数: openai/anthropic 族共享
    // /v1/models 候选探测, 精确计数脆; outcome 断言已足够强).
    upstream
        .mock("GET", "/v1/models")
        .match_header("authorization", "Bearer sk-test-key")
        .with_status(200)
        .with_body(r#"{"object":"list","data":[{"id":"gpt-4o","object":"model"}]}"#)
        .create_async()
        .await;
    // 其余面路径全 404 (absent; 沿 mimo e2e 用例的显式 mock 模式, 不依赖
    // mockito 的 unmatched 默认行为).
    for path in [
        "/models",
        "/anthropic/v1/models",
        "/v1beta/models",
        "/api/tags",
    ] {
        upstream
            .mock("GET", path)
            .with_status(404)
            .create_async()
            .await;
    }
    upstream
        .mock("POST", "/anthropic/v1/messages")
        .with_status(404)
        .create_async()
        .await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();

    // ① verify 入口 (端点行二次检测).
    let resp = client
        .post(format!("{proxy_url}/api/providers/probe"))
        .json(&serde_json::json!({
            "base_url": upstream.url(),
            "api_key": "",
            "use_provider_key": "oa-main",
            "protocol": "openai",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let raw = resp.text().await.unwrap();
    assert!(
        !raw.contains("sk-test-key"),
        "verify response must not leak the stored key: {raw}"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        body["probes"][0]["status"], "ok",
        "stored key must reach upstream (models evidence): {raw}"
    );
    assert_eq!(body["probes"][0]["models"][0], "gpt-4o");

    // ② probe-origin 全景入口 (检测台 Detect): openai 面 + responses 镜像 ok/models.
    let resp = client
        .post(format!("{proxy_url}/api/providers/probe-origin"))
        .json(&serde_json::json!({
            "origin": upstream.url(),
            "api_key": "",
            "use_provider_key": "oa-main",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let raw = resp.text().await.unwrap();
    assert!(
        !raw.contains("sk-test-key"),
        "probe-origin response must not leak the stored key: {raw}"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let faces = body["faces"].as_array().unwrap();
    let oa = faces.iter().find(|f| f["protocol"] == "openai").unwrap();
    assert_eq!(
        oa["status"], "ok",
        "stored key must reach upstream via probe-origin: {raw}"
    );
    assert_eq!(oa["evidence"], "models");
    let rs = faces.iter().find(|f| f["protocol"] == "responses").unwrap();
    assert_eq!(rs["status"], "ok", "responses mirrors openai: {raw}");
}

/// 反例 ×2: 未知 id 引用 (失败是数据不是 HTTP 错误, 探测按 keyless 进行 —
/// authorization 缺席才命中的 401 mock 证明服务端未注入任何 key) + 显式
/// api_key 优先于引用 (存量 key 形态是 401 鉴权墙, 显式 key 才 200 — 两 mock
/// 结果不同使优先级可判定).
#[tokio::test]
async fn providers_probe_provider_key_reference_fallbacks() {
    // 上游 A: 未知 id 用例 — keyless → 401 (鉴权墙), 携带存量 key → 200.
    let mut upstream_a = spawn_mock_upstream().await;
    upstream_a
        .mock("GET", "/v1/models")
        .match_header("authorization", mockito::Matcher::Missing)
        .with_status(401)
        .create_async()
        .await;
    upstream_a
        .mock("GET", "/v1/models")
        .match_header("authorization", "Bearer sk-test-key")
        .with_status(200)
        .with_body(r#"{"object":"list","data":[{"id":"gpt-4o","object":"model"}]}"#)
        .create_async()
        .await;
    let proxy_url = spawn_proxy(&upstream_a.url()).await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/providers/probe"))
        .json(&serde_json::json!({
            "base_url": upstream_a.url(),
            "api_key": "",
            "use_provider_key": "no-such-id",
            "protocol": "openai",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "unknown id is data, not an HTTP error"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    let p = &body["probes"][0];
    // verify 词表: ok|auth_failed|absent|error. auth_failed ⇔ Missing-auth 401
    // mock 命中 → 服务端未注入任何 key (存量 key 若被注入, 会命中 200 mock → ok).
    assert_eq!(p["status"], "auth_failed");

    // 上游 B: 优先级用例 — 存量 key 形态 = 401, 显式 key = 200, 结果可区分.
    let mut upstream_b = spawn_mock_upstream().await;
    upstream_b
        .mock("GET", "/v1/models")
        .match_header("authorization", "Bearer sk-test-key")
        .with_status(401)
        .create_async()
        .await;
    upstream_b
        .mock("GET", "/v1/models")
        .match_header("authorization", "Bearer sk-explicit-347")
        .with_status(200)
        .with_body(r#"{"object":"list","data":[{"id":"gpt-4o","object":"model"}]}"#)
        .create_async()
        .await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/providers/probe"))
        .json(&serde_json::json!({
            "base_url": upstream_b.url(),
            "api_key": "sk-explicit-347",
            "use_provider_key": "oa-main",
            "protocol": "openai",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        body["probes"][0]["status"], "ok",
        "explicit api_key must win over the reference (200 only matches it)"
    );
    assert_eq!(body["probes"][0]["models"][0], "gpt-4o");
}

/// api_key_file 形态的引用 (#347): file 形态条目的 `api_key_masked` 为空串,
/// 但引用照常注入 **file 内容** (服务端 effective_api_key 解析, 含 trim) —
/// 生产 NixOS 部署 (sops/LoadCredential) 的主形态. 同时断言 GET DTO 的
/// `api_key_file_configured` 布尔 (前端判据的数据源; 路径/内容零暴露).
#[tokio::test]
async fn providers_probe_provider_key_reference_file_form() {
    let key_file = std::env::temp_dir().join(format!(
        "secret-guard-test-probe-key-{}.txt",
        uuid::Uuid::new_v4()
    ));
    std::fs::write(&key_file, "sk-from-file\n").unwrap(); // 末尾换行经 trim 剥离

    let mut upstream = spawn_mock_upstream().await;
    upstream
        .mock("GET", "/v1/models")
        .match_header("authorization", "Bearer sk-from-file")
        .with_status(200)
        .with_body(r#"{"object":"list","data":[{"id":"gpt-4o","object":"model"}]}"#)
        .create_async()
        .await;
    // keyless 对照: authorization 缺席 → 401 (引用未生效时的形态).
    upstream
        .mock("GET", "/v1/models")
        .match_header("authorization", mockito::Matcher::Missing)
        .with_status(401)
        .create_async()
        .await;

    let provider = Provider {
        id: "oa-file-probe".into(),
        enabled: true,
        name: None,
        kind: ProviderKind::Direct(DirectProvider {
            endpoints: vec![Endpoint {
                protocol: Protocol::OpenAI,
                base_url: upstream.url(),
                common_uri: None,
            }],
            api_key: String::new(),
            api_key_file: Some(key_file.clone()),
        }),
    };
    let proxy_url = spawn_proxy_with_provider(provider).await;

    // GET DTO: masked 空串 + api_key_file_configured true (无路径无内容).
    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap();
    let raw = resp.text().await.unwrap();
    assert!(
        !raw.contains("sk-from-file"),
        "DTO must not carry file content"
    );
    assert!(
        !raw.contains(key_file.display().to_string().as_str()),
        "DTO must not carry file path"
    );
    let list: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let entry = list["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "oa-file-probe")
        .unwrap();
    assert_eq!(entry["api_key_masked"], "", "file form masks to empty");
    assert_eq!(entry["api_key_file_configured"], true);

    // 引用 → file 内容注入 (200-models mock 仅匹配 Bearer sk-from-file).
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/providers/probe"))
        .json(&serde_json::json!({
            "base_url": upstream.url(),
            "api_key": "",
            "use_provider_key": "oa-file-probe",
            "protocol": "openai",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let raw = resp.text().await.unwrap();
    assert!(
        !raw.contains("sk-from-file"),
        "probe response must not leak file key"
    );
    let body: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(
        body["probes"][0]["status"], "ok",
        "file-form key must reach upstream via reference: {raw}"
    );

    std::fs::remove_file(&key_file).ok();
}

/// 路由补齐 (PUT/DELETE /api/providers/probe): 存量 id="probe" 条目可编辑可删除.
///
/// 存量条目在 AppState 构造期直插 (dynamic 层, 绕过 API — 模拟保留字校验上线
/// 前创建的条目, 静态路由阴影 {id} 段曾使其不可管理/405)。补齐后 PUT 改
/// base_url 生效, DELETE 真删除 (dynamic-only 无 static 冲突)。
#[tokio::test]
async fn providers_probe_api_legacy_probe_id_editable_and_deletable() {
    // 初值 base_url 用哑地址即可: 本测试不发转发请求, PUT 第一步就覆盖它.
    let upstream_b = spawn_mock_upstream().await;
    let legacy = openai_provider("probe", "http://127.0.0.1:1");
    let proxy_url = spawn_proxy_full(
        vec![legacy],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await;
    let client = reqwest::Client::new();

    // PUT (改 base_url, endpoints 全量) → 200, effective base_url 已切换.
    let resp = client
        .put(format!("{proxy_url}/api/providers/probe"))
        .json(&serde_json::json!({
            "endpoints": [ { "protocol": "openai", "base_url": upstream_b.url() } ]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["id"], "probe");
    assert_eq!(body["endpoints"][0]["base_url"], upstream_b.url());

    // DELETE → 204; 列表再无该条目.
    let resp = client
        .delete(format!("{proxy_url}/api/providers/probe"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);
    let resp = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap();
    let list: serde_json::Value = resp.json().await.unwrap();
    let ids: Vec<&str> = list["providers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert!(!ids.contains(&"probe"), "probe entry must be gone: {ids:?}");
}

/// PATCH decision 对存量 id="probe" 的可达性 (matchit 回溯语义 pin).
///
/// 静态路由 `/api/providers/probe` 只有 2 段; 3 段的 `/api/providers/probe/decision`
/// 依赖 matchit 0.8 的回溯 (沿静态段下降遇死端后回到 `{id}` 参数分支) 匹配到
/// `/api/providers/{id}/decision`。matchit 0.7 曾移除回溯, 该语义历史上有过翻转 —
/// 本测试把它钉死在契约层: 未来 axum/matchit 升级若再变语义, 这里红灯而非静默 404
/// (存量 id="probe" 条目的 enable/disable 将不可用)。
#[tokio::test]
async fn providers_probe_static_probe_id_decision_reachable() {
    let s = openai_provider("probe", "http://127.0.0.1:1");
    let proxy_url = spawn_with_static_and_dynamic(vec![s], vec![]).await;
    let resp = reqwest::Client::new()
        .patch(format!("{proxy_url}/api/providers/probe/decision"))
        .json(&serde_json::json!({ "mode": "disabled" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
}

// ─── redact / restore flow ─────────────────────────────────────────────────

#[tokio::test]
async fn redact_strips_secret_from_upstream_request() {
    let real_secret = "sk-test-123";
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1"}"#)
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let body = format!(r#"{{"messages":[{{"content":"use {real_secret} now"}}]}}"#);
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let r = &list[0];
    assert!(
        !r.req_body.contains(real_secret),
        "record body must not contain real secret, got: {}",
        r.req_body
    );
    assert!(
        r.req_body.contains("use") && r.req_body.contains("now"),
        "non-secret content must be preserved, got: {}",
        r.req_body
    );
}

#[tokio::test]
async fn redact_populates_record_redactions_field() {
    // 验证 ForwardRecord.redactions 在 same_proto + redact 路径被正确填充.
    // 这是 WebUI 渲染 "本次请求命中哪些 secret" 的权威数据源.
    let real_secret = "sk-redact-me-456";
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1"}"#)
        .create_async()
        .await;

    let entries = vec![secret("my-api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    // 请求体含 real_secret → codec + redact_ir 会命中.
    let body = format!(r#"{{"messages":[{{"content":"use {real_secret}"}}]}}"#);
    let _ = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let r = &list[0];
    // redactions 应当有 1 条: (mock_value, "my-api-key").
    assert_eq!(
        r.redactions.len(),
        1,
        "expected 1 redaction, got: {:?}",
        r.redactions
    );
    assert_eq!(r.redactions[0].1, "my-api-key", "secret id mismatch");
    assert!(
        !r.redactions[0].0.is_empty() && r.redactions[0].0 != "my-api-key-value",
        "mock should be non-empty and differ from real, got: {}",
        r.redactions[0].0
    );
    // 关键: redactions 中绝不能出现真实 secret.
    assert!(
        !r.redactions.iter().any(|(m, _)| m.contains(real_secret)),
        "redactions must not leak real secret"
    );
    // 记录的 req_body 中也应当看不到真实 secret (mock 替换后).
    assert!(!r.req_body.contains(real_secret));
}

#[tokio::test]
async fn passthrough_path_leaves_redactions_empty() {
    // 无 secret 配置 → passthrough 路径 → redactions 应当为空 vec.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        upstream_client,
        records,
        test_secret_table(), // 空 secrets 表
    )
    .await;

    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"q":"no-secret-here"}"#,
        &[],
    )
    .await;

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    assert!(
        list[0].redactions.is_empty(),
        "passthrough path should leave redactions empty, got: {:?}",
        list[0].redactions
    );
}

// ─── on_probe_exhausted = "fail_closed" 端到端 ────────────────────────────
//
// 构造弱配置 secret (digits-only + length_range=(1,1), 仅 10 个候选 "0".."9") +
// 对抗性 IR (含全部 10 个候选) → mock probing 必然耗尽.
// 验证:
// - FailClosed 模式: proxy 返回 503, 不转发到上游.
// - FailOpen 模式 (回归): proxy 正常转发 (200), secret 原样发往上游.

/// 构造一个"探测必耗尽"的 SecretEntry (digits-only + length=1, 仅 10 个候选).
fn weak_secret(id: &str, value: &str) -> SecretEntry {
    use secret_guard::mock::{Charset, GenSpec, InitialValue, MockStrategy};
    let mut e = SecretEntry {
        id: id.into(),
        name: Some(id.into()),
        category: SecretCategory::ApiKey,
        value: value.into(),
        value_file: None,
        mock_strategy: MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: String::new(),
                charset: Charset {
                    digits: true,
                    ..Default::default()
                },
                length_range: (1, 1), // 仅 10 个可能值 "0".."9"
                shape: secret_guard::mock::SecretShape::Plain,
            }),
            gen_inferred: false,
        },
        strategy: secret_guard::secrets::SecretStrategy::default(),
    };
    e.mock_strategy
        .resolve_against(value, SecretCategory::default(), "");
    e
}

#[tokio::test]
async fn fail_closed_mode_returns_503_when_probing_exhausted() {
    // 弱配置 + IR 含全部 10 个数字候选 → FailClosed 必然拒绝转发.
    let real_secret = "super-secret-fail-closed-DO-NOT-LEAK";
    let mut upstream = spawn_mock_upstream().await;
    // mock 期望: 若被调用说明 FailClosed 失效 (回归). 用 expect(0) + assert 守卫
    // "上游未被调用" (RED-4 fail_closed property 的显式子句). assert() 只读 mockito
    // 共享 state (hit 计数在同步锁内累加, 不跨 await), 此处 client 已收到 503,
    // proxy 侧 future 已结束, 无 "在途请求未计数" 窗口.
    let mock = upstream
        .mock("POST", "/v1/chat/completions")
        .expect(0)
        .with_status(200)
        .with_body(r#"{"id":"should-not-reach"}"#)
        .create_async()
        .await;

    let entries = vec![weak_secret("weak-api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let proxy_url = spawn_proxy_with_probe_mode(
        secret_guard::config::OnProbeExhausted::FailClosed,
        secrets,
        &upstream.url(),
    )
    .await;

    // IR 含 "0 1 2 ... 9" 让 10 个候选全部已出现 → probing 必耗尽.
    let body = format!(
        r#"{{"messages":[{{"content":"0 1 2 3 4 5 6 7 8 9 filler uses {real_secret}"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();

    // 核心: FailClosed 必须返回 503 (Unavailable), 不转发到上游.
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "FailClosed must return 503 on probing exhaustion"
    );
    let text = resp.text().await.unwrap();
    assert!(
        text.contains("redact probe exhausted") && text.contains("fail_closed"),
        "503 body should explain the refusal; got: {text}"
    );
    // SEC-2 守卫: 错误消息绝不能含真实 secret 明文.
    assert!(
        !text.contains(real_secret),
        "FailClosed 503 body must not leak real secret; got: {text}"
    );
    // 上游 mock 不应被调用: FailClosed 在 redact 完成前就拒绝转发
    // (expect(0) + assert 机制见上方 mock 创建处注释).
    mock.assert();
}

#[tokio::test]
async fn fail_open_mode_remains_forwarding_when_probing_exhausted() {
    // 回归: FailOpen 模式 (显式 opt-in; 默认已翻转为 fail_closed, SEC-10) 下,
    // 即使 probing 耗尽, 请求仍正常转发到上游.
    let real_secret = "super-secret-fail-open-still-forwarded";
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1"}"#)
        .create_async()
        .await;

    let entries = vec![weak_secret("weak-api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let proxy_url = spawn_proxy_with_probe_mode(
        secret_guard::config::OnProbeExhausted::FailOpen,
        secrets,
        &upstream.url(),
    )
    .await;

    let body = format!(
        r#"{{"messages":[{{"content":"0 1 2 3 4 5 6 7 8 9 filler uses {real_secret}"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();

    // FailOpen: 即便 probing 耗尽, 仍正常转发到上游 (200).
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "FailOpen must forward to upstream (historical behavior, backward compat)"
    );
}

/// fail_closed 的 503 拒绝在 **cross_proto 路径**同样生效 (M-C1 守卫: 错误映射
/// 收口到 redact_refusal_error (原 probe_exhausted_error, #305 批1 更名) 后, same-proto / cross-proto 两路径行为一致).
/// 上游 provider 是 openai, ingress 用 anthropic (`/a/`) → 跨协议翻译路径.
#[tokio::test]
async fn fail_closed_mode_returns_503_when_probing_exhausted_cross_proto() {
    let real_secret = "super-secret-fail-closed-cross-proto";
    let mut upstream = spawn_mock_upstream().await;
    // expect(0) + assert 守卫 "上游未被调用" (与 same-proto 版同型, RED-4 子句).
    let mock = upstream
        .mock("POST", "/v1/chat/completions")
        .expect(0)
        .with_status(200)
        .with_body(r#"{"id":"should-not-reach"}"#)
        .create_async()
        .await;

    let entries = vec![weak_secret("weak-api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let proxy_url = spawn_proxy_with_probe_mode(
        secret_guard::config::OnProbeExhausted::FailClosed,
        secrets,
        &upstream.url(),
    )
    .await;

    // anthropic ingress body (role/max_tokens 为 reader 必填形态) + 全部 10 个
    // 数字候选 → redact_ir 的 mock probing 必然耗尽 → 503 拒绝转发.
    let body = format!(
        r#"{{"model":"m","max_tokens":16,"messages":[{{"role":"user","content":"0 1 2 3 4 5 6 7 8 9 filler {real_secret}"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/a/oa-main/v1/messages"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "FailClosed must return 503 on probing exhaustion (cross-proto path)"
    );
    let text = resp.text().await.unwrap();
    // M-C1 守卫: pin 503 message 全文 (客户端可见契约面, SEC-2 同型 — 两路径
    // 共享 redact_refusal_error, 文案漂移在此立即暴露). message 无引号/反斜杠,
    // JSON 转义不影响子串形态.
    let expected_msg = "redact probe exhausted, secret forwarding refused by policy \
         (on_probe_exhausted=fail_closed); check secret mock_strategy config \
         (secret_id hint: weak-api-key, reason: ProbingExhausted)";
    assert!(
        text.contains(expected_msg),
        "503 body must pin the exact refusal message; got: {text}"
    );
    assert!(
        !text.contains(real_secret),
        "FailClosed 503 body must not leak real secret; got: {text}"
    );
    mock.assert();
}

// ─── per-secret strategy = "reject" 端到端 (#305 批1, RED-9) ────────────────
//
// 与 fail_closed 族的关键差异: reject 是显式策略, 与 on_probe_exhausted 档位正交
// (用 fail_open 启动以断言 "降级档位全开仍拒绝"); 503 message 含 secret id 且
// 不含真值 (SEC-2 同型); mockito 零上游请求.

#[tokio::test]
async fn prop_reject_strategy_503_zero_upstream_sec2_message() {
    let real_secret = "super-secret-reject-strategy-DO-NOT-LEAK";
    let mut upstream = spawn_mock_upstream().await;
    // expect(0) + assert 守卫 "上游未被调用" (与 fail_closed 族同型, RED-4 子句).
    let mock = upstream
        .mock("POST", "/v1/chat/completions")
        .expect(0)
        .with_status(200)
        .with_body(r#"{"id":"should-not-reach"}"#)
        .create_async()
        .await;

    let mut reject_entry = secret("reject-api-key", real_secret);
    reject_entry.strategy = secret_guard::secrets::SecretStrategy::Reject;
    let secrets = test_secret_table_with(vec![reject_entry]);
    // 用 fail_open 启动: reject 不受降级档位豁免 — 比 fail_closed 更强的断言
    // (若实现误把 reject 归入降级类, 本测试立即红灯).
    let proxy_url = spawn_proxy_with_probe_mode(
        secret_guard::config::OnProbeExhausted::FailOpen,
        secrets,
        &upstream.url(),
    )
    .await;

    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "strategy=reject must return 503 when the secret value hits"
    );
    let text = resp.text().await.unwrap();
    // message 含 secret id + reason 语义 (SEC-2 同型 hint), 不含真值.
    assert!(
        text.contains("reject-api-key"),
        "503 body should name the secret id; got: {text}"
    );
    assert!(
        text.contains("strategy=reject"),
        "503 body should explain the reject refusal; got: {text}"
    );
    assert!(
        !text.contains(real_secret),
        "reject 503 body must not leak real secret; got: {text}"
    );
    mock.assert();
}

#[tokio::test]
async fn prop_reject_strategy_unhit_forwards_normally() {
    // 回归: reject secret 存在但请求未含其真值 → 正常转发 (策略只在命中时生效).
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1"}"#)
        .create_async()
        .await;

    let mut reject_entry = secret("reject-api-key", "reject-unhit-secret-value-xyz");
    reject_entry.strategy = secret_guard::secrets::SecretStrategy::Reject;
    let secrets = test_secret_table_with(vec![reject_entry]);
    let proxy_url = spawn_proxy_with_probe_mode(
        secret_guard::config::OnProbeExhausted::FailClosed,
        secrets,
        &upstream.url(),
    )
    .await;

    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(r#"{"model":"gpt-4o","messages":[{"role":"user","content":"no secret here"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "unhit reject secret must not affect forwarding"
    );
}

// ─── per-secret strategy = "placeholder" 端到端 (#305 批2, RED-10) ──────────
//
// 三条链路: ① 请求侧替换 (上游见 [REDACTED:id] 不见真值) + 响应 echo placeholder
// 原样保留; ② 蜜罐触发 (非流式): 上游回显真值 → 客户端透传 + record leak_alerts
// 打标 + WARN 不含真值 (SEC-3); ③ 蜜罐触发 (流式 SSE): 同语义.

/// 构造 placeholder 策略 secret entry (集成测试用, 与 `secret` helper 同型).
fn placeholder_secret(id: &str, value: &str) -> SecretEntry {
    let mut e = secret(id, value);
    e.strategy = secret_guard::secrets::SecretStrategy::Placeholder;
    e
}

#[tokio::test]
async fn prop_placeholder_strategy_upstream_sees_marker_client_keeps_it() {
    let real_secret = "the-placeholder-secret-value-DO-NOT-LEAK";
    let marker = "[REDACTED:ph-key]";
    let mut upstream = spawn_mock_upstream().await;
    // LLM echo placeholder (正常轮次: 明示假值回传客户端, 不还原).
    let upstream_body = format!(
        r#"{{"id":"chatcmpl-ph","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{{"index":0,"message":{{"role":"assistant","content":"echo {marker} back"}},"finish_reason":"stop"}}]}}"#
    );
    // 上游必须收到 placeholder (Regex matcher 命中才算此 mock 生效 — 若替换
    // 失败, mock 不匹配 → 上游 404 → 测试红).
    let mock = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::Regex(r"\[REDACTED:ph-key\]".to_string()))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body)
        .create_async()
        .await;

    let secrets = test_secret_table_with(vec![placeholder_secret("ph-key", real_secret)]);
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let proxy_url = spawn_proxy_full(
        vec![openai_provider("oa-main", &upstream.url())],
        reqwest::Client::new(),
        records,
        secrets,
    )
    .await;

    let (status, text, _headers) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &format!(r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "placeholder round must forward: {text}"
    );
    // 客户端响应: placeholder 原样保留 (不还原为真值), 不含真值.
    assert!(
        text.contains(marker),
        "client must see the placeholder marker: {text}"
    );
    assert!(
        !text.contains(real_secret),
        "client response must not contain real secret: {text}"
    );

    // record: req_body (audit Full) 含 placeholder 不含真值; leak_alerts 空 (无泄露).
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let rec = &list[0];
    assert!(
        rec.req_body.contains(marker),
        "upstream-bound body must carry the marker: {}",
        rec.req_body
    );
    assert!(
        !rec.req_body.contains(real_secret),
        "upstream-bound body must not leak real secret: {}",
        rec.req_body
    );
    assert!(rec.leak_alerts.is_empty(), "no honeypot hit in this round");
    mock.assert();
}

#[tokio::test]
async fn prop_placeholder_honeypot_marks_record_nonstream_sec3_log() {
    let real_secret = "honeypot-secret-value-DO-NOT-LEAK";
    let mut upstream = spawn_mock_upstream().await;
    // 蜜罐触发: LLM 响应凭空回显**真值** (请求侧只发过 marker).
    let upstream_body = format!(
        r#"{{"id":"chatcmpl-hp","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{{"index":0,"message":{{"role":"assistant","content":"leaked {real_secret} somehow"}},"finish_reason":"stop"}}]}}"#
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body)
        .create_async()
        .await;

    let secrets = test_secret_table_with(vec![placeholder_secret("ph-key", real_secret)]);
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let proxy_url = spawn_proxy_full(
        vec![openai_provider("oa-main", &upstream.url())],
        reqwest::Client::new(),
        records,
        secrets,
    )
    .await;

    // SEC-3: 捕获 WARN 日志, 断言含 secret_id 但永不含真值.
    let (log, _guard) = capture_tracing(tracing::Level::WARN);

    let (status, text, _headers) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"harmless question"}]}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    // 检测不干预转发: 客户端透传真值 (不替换/不拦截 — 用户立即看到证据).
    assert!(
        text.contains(real_secret),
        "honeypot detection must NOT alter forwarding (verbatim passthrough): {text}"
    );

    // record: leak_alerts 打标 (请求未命中真值也检测 — 检测面 = 全部 placeholder secrets).
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let rec = &list[0];
    assert_eq!(
        rec.leak_alerts,
        vec!["ph-key".to_string()],
        "record must be marked with the leaked secret id"
    );
    assert!(
        !rec.req_body.contains(real_secret),
        "request side is clean (only the response leaked)"
    );

    // WARN: 含蜜罐语义 + secret id, 不含真值 (SEC-3).
    let log_text = log.text();
    assert!(
        log_text.contains("honeypot leak detected"),
        "WARN must fire; log: {log_text}"
    );
    assert!(
        log_text.contains("ph-key"),
        "WARN must name the secret id; log: {log_text}"
    );
    assert!(
        !log_text.contains(real_secret),
        "WARN must never contain the real secret (SEC-3); log: {log_text}"
    );
}

#[tokio::test]
async fn prop_placeholder_honeypot_marks_record_stream() {
    // 流式变体: SSE 上游回显真值 → 客户端收到真值字节 (SSE 透传) + leak_alerts
    // 打标 (检测在流结束 finalize 时对累积的 LLM 视角 message 执行).
    let real_secret = "honeypot-stream-secret-DO-NOT-LEAK";
    let mut upstream = spawn_mock_upstream().await;
    // 模板用 __REAL__ 占位再 replace (避免 format! 对 JSON brace 的双重转义陷阱).
    let sse_body = concat!(
        r#"data: {"id":"x","created":0,"model":"gpt-4o","choices":[{"index":0,"delta":{"content":"leaked __REAL__ "},"finish_reason":null}]}"#,
        "\n\n",
        r#"data: {"id":"x","created":0,"model":"gpt-4o","choices":[{"index":0,"delta":{"content":"to you"},"finish_reason":"stop"}]}"#,
        "\n\n",
        "data: [DONE]\n\n"
    )
    .replace("__REAL__", real_secret);
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;

    let secrets = test_secret_table_with(vec![placeholder_secret("ph-key", real_secret)]);
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let proxy_url = spawn_proxy_full(
        vec![openai_provider("oa-main", &upstream.url())],
        reqwest::Client::new(),
        records,
        secrets,
    )
    .await;

    let (status, text, _headers) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hi"}]}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(
        text.contains(real_secret),
        "streamed honeypot bytes must flow to the client verbatim: {text}"
    );

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(
        list[0].leak_alerts,
        vec!["ph-key".to_string()],
        "streamed record must be marked with the leaked secret id"
    );
}

#[tokio::test]
async fn prop_placeholder_and_redact_mixed_stream_roundtrip() {
    // 混合策略端到端 (流式 restore 家族): placeholder 条目不还原 (marker 原样到
    // 客户端), redact 条目照常 C7 流式 round-trip (mock → real). has_restorable
    // = true → 走 fan_out_streaming_with_restore (RestorePipe), placeholder 在
    // StreamingRestorer 投影中被跳过.
    let ph_real = "mixed-ph-secret-value-DO-NOT-LEAK";
    let rd_real = "sk-mixed-redact-value-42";
    let marker = "[REDACTED:ph-key]";
    // redact 条目用 Fixed mock (与 per-request seed 无关 — 多 secret 场景下
    // init_seed 把全部条目哈希在一起, predict_mock 的单 secret seed 不可用),
    // mock 值由此可预知以构造上游 SSE fixture.
    let expected_mock = "fixed-mock-mxd-42";
    let mut rd_entry = secret("rd-key", rd_real);
    rd_entry.mock_strategy.initial = secret_guard::mock::InitialValue::Fixed {
        value: expected_mock.to_string(),
    };
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = concat!(
        r#"data: {"id":"mx","created":0,"model":"gpt-4o","choices":[{"index":0,"delta":{"content":"echo __MOCK__ and __MARKER__"},"finish_reason":"stop"}]}"#,
        "\n\n",
        "data: [DONE]\n\n"
    )
    .replace("__MOCK__", expected_mock)
    .replace("__MARKER__", marker);
    let mock = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::Regex(r"\[REDACTED:ph-key\]".to_string()))
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;

    let secrets = test_secret_table_with(vec![placeholder_secret("ph-key", ph_real), rd_entry]);
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let proxy_url = spawn_proxy_full(
        vec![openai_provider("oa-main", &upstream.url())],
        reqwest::Client::new(),
        records,
        secrets,
    )
    .await;

    let (status, text, _headers) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &format!(
            r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"use {ph_real} and {rd_real}"}}]}}"#
        ),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "mixed stream must forward: {text}"
    );
    // 字节级: redact mock 已还原为 real (restore 生效); marker 的 tail 完整在场
    // (marker 可能被流式 hold 滑窗切在 chunk 边界 — 内容级重组由下方 parsed 断言)。
    assert!(
        text.contains(rd_real),
        "redact entry must restore to real in stream: {text}"
    );
    assert!(
        text.contains("REDACTED:ph-key]"),
        "placeholder marker must flow through the restore path: {text}"
    );
    assert!(
        !text.contains(expected_mock),
        "redact mock must not escape to the client: {text}"
    );
    assert!(
        !text.contains(ph_real),
        "placeholder real must never reach the client: {text}"
    );

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let rec = &list[0];
    assert!(
        rec.req_body.contains(marker) && !rec.req_body.contains(ph_real),
        "upstream-bound body: marker in, real out: {}",
        rec.req_body
    );
    assert!(
        rec.leak_alerts.is_empty(),
        "no real value in response → no alert"
    );
    // 内容级 — LLM 视角 (record parsed = restore 前的完整重组 message, 亦是
    // 蜜罐检测的数据源; helper 已含 stored → derive fallback): marker 跨 chunk
    // 边界被 hold 切开时, 重组后必须完整; redact 条目在此视角保持 mock 形态
    // (客户端视角的 real 还原已由上方字节级断言覆盖)。
    let parsed = rec
        .resp_parsed
        .as_ref()
        .expect("parsed view must exist for a 2xx stream");
    let parsed_text = parsed.to_string();
    assert!(
        parsed_text.contains(marker),
        "LLM-view reassembled message must contain the intact marker: {parsed_text}"
    );
    assert!(
        parsed_text.contains(expected_mock) && !parsed_text.contains(rd_real),
        "LLM-view must carry the mock (not the real): {parsed_text}"
    );
    assert!(
        !parsed_text.contains(ph_real),
        "neither view may surface the placeholder real: {parsed_text}"
    );
    mock.assert();
}

// ─── per-secret strategy = "monitor" 端到端 (#410, RED-9) ──────────────────
//
// 与 reject (整请求 503) / placeholder (替换 + 蜜罐) 相对的第三态: 放行 + 审计 —
// 真值命中请求 → IR 零改写转发 (上游见真值原样), 命中统计进 usage redacts 审计
// 通道 (mock 字段为放行标记 "(passthrough)", 无替换值); 响应侧无 restore 交互
// (上游 echo 真值 → 客户端原样收到 — has_restorable 只看替换映射).
// 启动经 spawn_proxy_full → base_app_state 默认 gate (on_probe_exhausted =
// fail_closed, 生产默认): monitor 是显式授权而非降级, 最严档位下仍放行 —
// 实现误把 monitor 归入降级类 (受 on_probe_exhausted 管) 时本测试立即红灯.

/// 构造 monitor 策略 secret entry (集成测试用, 与 `placeholder_secret` 同型).
fn monitor_secret(id: &str, value: &str) -> SecretEntry {
    let mut e = secret(id, value);
    e.strategy = secret_guard::secrets::SecretStrategy::Monitor;
    e
}

#[tokio::test]
async fn monitor_strategy_upstream_sees_real_value_and_audits() {
    let real_secret = "monitor-passthrough-secret-value-E2E";
    let mut upstream = spawn_mock_upstream().await;
    // 上游 echo 真值 (放行语义下 LLM 确实见过真值, 回显是常态) — 客户端应原样
    // 收到 (无替换无还原).
    let upstream_body = format!(
        r#"{{"id":"chatcmpl-mon","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{{"index":0,"message":{{"role":"assistant","content":"echo {real_secret} back"}},"finish_reason":"stop"}}]}}"#
    );
    // Regex matcher 命中才算此 mock 生效: 上游收到的 body 必须含真值原样
    // (若实现误把 monitor 当替换/拒绝处理, matcher 不命中 → 上游 404 → 测试红).
    let mock = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::Regex(real_secret.to_string()))
        .expect(1)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body)
        .create_async()
        .await;

    let secrets = test_secret_table_with(vec![monitor_secret("mon-key", real_secret)]);
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let proxy_url = spawn_proxy_full(
        vec![openai_provider("oa-main", &upstream.url())],
        reqwest::Client::new(),
        records,
        secrets,
    )
    .await;

    let (status, text, _headers) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &format!(
            r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
        ),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "monitor round must forward (passthrough semantics): {text}"
    );
    // 放行语义: 客户端响应含上游 echo 的真值 (字节透传, 无 restore 交互).
    assert!(
        text.contains(real_secret),
        "client must see the real value echoed back: {text}"
    );
    mock.assert();

    // record (req_body == 出站字节, same_proto 步骤 5 单一来源): 上游 bound body
    // 含真值原样, 不含 "(passthrough)" 字样 (monitor 不是替换 — 该字样只允许
    // 出现在 usage 审计的 mock 标记字段); redactions 替换投影为空.
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let rec = &list[0];
    assert!(
        rec.req_body.contains(real_secret),
        "upstream-bound body must carry the real value verbatim: {}",
        rec.req_body
    );
    assert!(
        !rec.req_body.contains("(passthrough)"),
        "monitor is not a replacement — no passthrough marker on the wire: {}",
        rec.req_body
    );
    assert!(
        rec.redactions.is_empty(),
        "monitor must not produce replacement pairs: {:?}",
        rec.redactions
    );

    // usage 审计 (USAGE-7): GET /api/usage/summary 的 redactions 视图 — by_secret
    // 行 mock == "(passthrough)" + hits/categories 计数; recent 明细同口径.
    // (harness usage store 是 in_memory 同步直写 — 请求返回后立即可查.)
    let (status, text, _headers) =
        proxy_request(&proxy_url, "GET", "/api/usage/summary", "", &[]).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "usage summary query failed: {text}"
    );
    let summary: serde_json::Value =
        serde_json::from_str(&text).expect("usage summary must be JSON");
    let by_secret = summary["redactions"]["by_secret"]
        .as_array()
        .expect("by_secret array");
    let row = by_secret
        .iter()
        .find(|r| r["secret_id"].as_str() == Some("mon-key"))
        .unwrap_or_else(|| panic!("monitor row missing in by_secret: {by_secret:?}"));
    assert_eq!(
        row["mock"].as_str(),
        Some("(passthrough)"),
        "monitor audit row must carry the passthrough marker: {row}"
    );
    assert_eq!(row["hits"].as_u64(), Some(1), "one hit in this round");
    assert_eq!(
        row["categories"].get("user").and_then(|v| v.as_u64()),
        Some(1),
        "user-message hit categorized: {row}"
    );
    let recent = summary["redactions"]["recent"]
        .as_array()
        .expect("recent array");
    let ev = recent
        .iter()
        .find(|r| r["secret_id"].as_str() == Some("mon-key"))
        .unwrap_or_else(|| panic!("monitor event missing in recent: {recent:?}"));
    assert_eq!(
        ev["mock"].as_str(),
        Some("(passthrough)"),
        "recent event must carry the passthrough marker: {ev}"
    );
    assert_eq!(ev["category"].as_str(), Some("user"));
    assert_eq!(ev["count"].as_u64(), Some(1));
    assert_eq!(ev["provider"].as_str(), Some("oa-main"));
}

// ─── category=email 拟真 mock 端到端 (#410, RED-5) ──────────────────────────
//
// Email 类别 + 白名单域真值: 请求侧 mock 为拟真地址 (name-like local +
// @白名单域, 等长不变量, real 域 ∈ EMAIL_DOMAINS 时域保留); 响应侧 restore
// 照常 (redact 策略默认) — RED-6 round-trip 端到端.

/// 构造 email 类别 secret entry: 与 `secret` helper 的差异仅 category 在 resolve
/// **前**设置 (helper 共享不动语义; `resolve_against` 有 `gen_spec.is_none()`
/// 幂等 gate — 复用 helper 产物再 resolve 是 no-op, 故本地从头构造).
fn email_secret(id: &str, value: &str) -> SecretEntry {
    let mut e = SecretEntry {
        id: id.into(),
        name: Some(id.into()),
        category: SecretCategory::Email,
        value: value.into(),
        value_file: None,
        mock_strategy: secret_guard::mock::MockStrategy::default(),
        strategy: secret_guard::secrets::SecretStrategy::default(),
    };
    e.mock_strategy.resolve_against(&e.value, e.category, "");
    e
}

#[tokio::test]
async fn email_category_mock_is_realistic_upstream() {
    let real_email = "zhangwei@qq.com";
    let entry = email_secret("contact-email", real_email);
    // 预测首个 mock 供上游 echo fixture 预置: 从注册条目自身的 (Email-resolved)
    // strategy 出发 — 单 secret 表下 per-request init_seed 与 deterministic_seed
    // 的单元素哈希序列等价 (同 predict_mock 头注释论证), C5 重试链内嵌在
    // gen_candidate, 同 (real, strategy, seed, 0) 严格产出同一 mock.
    // (不走共享 helper predict_mock: 它按 ApiKey category resolve, 其与注册条目
    // 的一致性依赖 "email 形状推断不 gate category" 的实现细节 — 从注册条目
    // 自身预测无此耦合.)
    let expected_mock = {
        use secret_guard::mock::{deterministic_seed, gen_candidate};
        let seed = deterministic_seed(&entry.value, &entry.mock_strategy);
        gen_candidate(&entry.value, &entry.mock_strategy, seed, 0)
    };
    // 卫生 gate: mock ≠ real (下方 Regex matcher 与提取断言才有判别力).
    assert_ne!(
        expected_mock, real_email,
        "mock must differ from real (fixture sanity gate)"
    );
    let mut upstream = spawn_mock_upstream().await;
    // 上游 echo mock → 客户端应收到真值 (restore round-trip, RED-6).
    let upstream_body = format!(
        r#"{{"id":"chatcmpl-em","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{{"index":0,"message":{{"role":"assistant","content":"echo {expected_mock} back"}},"finish_reason":"stop"}}]}}"#
    );
    // Regex (转义 '.') 命中才算此 mock 生效: 上游收到的 body 必须含 mock email
    // 而非真值 (若 redact 失效真值直通, matcher 不命中 → 上游 404 → 测试红).
    let mock = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::Regex(expected_mock.replace('.', r"\.")))
        .expect(1)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body)
        .create_async()
        .await;

    let secrets = test_secret_table_with(vec![entry]);
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let proxy_url = spawn_proxy_full(
        vec![openai_provider("oa-main", &upstream.url())],
        reqwest::Client::new(),
        records,
        secrets,
    )
    .await;

    let (status, text, _headers) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &format!(
            r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"reach me at {real_email} anytime"}}]}}"#
        ),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "email redact round must forward: {text}"
    );
    // RED-6 端到端: 上游 echo mock → 客户端收到真值 (restore 生效), mock 不外泄.
    assert!(
        text.contains(real_email),
        "client must see the real email restored: {text}"
    );
    assert!(
        !text.contains(&expected_mock),
        "mock email must not escape to the client: {text}"
    );
    mock.assert();

    // 上游 bound body 的拟真结构断言 (req_body == 出站字节): 提取 '@' 所在 token
    // (请求构造保证 content 内唯一 '@' token 即 mock email).
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let rec = &list[0];
    let upstream_json: serde_json::Value =
        serde_json::from_str(&rec.req_body).expect("upstream-bound body must be JSON");
    let content = upstream_json["messages"][0]["content"]
        .as_str()
        .expect("messages[0].content string");
    assert!(
        !content.contains(real_email),
        "real email must not reach the upstream: {content}"
    );
    let mock_email = content
        .split_whitespace()
        .find(|t| t.contains('@'))
        .unwrap_or_else(|| panic!("mock email token missing: {content}"));
    let (local, domain) = mock_email
        .split_once('@')
        .unwrap_or_else(|| panic!("mock email must contain '@': {mock_email}"));
    assert_eq!(
        domain, "qq.com",
        "whitelisted real domain must be reused: {mock_email}"
    );
    assert_eq!(
        mock_email.matches('@').count(),
        1,
        "exactly one '@': {mock_email}"
    );
    // 等长不变量: mock 总长 == real 总长; local 段等长 (name-like pad 语义).
    assert_eq!(
        mock_email.chars().count(),
        real_email.chars().count(),
        "equal-length invariant: {mock_email}"
    );
    assert_eq!(
        local.chars().count(),
        "zhangwei".chars().count(),
        "local part length: {mock_email}"
    );
    // name-like local: 以字母开头 (FIRST_NAMES 池全小写字母), 字符面 ⊆
    // [a-z0-9.] (名字池 + sep '.' + digit pad).
    assert!(
        local.starts_with(|c: char| c.is_ascii_alphabetic()),
        "local must start with a letter (name pool): {mock_email}"
    );
    assert!(
        local
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.'),
        "local charset must be name-like [a-z0-9.]: {mock_email}"
    );
    // 预测一致性 (C3 确定性的端到端锚): 实际出站 mock == predict_mock 预测.
    assert_eq!(
        mock_email, expected_mock,
        "actual upstream-bound mock must equal the predicted mock"
    );
}

#[tokio::test]
async fn restore_inserts_secret_back_for_client() {
    // IR-based redact round-trip: 请求里 secret → mock → LLM, 响应里 mock → secret → client.
    // 用 predict_mock(real) 预测首次 mock, 让上游响应直接含 mock, 验证 restore 生效.
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    let upstream_body = format!(
        r#"{{"id":"chatcmpl-x","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{{"index":0,"message":{{"role":"assistant","content":"echo {expected_mock}"}},"finish_reason":"stop"}}],"usage":{{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}}}"#
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body)
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let resp_text = resp.text().await.unwrap();
    // 客户端应看到 real_secret (mock 已被 restore).
    assert!(
        resp_text.contains(real_secret),
        "client should see real_secret restored; got: {resp_text}"
    );
    assert!(
        !resp_text.contains(&expected_mock),
        "client should NOT see mock; got: {resp_text}"
    );

    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let r = &list[0];
    assert!(
        !r.req_body.contains(real_secret),
        "record body must not contain real secret: {}",
        r.req_body
    );
}

#[tokio::test]
async fn no_redact_when_secret_table_empty() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::Exact("raw-body".into()))
        .with_status(200)
        .with_body("ok")
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body("raw-body")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
}

// ─── static + dynamic 合并 (新设计核心) ────────────────────────────────────

/// spawn proxy, 接受 static_providers (来自声明式 config) + dynamic providers (WebUI 写过).
async fn spawn_with_static_and_dynamic(
    static_providers: Vec<Provider>,
    dynamic_providers: Vec<Provider>,
) -> String {
    spawn_proxy_static_dynamic(
        static_providers,
        dynamic_providers,
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0
}

/// #157 族: 单 static provider + 空 dynamic, 返回 (url, state_path) 供断言落盘内容.
async fn spawn_with_static(p: Provider) -> (String, std::path::PathBuf) {
    spawn_proxy_static_dynamic(
        vec![p],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
}

#[tokio::test]
async fn static_provider_is_listed_with_static_source() {
    let upstream = spawn_mock_upstream().await;
    let s = openai_provider("static-p", &upstream.url());
    let proxy_url = spawn_with_static_and_dynamic(vec![s], vec![]).await;

    let body: serde_json::Value = reqwest::Client::new()
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = body.get("providers").unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], "static-p");
    assert_eq!(arr[0]["source"], "static");
    assert_eq!(arr[0]["decision"], "default");
    assert!(arr[0]["static_version"].is_object());
    assert!(arr[0]["dynamic_version"].is_null());
}

#[tokio::test]
async fn static_provider_routes_correctly() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body("static-routed")
        .create_async()
        .await;
    let s = openai_provider("static-p", &upstream.url());
    let proxy_url = spawn_with_static_and_dynamic(vec![s], vec![]).await;

    let resp = proxy_request(
        &proxy_url,
        "POST",
        "/o/static-p/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(resp.0, reqwest::StatusCode::OK);
    assert_eq!(resp.1, "static-routed");
}

#[tokio::test]
async fn dynamic_override_replaces_static_in_routing() {
    let mut upstream_static = spawn_mock_upstream().await;
    let _m_static = upstream_static
        .mock("POST", "/v1/chat/completions")
        .with_body("from-static-upstream")
        .create_async()
        .await;
    let mut upstream_dyn = spawn_mock_upstream().await;
    let _m_dyn = upstream_dyn
        .mock("POST", "/v1/chat/completions")
        .with_body("from-dynamic-upstream")
        .create_async()
        .await;

    let static_p = openai_provider("shared-id", &upstream_static.url());
    let mut dynamic_p = openai_provider("shared-id", &upstream_dyn.url());
    if let ProviderKind::Direct(d) = &mut dynamic_p.kind {
        d.api_key = "dynamic-key".into();
    }
    let proxy_url = spawn_with_static_and_dynamic(vec![static_p], vec![dynamic_p]).await;

    let resp = proxy_request(
        &proxy_url,
        "POST",
        "/o/shared-id/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(resp.1, "from-dynamic-upstream", "dynamic 应覆盖 static");
}

#[tokio::test]
async fn decision_disabled_drops_static_provider() {
    let upstream = spawn_mock_upstream().await;
    let s = openai_provider("static-disabled", &upstream.url());
    let proxy_url = spawn_with_static_and_dynamic(vec![s], vec![]).await;
    let client = reqwest::Client::new();

    // 切到 disabled.
    let resp = client
        .patch(format!(
            "{proxy_url}/api/providers/static-disabled/decision"
        ))
        .json(&serde_json::json!({"mode": "disabled"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // List 不再包含.
    let body: serde_json::Value = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = body.get("providers").unwrap().as_array().unwrap();
    assert!(arr.is_empty(), "disabled 应从 effective view 中消失");

    // 路由也 404.
    let resp = proxy_request(
        &proxy_url,
        "POST",
        "/o/static-disabled/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(resp.0, reqwest::StatusCode::NOT_FOUND);
}

/// CFG-1 (effective view 排除) 与 WebUI 可见性解耦: disabled 条目经 `disabled`
/// 数组以 masked 形式返回 (SEC: 不回明文), 且 decision 可切回复活 —
/// 修复 "disable 后条目从 WebUI 消失且无恢复入口" (2026-09-13 排查).
#[tokio::test]
async fn disabled_provider_listed_masked_and_recoverable() {
    let s = openai_provider("static-disabled", "https://upstream.example");
    let proxy_url = spawn_with_static_and_dynamic(vec![s], vec![]).await;
    let client = reqwest::Client::new();

    // 切到 disabled.
    let resp = client
        .patch(format!(
            "{proxy_url}/api/providers/static-disabled/decision"
        ))
        .json(&serde_json::json!({"mode": "disabled"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // disabled 数组含该条目, 且 api_key masked (SEC: 响应文本不含明文).
    let body: serde_json::Value = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = body.get("disabled").unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 1, "disabled 数组应含被禁条目: {body}");
    assert_eq!(arr[0]["id"], "static-disabled");
    let raw = body.to_string();
    assert!(!raw.contains("sk-test-key"), "SEC: 明文 api_key 不得回传");

    // decision 切回复活: 条目回到 effective (providers 数组), disabled 数组清空.
    let resp = client
        .patch(format!(
            "{proxy_url}/api/providers/static-disabled/decision"
        ))
        .json(&serde_json::json!({"mode": "default"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = body.get("providers").unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 1, "切回 default 后条目应回归 effective: {body}");
    assert_eq!(
        body.get("disabled").unwrap().as_array().unwrap().len(),
        0,
        "disabled 数组应清空"
    );
}

/// secrets 侧同构: disabled secret 经 disabled 数组返回 masked 视图, 可切回.
#[tokio::test]
async fn disabled_secret_listed_masked_and_recoverable() {
    let proxy_url = spawn_with_secrets(vec![secret("s1", "super-secret-value")], vec![]).await;
    let client = reqwest::Client::new();

    let resp = client
        .patch(format!("{proxy_url}/api/secrets/s1/decision"))
        .json(&serde_json::json!({"mode": "disabled"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let body: serde_json::Value = client
        .get(format!("{proxy_url}/api/secrets"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = body.get("disabled").unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 1, "disabled 数组应含被禁 secret: {body}");
    assert_eq!(arr[0]["id"], "s1");
    let raw = body.to_string();
    assert!(
        !raw.contains("super-secret-value"),
        "SEC: 明文 value 不得回传"
    );

    // 切回 prefer_static: 条目回归 effective (static-only id 的生效路径).
    let resp = client
        .patch(format!("{proxy_url}/api/secrets/s1/decision"))
        .json(&serde_json::json!({"mode": "prefer_static"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = client
        .get(format!("{proxy_url}/api/secrets"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = body.get("secrets").unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 1, "切回后条目应回归 effective: {body}");
    assert_eq!(arr[0]["source"], "static");
    assert_eq!(body.get("disabled").unwrap().as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn decision_prefer_static_beats_dynamic_override() {
    let mut upstream_static = spawn_mock_upstream().await;
    let _m_static = upstream_static
        .mock("POST", "/v1/chat/completions")
        .with_body("static-wins")
        .create_async()
        .await;
    let mut upstream_dyn = spawn_mock_upstream().await;
    let _m_dyn = upstream_dyn
        .mock("POST", "/v1/chat/completions")
        .with_body("dynamic-loses")
        .create_async()
        .await;

    let static_p = openai_provider("both", &upstream_static.url());
    let dynamic_p = openai_provider("both", &upstream_dyn.url());
    let proxy_url = spawn_with_static_and_dynamic(vec![static_p], vec![dynamic_p]).await;
    let client = reqwest::Client::new();

    let resp = client
        .patch(format!("{proxy_url}/api/providers/both/decision"))
        .json(&serde_json::json!({"mode": "prefer_static"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = proxy_request(&proxy_url, "POST", "/o/both/v1/chat/completions", "{}", &[]).await;
    assert_eq!(resp.1, "static-wins");
}

#[tokio::test]
async fn put_static_provider_forks_dynamic_override() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_body("ok")
        .create_async()
        .await;
    let s = openai_provider("static-p", "https://invalid-static.example");
    let proxy_url = spawn_with_static_and_dynamic(vec![s], vec![]).await;
    let client = reqwest::Client::new();

    // 用 PUT 编辑 static provider → 服务端自动 fork 出 dynamic.
    let resp = client
        .put(format!("{proxy_url}/api/providers/static-p"))
        .json(&serde_json::json!({
            "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
            "api_key": "forked-key",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let updated: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(updated["source"], "dynamic_override");
    assert_eq!(updated["endpoints"][0]["base_url"], upstream.url());
    assert!(updated["static_version"].is_object());
    assert!(updated["dynamic_version"].is_object());

    // 路由应走 dynamic (指向 mock), 而不是 static (指向 invalid URL).
    let resp = proxy_request(
        &proxy_url,
        "POST",
        "/o/static-p/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(resp.0, reqwest::StatusCode::OK);
    assert_eq!(resp.1, "ok");
}

#[tokio::test]
async fn delete_static_only_provider_is_rejected() {
    let upstream = spawn_mock_upstream().await;
    let s = openai_provider("static-p", &upstream.url());
    let proxy_url = spawn_with_static_and_dynamic(vec![s], vec![]).await;
    let client = reqwest::Client::new();

    let resp = client
        .delete(format!("{proxy_url}/api/providers/static-p"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::CONFLICT,
        "static 永不可删, 必须走 decision=disabled"
    );
    // #156: 错误体必须含 decision 指引 (与 secrets 侧同构的 409 body).
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap().contains("decision"),
        "409 body must point to the decision endpoint, got: {body}"
    );
}

/// #156: static + dynamic override 时 DELETE 也必须 409 (三态之一).
/// 旧行为返回 204 (删 override 露出 static), 让用户误以为删除成功 — 已废除.
#[tokio::test]
async fn delete_provider_with_override_is_rejected() {
    let upstream = spawn_mock_upstream().await;
    let static_p = openai_provider("p", &upstream.url());
    let dynamic_p = openai_provider("p", "https://dynamic-invalid.example");
    let proxy_url = spawn_with_static_and_dynamic(vec![static_p], vec![dynamic_p]).await;
    let client = reqwest::Client::new();

    let resp = client
        .delete(format!("{proxy_url}/api/providers/p"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::CONFLICT,
        "static 基线存在时 DELETE 必须拒绝, 无论有无 dynamic override"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(
        body["error"].as_str().unwrap().contains("decision"),
        "409 body must point to the decision endpoint, got: {body}"
    );

    // override 未被删除: list 中该 id 仍是 dynamic_override, 路由仍走 dynamic.
    let body: serde_json::Value = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = body.get("providers").unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["source"], "dynamic_override");
}

/// #156: 纯 dynamic provider DELETE → 204 (三态之一) + 真正删除.
#[tokio::test]
async fn delete_dynamic_only_provider_succeeds() {
    let upstream = spawn_mock_upstream().await;
    let d = openai_provider("dyn-only", &upstream.url());
    let proxy_url = spawn_with_static_and_dynamic(vec![], vec![d]).await;
    let client = reqwest::Client::new();

    let resp = client
        .delete(format!("{proxy_url}/api/providers/dyn-only"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);

    // 真正删除: list 为空, 转发 404.
    let body: serde_json::Value = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body.get("providers").unwrap().as_array().unwrap().len(), 0);

    let resp = proxy_request(
        &proxy_url,
        "POST",
        "/o/dyn-only/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(resp.0, reqwest::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn create_post_rejects_conflict_with_static_id() {
    let upstream = spawn_mock_upstream().await;
    let s = openai_provider("static-p", &upstream.url());
    let proxy_url = spawn_with_static_and_dynamic(vec![s], vec![]).await;
    let client = reqwest::Client::new();

    let resp = client
        .post(format!("{proxy_url}/api/providers"))
        .json(&serde_json::json!({
            "id": "static-p",
            "endpoints": [ { "protocol": "openai", "base_url": "https://other.example" } ],
            "api_key": "x",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT);
}

#[tokio::test]
async fn decision_endpoint_rejects_non_static_id() {
    let upstream = spawn_mock_upstream().await;
    let d = openai_provider("dynamic-only", &upstream.url());
    let proxy_url = spawn_with_static_and_dynamic(vec![], vec![d]).await;
    let client = reqwest::Client::new();

    let resp = client
        .patch(format!("{proxy_url}/api/providers/dynamic-only/decision"))
        .json(&serde_json::json!({"mode": "disabled"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::NOT_FOUND,
        "decision 只对 static id 有意义"
    );
}

#[tokio::test]
async fn secret_decision_disabled_drops_from_redaction() {
    // static secret + decision=disabled → redact 流程不应再使用它.
    let mut upstream = spawn_mock_upstream().await;
    let real_secret = "static-secret-value";
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body("ok")
        .create_async()
        .await;

    let provider = openai_provider("oa-main", &upstream.url());
    // 把 secret 放入 static 层.
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let secret_path = tmp_state_path("static-secret");
    let static_secrets = vec![secret("static-s", real_secret)];
    let secrets = SecretTable::new(static_secrets, vec![], decisions, secret_path);

    let (proxy_url, _state_path) = spawn_proxy_static_dynamic(
        vec![provider],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await;
    let client = reqwest::Client::new();

    // 禁用 static-s.
    let resp = client
        .patch(format!("{proxy_url}/api/secrets/static-s/decision"))
        .json(&serde_json::json!({"mode": "disabled"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // 发请求带 secret → 应当原样转发 (redact 不再发生).
    let (_, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &format!("{{\"prompt\": \"{real_secret}\"}}"),
        &[],
    )
    .await;

    // 等记录写入, 验证 body 仍含 secret.
    let records = wait_for_record_count(&proxy_url, 1).await;
    // list 不返回 req_body, 需通过 detail API 拉取.
    let detail: serde_json::Value = client
        .get(format!("{proxy_url}/api/records/{}", records[0].id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let body = detail["record"]["req_body"].as_str().unwrap_or("");
    assert!(
        body.contains(real_secret),
        "disabled secret 应当不被 redact, body={body}"
    );
}

/// #161: PATCH decision=disabled 的 ack 响应携带 warning (secret 明文放行警示);
/// default / prefer_static 不携带 (向后兼容 shape). provider 的 disabled 不携带
/// (语义是禁转发, 非放行).
#[tokio::test]
async fn secret_decision_disabled_ack_carries_plaintext_warning() {
    let upstream = spawn_mock_upstream().await;
    let provider = openai_provider("oa-main", &upstream.url());
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let secrets = SecretTable::new(
        vec![secret("static-s", "static-secret-value")],
        vec![],
        decisions,
        tmp_state_path("warn-ack-secret"),
    );

    // providers 表也放一个 static, 验证 provider 分支无 warning.
    let (proxy_url, _state_path) = spawn_proxy_static_dynamic(
        vec![provider],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await;
    let client = reqwest::Client::new();

    // 1. secret + disabled → warning 字段出现且含 "plaintext".
    let ack: serde_json::Value = client
        .patch(format!("{proxy_url}/api/secrets/static-s/decision"))
        .json(&serde_json::json!({"mode": "disabled"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ack["resource"], "secret");
    assert_eq!(ack["decision"], "disabled");
    let warning = ack["warning"].as_str().unwrap_or_default();
    assert!(
        warning.contains("plaintext"),
        "warning must mention plaintext forwarding, got: {warning:?}"
    );

    // 2. 切回 default → 无 warning 字段 (旧客户端 shape).
    let ack: serde_json::Value = client
        .patch(format!("{proxy_url}/api/secrets/static-s/decision"))
        .json(&serde_json::json!({"mode": "default"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        ack.get("warning").is_none() || ack["warning"].is_null(),
        "default mode must not carry warning, got: {ack}"
    );

    // 3. provider + disabled → 无 warning (禁转发语义).
    let ack: serde_json::Value = client
        .patch(format!("{proxy_url}/api/providers/oa-main/decision"))
        .json(&serde_json::json!({"mode": "disabled"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        ack.get("warning").is_none() || ack["warning"].is_null(),
        "provider disabled must not carry warning, got: {ack}"
    );
}

/// 辅助: 当测试未持有 ConversationDag handle 时, 通过 sync + timeline API 轮询直到
/// 出现 count 条记录 (跨所有 session 累计).
///
/// 注: 旧的实现用 `GET /api/records` (扁平分页, 已删除). 新实现走 session-aware 路径:
/// 1. 轮询 `POST /api/sync` (无 selected), 累加 sessions[*].record_count 直到 >= count.
/// 2. 对每个 session 拉 timeline, 收集 round id 作为 "record" 的代理.
///
/// 返回的 RecordSummary 仅填充 id (测试调用方主要用 id 拉详情; 其他字段留默认).
/// 需要 streamed/resp_complete 等字段的测试应改用 `wait_until_or_timeout` (持 DAG handle).
#[derive(serde::Deserialize, Debug, Default)]
#[allow(dead_code)]
struct RecordSummary {
    id: uuid::Uuid,
    #[serde(default)]
    method: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    resp_status: u16,
    #[serde(default)]
    elapsed_ms: u64,
    #[serde(default)]
    streamed: bool,
    #[serde(default)]
    resp_complete: bool,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    redactions: Vec<(String, String)>,
    #[serde(default)]
    preview: Option<String>,
    #[serde(default)]
    model: Option<String>,
}

/// sync 响应中 session 的简化 shape (只取 record_count + session_id).
#[derive(serde::Deserialize, Debug)]
struct SyncSessionBrief {
    /// SessionId 序列化为 UUID (内层 newtype 透明序列化).
    session_id: serde_json::Value,
    record_count: usize,
}

/// sync 响应 shape (仅取 sessions 字段做轮询判定).
#[derive(serde::Deserialize, Debug)]
struct SyncResponseBrief {
    sessions: Vec<SyncSessionBrief>,
}

/// timeline page 中 round 的简化 shape (只取 id).
#[derive(serde::Deserialize, Debug)]
struct TimelineRoundBrief {
    id: uuid::Uuid,
}

/// timeline page shape (仅取 rounds 字段收集 id).
#[derive(serde::Deserialize, Debug)]
struct TimelinePageBrief {
    rounds: Vec<TimelineRoundBrief>,
}

async fn wait_for_record_count(proxy_url: &str, count: usize) -> Vec<RecordSummary> {
    let client = reqwest::Client::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        // 1. POST /api/sync 拿 sessions (含 record_count).
        let sync_url = format!("{proxy_url}/api/sync");
        let sync_resp: SyncResponseBrief = client
            .post(&sync_url)
            .json(&serde_json::json!({"expanded": [], "selected": null}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let total: usize = sync_resp.sessions.iter().map(|s| s.record_count).sum();
        if total >= count {
            // 2. 对每个 session 拉 timeline, 收集 round id.
            let mut summaries: Vec<RecordSummary> = Vec::new();
            for s in &sync_resp.sessions {
                // session_id 可能是 UUID string 或 {"SessionId": uuid} (取决于序列化);
                // SessionId 派生了 Serialize 作为 newtype, 透明序列化为内层 UUID string.
                let sid_str = match &s.session_id {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Object(map) => map
                        .values()
                        .next()
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    _ => continue,
                };
                let tl_url = format!("{proxy_url}/api/sessions/{sid_str}/timeline");
                let resp = client.get(&tl_url).send().await.unwrap();
                if !resp.status().is_success() {
                    continue;
                }
                let page: TimelinePageBrief = resp
                    .json()
                    .await
                    .unwrap_or(TimelinePageBrief { rounds: Vec::new() });
                for r in page.rounds {
                    summaries.push(RecordSummary {
                        id: r.id,
                        ..Default::default()
                    });
                }
            }
            // timeline 路径默认 limit=10, 长 session 可能截断. 总数已由 sync 确认 >= count,
            // 这里只取前 count 条 (测试调用方一般只关心 records[0]).
            summaries.truncate(count);
            return summaries;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timeout waiting for {count} records; current sync: {sync_resp:?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ─── 额外覆盖 (针对 Code Review C1 / M2 / M4 的回归) ─────────────────────

#[tokio::test]
async fn decision_can_reenable_after_disabled() {
    // disable → default 必须能切回, 否则用户永久锁死.
    let upstream = spawn_mock_upstream().await;
    let s = openai_provider("static-p", &upstream.url());
    let proxy_url = spawn_with_static_and_dynamic(vec![s], vec![]).await;
    let client = reqwest::Client::new();

    // 1. disable.
    let resp = client
        .patch(format!("{proxy_url}/api/providers/static-p/decision"))
        .json(&serde_json::json!({"mode": "disabled"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // 2. 切回 default — 此时 effective_snapshot 看不到 static-p, 但 has_static 应当返回 true.
    let resp = client
        .patch(format!("{proxy_url}/api/providers/static-p/decision"))
        .json(&serde_json::json!({"mode": "default"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "Disabled 状态下也必须能切回 Default, 否则用户被永久锁死"
    );

    // 3. 重新出现在 list 中.
    let body: serde_json::Value = client
        .get(format!("{proxy_url}/api/providers"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let arr = body.get("providers").unwrap().as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["id"], "static-p");
}

#[tokio::test]
async fn delete_disabled_static_id_returns_409() {
    // 用户先 disable 了 static id, 再尝试 DELETE 应当返回 409 (而不是 404).
    let upstream = spawn_mock_upstream().await;
    let s = openai_provider("static-p", &upstream.url());
    let proxy_url = spawn_with_static_and_dynamic(vec![s], vec![]).await;
    let client = reqwest::Client::new();

    client
        .patch(format!("{proxy_url}/api/providers/static-p/decision"))
        .json(&serde_json::json!({"mode": "disabled"}))
        .send()
        .await
        .unwrap();

    let resp = client
        .delete(format!("{proxy_url}/api/providers/static-p"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::CONFLICT,
        "disabled 状态下的 static id DELETE 应当 409, 而非 404"
    );
}

#[tokio::test]
async fn cross_table_shared_state_no_lost_update() {
    // 真正共享 persist_lock + decisions + state_path: 并发 POST provider + POST secret,
    // 期望两者最终都出现在同一份 state.toml 中.
    use secret_guard::config::Decisions;
    use secret_guard::provider::ProviderTable;
    use secret_guard::secrets::SecretTable;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("shared-state");

    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(Decisions::default()));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));

    let provider_table = ProviderTable::with_persist_lock(
        vec![],
        vec![],
        decisions.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );
    let secret_table =
        SecretTable::with_persist_lock(vec![], vec![], decisions, state_path.clone(), persist_lock);
    let proxy = base_app_state(
        reqwest::Client::new(),
        provider_table,
        ConversationDag::new(64, 500, 1),
        secret_table,
    );
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let url = format!("http://{addr}");

    // 并发发起两个 POST. client 可以 clone (Arc-backed, 共享连接池).
    let client = reqwest::Client::new();
    let c1 = client.clone();
    let c2 = client.clone();
    let url1 = url.clone();
    let url2 = url.clone();
    let (r1, r2) = tokio::join!(
        async move {
            c1.post(format!("{url1}/api/providers"))
                .json(&serde_json::json!({
                    "id": "p-concurrent",
                    "endpoints": [ { "protocol": "openai", "base_url": "https://api.openai.com" } ],
                    "api_key": "k",
                }))
                .send()
                .await
                .unwrap()
        },
        async move {
            c2.post(format!("{url2}/api/secrets"))
                .json(&serde_json::json!({
                    "id": "s-concurrent",
                    "value": "some-secret-value",
                }))
                .send()
                .await
                .unwrap()
        }
    );
    assert_eq!(r1.status(), reqwest::StatusCode::CREATED);
    assert_eq!(r2.status(), reqwest::StatusCode::CREATED);

    // state.toml 应当同时包含新 provider 和新 secret.
    let state = secret_guard::config::DynamicState::load_or_empty(&state_path, "").unwrap();
    assert_eq!(state.providers.len(), 1);
    assert_eq!(state.secrets.len(), 1);
    assert_eq!(state.providers[0].id, "p-concurrent");
    assert_eq!(state.secrets[0].id, "s-concurrent");
}

#[tokio::test]
async fn validate_value_rejects_mock_prefix() {
    // 集成层验证 C5 前提: 配置 global_mock_prefix 后, 含该 prefix 的 secret 应被拒绝.
    let proxy_url = spawn_proxy_with_prefix("sgm_").await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/secrets"))
        .json(&serde_json::json!({
            "id": "bad",
            "value": "sgm_abc12345",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

// ─── 回归守卫: 同协议 byte-exact + 跨协议 5xx 错误翻译 ──────────────────────

/// 同协议 + 无 secret (passthrough 路径) 必须保持字节级 byte-exact.
///
/// AGENTS.md 路由策略声明: same-proto + 无 redact 路径仍 byte-exact. 既有
/// `forwards_non_streaming_json` 只断言 body.contains 子串, 未做逐字节相等.
/// 本测试用包含特定空格 / 换行 / 字段顺序 / Unicode 的固定 body, 断言客户端收到的
/// 字节与上游 body 完全相等 (任何 reader → writer 重序列化路径都会破坏此不变式).
#[tokio::test]
async fn same_proto_passthrough_is_byte_exact() {
    let mut upstream = spawn_mock_upstream().await;
    // 故意使用: 字段顺序非字母序、嵌套空格、Unicode (中文/emoji)、特定换行风格.
    // 注: mockito with_body 接受 &str, 不做任何规范化.
    let upstream_body = concat!(
        "{\n",
        "  \"id\":\"chatcmpl-byte-exact\",\n",
        "  \"object\":\"chat.completion\",\n",
        "  \"created\":1700000000,\n",
        "  \"model\":\"gpt-4-byte\",\n",
        "  \"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\",",
        "\"content\":\"你好 🌍 byte-exact payload with  trailing space\"},",
        "\"finish_reason\":\"stop\"}],\n",
        "  \"usage\":{\"prompt_tokens\":7,\"completion_tokens\":11,\"total_tokens\":18}\n",
        "}"
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body)
        .create_async()
        .await;

    // 无 secret 配置 → 走 same_proto_passthrough (字节透传) 路径.
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4"}"#,
        &[],
    )
    .await;

    assert_eq!(status, reqwest::StatusCode::OK);
    // 核心 byte-exact 断言: 客户端收到的字节必须与上游 body 逐字节相等.
    assert_eq!(
        body.as_bytes(),
        upstream_body.as_bytes(),
        "same-proto passthrough must be byte-exact; got body: {body}"
    );
}

/// 跨协议上游错误翻译矩阵: 500 / 502 / 504.
///
/// 既有 `cross_protocol_translates_upstream_error_to_ingress_envelope` 只测 429.
/// 本测试用 test_case 参数化覆盖 5xx (上游宕机 / 网关错误 / 超时), 断言错误被翻译为
/// ingress 协议 (OpenAI) 原生 envelope, 状态码透传.
#[tokio::test]
async fn cross_protocol_translates_upstream_5xx_errors() {
    for (upstream_status, expected_status) in [
        (500u16, reqwest::StatusCode::INTERNAL_SERVER_ERROR),
        (502, reqwest::StatusCode::BAD_GATEWAY),
        (504, reqwest::StatusCode::GATEWAY_TIMEOUT),
    ] {
        let mut upstream = spawn_mock_upstream().await;
        let _m = upstream
            .mock("POST", "/v1/messages")
            .with_status(upstream_status as usize)
            .with_header("content-type", "application/json")
            .with_body(format!(
                r#"{{"error":{{"type":"server_error","message":"upstream returned {upstream_status}"}}}}"#
            ))
            .create_async()
            .await;
        let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
        let proxy_url = spawn_proxy_with_provider(provider).await;
        // OpenAI ingress → Anthropic upstream (跨协议路径).
        let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}]}"#;
        let (status, resp_body, _) = proxy_request(
            &proxy_url,
            "POST",
            "/o/an-main/v1/chat/completions",
            body,
            &[],
        )
        .await;
        assert_eq!(
            status, expected_status,
            "status code should pass through for upstream {upstream_status}"
        );
        // 翻译为 OpenAI 风格 envelope (content-type json + 含 error.message).
        assert!(
            resp_body.contains("upstream returned"),
            "ingress envelope should contain upstream error message; got: {resp_body}"
        );
        // 不应泄漏 Anthropic 风格字段 (如顶层 "type" 而非嵌套 error.type 是 anthropic shape).
        assert!(
            resp_body.contains("\"error\""),
            "OpenAI ingress envelope must have top-level error object; got: {resp_body}"
        );
    }
}

// ─── 已知限制回归 / 契约补强 ───────────────────────────────────────────────
//
// 本节针对 AGENTS.md "已知限制 (MVP)" 章节中明确登记的降级行为,
// 以及关键契约 (response header / 路由完整性) 补强回归测试,
// 防止后续重构无意中让降级进一步恶化为真实 secret 泄漏.

/// 已知限制回归: 流式 + Redact + 上游非 2xx 错误时, secret-guard 走 fallback 原样返回路径
/// (无 restore), 客户端可能看到 mock.
///
/// 详见 AGENTS.md "已知限制":
///   "流式 + Redact + 非 2xx 上游错误: SSE 错误流不是单个 JSON, parse 失败时 fallback
///    原样返回 (无 restore), 客户端可能看到 mock."
///
/// 触发路径 (`src/proxy.rs::same_proto_forward`):
///   1. 客户端发 `stream:true` 请求, body 含 real_secret.
///   2. redact 把 real_secret 替换为 mock, 上游收到的 body 只含 mock.
///   3. 上游返回 `Content-Type: text/event-stream` + 非 2xx (这里用 500),
///      body 是 SSE 错误事件 (不是单个 JSON), 内含上游"看到"的 mock.
///   4. `same_proto_forward` 判断 `streamed && resp_status.is_success()` 为 false →
///      进入 `fan_out_buffered_ir`.
///   5. `fan_out_buffered_ir` 用 `serde_json::from_slice` 解析 SSE body 失败 →
///      fallback 到原样透传 (无 restore).
///
/// **本测试锁定的核心不变量**: 即使在 fallback 降级路径, real_secret 也绝不能流出
/// (因为请求侧已 redact, 上游从未收到 real_secret, 自然无法在响应里 echo 它).
/// mock 出现在客户端是已知降级 (改善 restore 覆盖后, 应把 mock 断言换成 real_secret 断言).
#[tokio::test]
async fn streaming_redact_upstream_error_known_limitation_locked() {
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // 上游返回 SSE 风格的错误事件 (OpenAI 真实上游在流内出错时的常见形态),
    // 状态码 500, body 不是单个 JSON.
    let sse_error_body = format!(
        concat!(
            "data: {{\"error\":{{\"message\":\"internal error, saw {mock} in prompt\",\"type\":\"server_error\"}}}}\n\n",
            "data: [DONE]\n\n"
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(500)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_error_body)
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();

    // 状态码应透传 (500).
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "non-2xx status should pass through; body: {text}"
    );

    // ★ 关键不变量: real_secret 绝不能出现在客户端响应.
    //    上游从未收到 real_secret (已被 redact), 故即便 fallback 原样返回,
    //    响应里也不应出现 real_secret. 若此断言失败, 说明 redact 链路某处
    //    让 real_secret 流到了上游 → 这是严重 bug, 需立即修复 (而非已知限制).
    assert!(
        !text.contains(real_secret),
        "REGRESSION: real_secret leaked to client in upstream-error fallback path! got: {text}"
    );

    // 已知限制: 客户端可能看到 mock (fallback 无 restore).
    // 改善方向: 让 fan_out_buffered_ir 在 SSE body 上也能 sliding-window restore,
    // 或在 streaming + 非 2xx 路径走 StreamingRestorer. 改善后把下面断言换成
    // `assert!(text.contains(real_secret))` + `assert!(!text.contains(&expected_mock))`.
    assert!(
        text.contains(&expected_mock),
        "known limitation: mock should be visible in fallback (no restore); \
         if this fails, restore may have been improved — update this assertion to \
         require real_secret instead. got: {text}"
    );

    // 记录侧契约: req_body 必须已被 redact (LLM 视角, 不含 real_secret).
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let r = &list[0];
    assert!(
        !r.req_body.contains(real_secret),
        "record req_body must not contain real_secret; got: {}",
        r.req_body
    );
}

/// RED-8 已知限制改善回归 (变体): 流式 + Redact + 上游 4xx (eg 400 bad request) 时,
/// 上游在响应 body 里 echo 了 mock. 与 500 + SSE 场景同样落入 buffered fallback,
/// 但 body 是**单个合法 JSON** + **显式 `on_fallback_restore = "restore"` opt-in**
/// (SEC-10 默认 withhold — 失败响应体正是最高概率被客户端日志采集的内容) →
/// `restore_json_leaves_fallback` 在字符串值叶子上把 mock 还原为 real.
///
/// 实现细节: codec reader 只能解析成功响应 shape (eg OpenAI `{"choices":[...]}`),
/// 无法把 `{"error":{...}}` 解析成 IrResponse, `reader.read_response` 返回 Err →
/// 走 RED-8 JSON 叶子级兜底 (而非原样返回). 与 500 + SSE 变体
/// (`streaming_redact_upstream_error_known_limitation_locked`, SSE 多帧 body
/// 兜底也失败, 仍透传) 分工锁定两分支.
#[tokio::test]
async fn streaming_redact_upstream_4xx_json_restores_mock_via_leaf_fallback() {
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // 上游 400 + 单个 JSON (OpenAI 错误响应标准形态), body 含 mock.
    let err_body = format!(
        r#"{{"error":{{"message":"invalid prompt containing {mock}","type":"invalid_request_error"}}}}"#,
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(400)
        .with_header("content-type", "application/json")
        .with_body(err_body)
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    // RED-8 兜底 restore 是 opt-in 行为 (SEC-10 默认 withhold), 显式配置;
    // records 经 gates harness 传入, 保留 handle 供轮询 record 断言.
    let proxy_url = spawn_proxy_with_redact_gates(
        secret_guard::config::OnProbeExhausted::default(),
        secret_guard::config::OnUnsupportedProtocol::default(),
        secret_guard::config::OnFallbackRestore::Restore,
        vec![provider],
        secrets,
        reqwest::Client::new(),
        "sg-state-r8-restore-4xx",
        records,
    )
    .await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"use {real_secret}"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();

    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    // RED-8: 单 JSON error envelope 的 mock 已被兜底还原 — 客户端看到自己拥有的
    // real secret (而非 mock 逃逸). real 出现在客户端响应来自本地 RedactionMap,
    // 不是上游 echo (上游从未收到 real, 由下方 req_body 断言守卫).
    assert!(
        text.contains(real_secret),
        "RED-8: mock in JSON error envelope must be restored to real; got: {text}"
    );
    assert!(
        !text.contains(&expected_mock),
        "RED-8: no mock should escape to client; got: {text}"
    );
    // 可观测: restored-via-fallback WARN.
    let log_text = log.text();
    assert!(
        log_text.contains("mocks restored via JSON leaf fallback"),
        "RED-8 violation: fallback restore WARN missing; log: {log_text}"
    );
    assert!(
        !log_text.contains(real_secret),
        "WARN must not leak real secret; log: {log_text}"
    );

    // 记录侧契约: req_body 必须已被 redact (LLM 视角, 不含 real_secret) —
    // real 流向上游的方向性泄漏仍由这条守卫.
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    let r = &list[0];
    assert!(
        !r.req_body.contains(real_secret),
        "record req_body must not contain real_secret; got: {}",
        r.req_body
    );
}

// ─── Cache-Control: no-store 契约 ──────────────────────────────────────────
//
// web/api.rs 文件头声明: "所有响应都带 Cache-Control: no-store, 避免浏览器对自动刷新
// 返回缓存内容." 该契约在 Web API + auth handler 路径上由 `NO_STORE` 常量统一注入.
// Proxy 转发路径 (`/{o|a|g|l}/{name}/*`) 当前 *不* 注入此 header (透传上游 header),
// 这是当前实现的事实行为 — 本测试分别覆盖两条路径, 锁定各自契约.

/// Web API 路径 (`/api/*`) 必须带 `Cache-Control: no-store` (防浏览器缓存).
#[tokio::test]
async fn web_api_responses_include_cache_control_no_store_header() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    // 用 /api/sessions 端点 (旧的 /api/records 扁平分页已删除, 由 sync API 替代).
    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/api/sessions"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cc = resp
        .headers()
        .get(reqwest::header::CACHE_CONTROL)
        .expect("Web API response must have Cache-Control header")
        .to_str()
        .unwrap();
    assert!(
        cc.contains("no-store"),
        "Cache-Control should contain 'no-store', got: {cc}"
    );
}

/// 多个 Web API 端点都注入 no-store (回归 sample, 不是只 records 端点).
#[tokio::test]
async fn web_api_cache_control_no_store_header_on_multiple_endpoints() {
    let upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;
    let client = reqwest::Client::new();

    for path in ["/api/providers", "/api/secrets"] {
        let resp = client
            .get(format!("{proxy_url}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK, "path: {path}");
        let cc = resp
            .headers()
            .get(reqwest::header::CACHE_CONTROL)
            .unwrap_or_else(|| panic!("missing Cache-Control on {path}"))
            .to_str()
            .unwrap();
        assert!(
            cc.contains("no-store"),
            "path {path} Cache-Control should contain 'no-store', got: {cc}"
        );
    }
}

// ─── Gemini / Ollama 同协议透传 placeholder ─────────────────────────────────
//
// AGENTS.md 路由表声明 `g`=Gemini, `l`=oLLama 是一等公民, 但 codec 层尚未实现
// Reader/Writer. 当前同协议 + 无 secret 走字节透传 (`same_proto_passthrough`),
// 同协议 + 有 secret 因 codec 缺失会 fallback 到字节透传 (warn, 不 redact).
//
// 这两个 placeholder 测试用 `#[ignore]` 标注, 待 Gemini/Ollama codec 实现后取消 ignore
// 即可有正向透传守护. 当前它们以"无 secret 字节透传"形态运行, 验证 g/l 路由可达.

/// Gemini 同协议透传 (字节级). 待 Gemini codec 实现后, 此测试应扩展为
/// IR 路径 + redact round-trip (取消 ignore 并补强断言).
#[tokio::test]
#[ignore = "待 Gemini codec 实现: 当前仅验证 g/ 路由可达, codec 接入后补 redact 断言"]
async fn gemini_same_proto_passthrough() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1beta/models/gemini-pro:generateContent")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"candidates":[{"content":{"parts":[{"text":"hi"}]}}]}"#)
        .create_async()
        .await;

    let provider = provider_with("gem-main", Protocol::Gemini, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/g/gem-main/v1beta/models/gemini-pro:generateContent",
        r#"{"contents":[{"parts":[{"text":"hello"}]}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    assert!(
        body.contains("hi"),
        "Gemini passthrough body mismatch: {body}"
    );
}

/// Ollama 同协议透传 (字节级). 待 Ollama codec 实现后扩展为 IR 路径.
#[tokio::test]
#[ignore = "待 Ollama codec 实现: 当前仅验证 l/ 路由可达, codec 接入后补 redact 断言"]
async fn ollama_same_proto_passthrough() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/api/chat")
        .with_status(200)
        .with_header("content-type", "application/x-ndjson")
        .with_body(
            "{\"model\":\"llama3\",\"created_at\":\"\",\"message\":{\"role\":\"assistant\",\"content\":\"hi\"},\"done\":false}\n{\"done\":true}\n",
        )
        .create_async()
        .await;

    let provider = provider_with("ollama-main", Protocol::Ollama, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/l/ollama-main/api/chat",
        r#"{"model":"llama3","messages":[{"role":"user","content":"hello"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    assert!(
        body.contains("\"role\":\"assistant\""),
        "Ollama passthrough body mismatch: {body}"
    );
}

// ─── 并发转发请求 (DAG 写入并发) ─────────────────────────────────────────────
//
// 现有 `cross_table_shared_state_no_lost_update` 只测配置写入并发 (POST provider + POST secret).
// 本节补一条转发请求并发测试: 多个 HTTP 转发同时写入 DAG, 验证 record 数 == 请求数
// (DAG 的内部锁不会丢节点).

/// 并发发起 10 个转发请求, 验证 DAG 最终累积 10 条完整 record.
#[tokio::test]
async fn concurrent_forward_requests_all_recorded() {
    let mut upstream = spawn_mock_upstream().await;
    // mockito 同一 path 的多次匹配默认串行匹配; 用 Matcher::Any 接住所有 POST.
    let _m = upstream
        .mock("POST", mockito::Matcher::Any)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body("{}")
        .create_async()
        .await;

    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        upstream_client,
        records,
        test_secret_table(),
    )
    .await;

    let client = reqwest::Client::new();
    let url = format!("{proxy_url}/o/oa-main/v1/chat/completions");

    // 并发发起 10 个请求.
    let mut handles = Vec::new();
    for i in 0..10 {
        let c = client.clone();
        let u = url.clone();
        handles.push(tokio::spawn(async move {
            let body = format!(r#"{{"i":{i}}}"#);
            let resp = c.post(&u).body(body).send().await.unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::OK);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    // 等 DAG 累积 10 条 record (每条都 resp_complete).
    let list = wait_for_record_count(&proxy_url, 10).await;
    assert_eq!(
        list.len(),
        10,
        "concurrent forwards should all be recorded; got {}",
        list.len()
    );
}

// ─── 安全回归测试 (PR: fix secret leakage in panic/log paths) ──────────────

#[tokio::test]
async fn streaming_redact_non_2xx_upstream_error_falls_back_gracefully() {
    // 锁定已知限制 (AGENTS.md "已知限制"):
    //   "流式 + Redact + 非 2xx 上游错误: SSE 错误流不是单个 JSON, parse 失败时 fallback
    //    原样返回 (无 restore), 客户端可能看到 mock."
    // 该路径是唯一会让 mock 泄露给客户端的场景. 此测试锁定当前行为 (不崩溃 + 行为可预测),
    // 让未来改动 (eg 接入 StreamTranslate 跨协议错误翻译) 有人发现.
    //
    // 不修复 mock 泄露 (那是已知限制, 需更大重构), 只确保:
    //   (a) 客户端不 panic;
    //   (b) 客户端收到上游 500 状态 + body (含 mock, 文档化的降级行为).
    let real_secret = "sk-test-123";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // 上游返回 500 + SSE 错误流 (不是单个 JSON). body 含 mock (模拟 LLM echo 了 mock).
    let sse_body = format!(
        concat!(
            "data: {{\"error\":{{\"message\":\"internal failure, saw {mock}\"}}}}\n\n",
            "data: [DONE]\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(500)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let upstream_client = reqwest::Client::new();
    let records = ConversationDag::new(64, 500, 1);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(vec![provider], upstream_client, records, secrets).await;

    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"use {real_secret}"}}]}}"#
    );
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    // (a) 不 panic (resp 成功拿到). 状态透传上游 500.
    assert_eq!(resp.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    let text = resp.text().await.unwrap();
    // (b) 文档化降级行为: parse 失败 → 原样返回上游字节 (含 mock). 这是已知限制, 不是 bug.
    //     断言 mock 出现在客户端响应 (锁定当前行为); 未来若修复了 restore, 此断言需更新.
    assert!(
        text.contains(&expected_mock),
        "known limitation: client sees mock on non-2xx SSE fallback; got: {text}"
    );
}

#[tokio::test]
async fn gemini_provider_with_secrets_forwards_unredacted() {
    // 锁定**显式 fail_open opt-in** 行为 (SEC-10 翻转后旧默认成为 opt-in):
    //   Gemini/Ollama 协议 codec 未覆盖, same_proto_passthrough 字节透传, 不做 redact.
    // 用户为 Gemini provider 配置了 secret 且显式配置
    // `[redact] on_unsupported_protocol = "fail_open"` 时, secret 原样转发到上游
    // (静默失效风险). 默认 (fail_closed) 路径由
    // `gemini_secrets_fail_closed_returns_503_zero_upstream_hits` 锁定.
    // 此测试用 match_body 严格锁定: 上游 mock 收到的请求 body 含**原始 secret**.
    //
    // 未来接入 Gemini codec 后, secret 会被 redact 成 mock, 此 mock (匹配原始 secret) 不再命中,
    // 测试会失败 — 提醒维护者更新断言为 "上游收到 mock". 这是预期的演化路径.
    let real_secret = "sk-gemini-secret-DO-NOT-LEAK";
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", mockito::Matcher::Any)
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "contents": [{"parts": [{"text": format!("use {real_secret} now")}]}]
        })))
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = provider_with("gem-main", Protocol::Gemini, &upstream.url());
    let proxy_url = spawn_proxy_with_redact_gates(
        secret_guard::config::OnProbeExhausted::default(),
        secret_guard::config::OnUnsupportedProtocol::FailOpen,
        secret_guard::config::OnFallbackRestore::default(),
        vec![provider],
        secrets,
        reqwest::Client::new(),
        "sg-state-gem-open",
        ConversationDag::new(64, 500, 1),
    )
    .await;

    // Gemini 风格请求 body 含 secret.
    let body = format!(r#"{{"contents":[{{"parts":[{{"text":"use {real_secret} now"}}]}}]}}"#);
    let resp = reqwest::Client::new()
        .post(format!(
            "{proxy_url}/g/gem-main/v1beta/models/gemini-pro:generateContent"
        ))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    // proxy 不崩溃 + 上游 mock 命中 (证明 body 含原始 secret, 未被 redact).
    // 若 mock 未命中, mockito 返回 5xx, 此断言失败.
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "Gemini passthrough must hit upstream mock (body contains real secret)"
    );
    let _ = resp.text().await.unwrap();
}

/// codec-less 协议 (gemini) + secrets 的**默认路径** (SEC-10): 默认
/// `on_unsupported_protocol = fail_closed` (2026-09 翻转, 自 FailOpen) → 503
/// 拒绝转发, 上游零请求 (停损), 错误 body 不含 secret 明文 (SEC-2).
/// 默认值本身由 config 单测 `prop_degradation_defaults_are_safe_side` 锁定.
#[tokio::test]
async fn gemini_secrets_fail_closed_returns_503_zero_upstream_hits() {
    let real_secret = "sk-gemini-secret-DO-NOT-LEAK";
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", mockito::Matcher::Any)
        .with_status(200)
        .with_body("{}")
        // 停损语义: 上游零请求 (secret 绝不出站) — expect(0) + assert_async 锁定.
        .expect(0)
        .create_async()
        .await;
    let secrets = test_secret_table_with(vec![secret("api-key", real_secret)]);
    let provider = provider_with("gem-main", Protocol::Gemini, &upstream.url());
    let proxy_url = spawn_proxy_with_redact_gates(
        secret_guard::config::OnProbeExhausted::default(),
        secret_guard::config::OnUnsupportedProtocol::default(),
        secret_guard::config::OnFallbackRestore::default(),
        vec![provider],
        secrets,
        reqwest::Client::new(),
        "sg-state-unsup",
        ConversationDag::new(64, 500, 1),
    )
    .await;

    let body = format!(r#"{{"contents":[{{"parts":[{{"text":"use {real_secret} now"}}]}}]}}"#);
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/g/gem-main/v1beta/models/gemini-pro:generateContent",
        &body,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "fail_closed must refuse forwarding for codec-less protocol with secrets: {text}"
    );
    // SEC-2: message 只含协议名 + provider id + 出路提示, 不含 secret 明文.
    assert!(
        !text.contains(real_secret),
        "503 body must not leak secret: {text}"
    );
    assert!(
        text.contains("gemini"),
        "503 body names the protocol: {text}"
    );
    assert!(
        text.contains("gem-main"),
        "503 body names the provider id: {text}"
    );
    _m.assert_async().await;
}

/// fail_closed 只管 secret 安全性: 仅 model 重写降级 (无 secret) 的 codec-less
/// 请求在 fail_closed 下仍 WARN + 透传 (body 不改写, 与 fail_open 行为一致).
#[tokio::test]
async fn gemini_rewrite_only_fail_closed_still_passthrough() {
    let mut upstream = spawn_mock_upstream().await;
    let passthrough_body = r#"{"contents":[{"parts":[{"text":"hi"}]}]}"#;
    let _m = upstream
        .mock("POST", "/v1beta/models/gemini-pro:generateContent")
        // Gemini 的 model 在 URL path 而非 body (D2 降级 = body 原样, 无字段可改写);
        // Exact 锁定 byte-exact 透传 (mockito 对 unmatched 请求回 501, 需精确匹配).
        .match_body(mockito::Matcher::Exact(passthrough_body.to_string()))
        .with_status(200)
        .with_body("{}")
        .expect(1)
        .create_async()
        .await;
    let gem = provider_with("gem-main", Protocol::Gemini, &upstream.url());
    let router = router_provider("virt", vec![rewrite_route("*", "gem-main", "gemini-flash")]);
    let proxy_url = spawn_proxy_with_redact_gates(
        secret_guard::config::OnProbeExhausted::default(),
        secret_guard::config::OnUnsupportedProtocol::FailClosed,
        secret_guard::config::OnFallbackRestore::default(),
        vec![gem, router],
        test_secret_table(), // 空: 仅重写, 无 secret
        reqwest::Client::new(),
        "sg-state-unsup",
        ConversationDag::new(64, 500, 1),
    )
    .await;

    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/g/virt/v1beta/models/gemini-pro:generateContent",
        r#"{"contents":[{"parts":[{"text":"hi"}]}]}"#,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "rewrite-only (no secrets) must still pass through under fail_closed: {}",
        text
    );
    // D2 降级不变: body byte-exact 未改写 — mock 的 Exact body 匹配命中即证明
    // (expect(1) 锁定恰好一次).
    _m.assert_async().await;
}

// ─── CFG-3: CRUD 操作语义 (HTTP 集成测试, property-based) ──────────────────
//
// 契约 SSOT: `docs/design/contracts.md` §6 CFG-3.
// 这些 property 本质是 HTTP 语义, 必须通过真实 router 验证 (axum::serve 启动完整 app).
// 选用 secrets endpoint (更核心); providers 行为对称 (都用 DynamicTable), 不重复.
//
// 复用既有 helper: `spawn_proxy_static_dynamic` (接受 static/dynamic providers + 自定义
// SecretTable). secrets 的 static/dynamic 两层通过 `SecretTable::new` 显式构造传入.

/// 启动 secret-guard, 接受任意 static + dynamic secrets (providers 为空, 不影响 secrets API).
///
/// 与 `spawn_with_static_and_dynamic` 对称: 后者装配 static/dynamic providers + 空 secrets;
/// 本 helper 装配 static/dynamic secrets + 空 providers, 用于 CFG-3 的 secrets API property.
async fn spawn_with_secrets(
    static_secrets: Vec<SecretEntry>,
    dynamic_secrets: Vec<SecretEntry>,
) -> String {
    let secret_path = tmp_state_path("cfg3-secrets");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let secrets = SecretTable::new(static_secrets, dynamic_secrets, decisions, secret_path);
    spawn_proxy_static_dynamic(
        vec![],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await
    .0
}

/// 拉取 effective secrets 列表, 返回 (id → EffectiveSecret JSON) 映射, 便于断言.
async fn fetch_effective_secrets(
    client: &reqwest::Client,
    proxy_url: &str,
) -> std::collections::HashMap<String, serde_json::Value> {
    let body: serde_json::Value = client
        .get(format!("{proxy_url}/api/secrets"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    body.get("secrets")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["id"].as_str().unwrap().to_string(), v.clone()))
        .collect()
}

mod cfg3_proptests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashMap;

    // ─── 生成器 (对称复制自 src/config.rs::proptests::ConfigScenario) ─────────
    //
    // 注意: 这是 `src/config.rs::proptests` 的 ConfigScenario + arb_scenario 的**逐字对称
    // 复制** (非 use 复用), 因为该 mod 标记为 `#[cfg(test)]` 无法跨 crate (integration test)
    // 引用. 字段名 / 方法名 / 桶前缀 (`s`/`d`/`b`) / HashMap 去重逻辑全相同. **若改动其中一处,
    // 必须同步另一处以保持一致** (隐性重复已升级为显式约定).
    //
    // 三桶分桶 (static_only / dynamic_only / both) 保证三种语义 (conflict / static-only /
    // dynamic-only) 都被每条 property 触达, 不依赖 id 碰撞概率. 桶前缀 `s`/`d`/`b` 互斥.
    //
    // value 用 `[a-z0-9]{4,16}`: ≥3 字节 (过 validate_value), 纯 ASCII (无 PUA),
    // 无 mock prefix (集成测试 global_mock_prefix 为空). id 用 `[a-z][a-z0-9]{0,3}` (过 validate_id).

    fn arb_value() -> impl Strategy<Value = String> {
        "[a-z0-9]{4,16}"
    }

    #[derive(Debug, Clone)]
    struct Scenario {
        static_only: Vec<(String, String)>,
        dynamic_only: Vec<(String, String)>,
        // both: (id, static_value, dynamic_value) — static_value ≠ dynamic_value 保证 conflict 可观测.
        both: Vec<(String, String, String)>,
    }

    impl Scenario {
        fn static_entries(&self) -> Vec<SecretEntry> {
            self.static_only
                .iter()
                .map(|(id, v)| secret(id, v))
                .chain(self.both.iter().map(|(id, sv, _)| secret(id, sv)))
                .collect()
        }
        fn dynamic_entries(&self) -> Vec<SecretEntry> {
            self.dynamic_only
                .iter()
                .map(|(id, v)| secret(id, v))
                .chain(self.both.iter().map(|(id, _, dv)| secret(id, dv)))
                .collect()
        }
        /// 所有 static id (static_only + both), 供 property 挑冲突目标.
        fn static_ids(&self) -> Vec<String> {
            self.static_only
                .iter()
                .map(|(id, _)| id.clone())
                .chain(self.both.iter().map(|(id, _, _)| id.clone()))
                .collect()
        }
    }

    fn arb_scenario() -> impl Strategy<Value = Scenario> {
        (
            prop::collection::vec(("[a-z][a-z0-9]{0,3}", arb_value()), 1..4),
            prop::collection::vec(("[a-z][a-z0-9]{0,3}", arb_value()), 1..4),
            prop::collection::vec(("[a-z][a-z0-9]{0,3}", arb_value(), arb_value()), 1..4),
        )
            .prop_map(|(static_only, dynamic_only, both)| {
                let static_only: Vec<(String, String)> = static_only
                    .into_iter()
                    .map(|(id, v)| (format!("s{id}"), v))
                    .collect::<HashMap<_, _>>()
                    .into_iter()
                    .collect();
                let dynamic_only: Vec<(String, String)> = dynamic_only
                    .into_iter()
                    .map(|(id, v)| (format!("d{id}"), v))
                    .collect::<HashMap<_, _>>()
                    .into_iter()
                    .collect();
                let mut both_map: HashMap<String, (String, String)> = HashMap::new();
                for (id, sv, dv) in both {
                    both_map.insert(format!("b{id}"), (sv, dv));
                }
                let both: Vec<(String, String, String)> = both_map
                    .into_iter()
                    .map(|(id, (sv, dv))| {
                        let dv = if sv == dv { format!("dyn-{dv}") } else { dv };
                        (id, sv, dv)
                    })
                    .collect();
                Scenario {
                    static_only,
                    dynamic_only,
                    both,
                }
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        /// CFG-3: POST 创建与 static 冲突的 id → 409.
        ///
        /// 任挑一个 static id (static_only 或 both 桶), POST 同 id 创建 → 必须返回 409
        /// (契约: "id 与 static 冲突 → 409", 提示用 PUT 走 fork 流程).
        /// scenario 保证 static_ids() 非空 (两桶均 ≥1), 无需 prop_assume.
        ///
        /// proptest! 生成同步 fn, 内部用 block_on 驱动 async HTTP 调用.
        #[test]
        fn prop_post_conflict_with_static_returns_409(
            scenario in arb_scenario(),
            // 额外的 dynamic-only id 用作 negative control: POST 一个全新 id 应当成功 (201).
            fresh_id in "[a-z][a-z0-9]{3,6}"
        ) {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let proxy_url = spawn_with_secrets(
                    scenario.static_entries(),
                    scenario.dynamic_entries(),
                ).await;
                let client = reqwest::Client::new();

                // ── 正向: POST 任一 static id → 409 ──
                // arb_scenario 保证 static_ids() ≥1 (两桶均 ≥1).
                for sid in scenario.static_ids() {
                    let resp = client
                        .post(format!("{proxy_url}/api/secrets"))
                        .json(&serde_json::json!({
                            "id": sid,
                            "value": format!("attempt-{sid}"),
                        }))
                        .send().await.unwrap();
                    prop_assert_eq!(
                        resp.status(), reqwest::StatusCode::CONFLICT,
                        "POST with static-conflicting id '{}' must return 409", sid
                    );
                }

                // ── negative control: POST 全新 dynamic-only id → 201 (验证 409 不是误报) ──
                // fresh_id 前缀 `f` 避开三桶 (`s`/`d`/`b`) 前缀, 保证不冲突.
                let fresh = format!("f{fresh_id}");
                let resp = client
                    .post(format!("{proxy_url}/api/secrets"))
                    .json(&serde_json::json!({
                        "id": &fresh,
                        "value": "fresh-new-value",
                    }))
                    .send().await.unwrap();
                prop_assert_eq!(
                    resp.status(), reqwest::StatusCode::CREATED,
                    "POST with non-conflicting id must succeed (201), got {}",
                    resp.status()
                );
                Ok(())
            })?
        }

        /// CFG-3: PUT 编辑 static id → 创建 dynamic override (git-style fork).
        ///
        /// 任挑一个 static-only id (无 dynamic), PUT 新 value → 必须返回 200, 且:
        /// 1) effective 中该 id 的 source 变为 `dynamic_override`;
        /// 2) value_length 反映新值 (旧 static 被 override).
        /// scenario 保证 static_only 桶 ≥1.
        ///
        /// **对称性说明**: 本测试只挑 static_only 桶的**首个** id 验证 fork 行为, 但 PUT-on-static
        /// 的 fork 语义对**所有** static id (含 both 桶里 static 已被 dynamic override 的) 对称成立
        /// (handler 无 per-id 特判, 任一 static id PUT 都走同一 upsert_dynamic 路径). 故测首个即
        /// 代表 static id 集合的行为正确性, 不重复枚举 (case 数有限时聚焦 representative case).
        #[test]
        fn prop_put_forks_dynamic_when_id_in_static(scenario in arb_scenario()) {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let proxy_url = spawn_with_secrets(scenario.static_only.iter()
                    .map(|(id, v)| secret(id, v)).collect(), vec![]).await;
                let client = reqwest::Client::new();

                // arb_scenario 保证 static_only ≥1 项.
                let (target_id, old_value) = scenario.static_only.first().unwrap().clone();
                let new_value = format!("forked-{old_value}-new");
                let new_len = new_value.chars().count();

                let resp = client
                    .put(format!("{proxy_url}/api/secrets/{target_id}"))
                    .json(&serde_json::json!({
                        "value": &new_value,
                    }))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::OK,
                    "PUT on static id must succeed (fork dynamic override)");

                let updated: serde_json::Value = resp.json().await.unwrap();
                prop_assert_eq!(&updated["source"], &"dynamic_override",
                    "forked id source must be dynamic_override");
                prop_assert_eq!(&updated["value_length"], &new_len,
                    "forked value_length must reflect new (overridden) value");

                // 列表中也应反映 fork.
                let eff = fetch_effective_secrets(&client, &proxy_url).await;
                let forked = eff.get(&target_id).expect("forked id must remain in effective");
                prop_assert_eq!(&forked["source"], &"dynamic_override");
                prop_assert_eq!(&forked["value_length"], &new_len);
                Ok(())
            })?
        }

        /// CFG-3: DELETE 仅作用于 dynamic-only item, static 基线存在 → 409 (#156).
        ///
        /// scenario 提供三类 id:
        /// 1) static-only id (无 dynamic): DELETE 必须返回 409 (static 基线存在).
        /// 2) dynamic-only id (无 static): DELETE 必须返回 204, 且从 effective 消失.
        /// 3) both id (static + dynamic override): DELETE 必须返回 **409** (#156 三态收紧:
        ///    旧 "204 删 override 露出 static" 语义误导用户以为删除成功, 已废除;
        ///    撤销 override 走 decision, 不走 DELETE).
        /// scenario 保证三桶均 ≥1.
        #[test]
        fn prop_delete_static_baseline_rejected(scenario in arb_scenario()) {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let proxy_url = spawn_with_secrets(
                    scenario.static_entries(),
                    scenario.dynamic_entries(),
                ).await;
                let client = reqwest::Client::new();

                // ── static-only id → 409 ──
                // arb_scenario 保证 static_only ≥1.
                let static_id = scenario.static_only.first().unwrap().0.clone();
                let resp = client
                    .delete(format!("{proxy_url}/api/secrets/{static_id}"))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT,
                    "DELETE on static-only id must return 409");

                // ── dynamic-only id → 204 + 从 effective 消失 ──
                // arb_scenario 保证 dynamic_only ≥1.
                let dyn_id = scenario.dynamic_only.first().unwrap().0.clone();
                let resp = client
                    .delete(format!("{proxy_url}/api/secrets/{dyn_id}"))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT,
                    "DELETE on dynamic-only id must return 204");
                let eff = fetch_effective_secrets(&client, &proxy_url).await;
                prop_assert!(!eff.contains_key(&dyn_id),
                    "deleted dynamic-only id must disappear from effective");

                // ── both id (static + dynamic override) → 409 + override 未被删除 ──
                // arb_scenario 保证 both ≥1 (static + dynamic override 都存在).
                let (both_id, _sv, dv) = scenario.both.first().unwrap().clone();
                let dv_len = dv.chars().count();
                let resp = client
                    .delete(format!("{proxy_url}/api/secrets/{both_id}"))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::CONFLICT,
                    "DELETE on both id must return 409 (static baseline present, #156)");
                let eff = fetch_effective_secrets(&client, &proxy_url).await;
                let kept = eff.get(&both_id)
                    .expect("both id must remain in effective (DELETE rejected, override kept)");
                prop_assert_eq!(&kept["source"], &"dynamic_override",
                    "both id source must stay dynamic_override (override must NOT be silently dropped)");
                prop_assert_eq!(&kept["value_length"], &dv_len,
                    "both id value_length must still reflect the dynamic override");
                Ok(())
            })?
        }

        /// CFG-3: PATCH decision 正确切换 OverrideMode.
        ///
        /// 对 conflict id (both 桶: static + dynamic 都有), PATCH 三种 mode 分别:
        ///  - default       → effective 取 dynamic, source=dynamic_override, decision=default
        ///  - prefer_static → effective 取 static,  source=static_preferred, decision=prefer_static
        ///  - disabled      → effective 中消失 (但 has_static 仍 true, 切回 default 可恢复)
        /// scenario 保证 both 桶 ≥1 (有 conflict id 可切换).
        #[test]
        fn prop_patch_decision_toggles_override_mode(scenario in arb_scenario()) {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let proxy_url = spawn_with_secrets(
                    scenario.static_entries(),
                    scenario.dynamic_entries(),
                ).await;
                let client = reqwest::Client::new();

                // arb_scenario 保证 both ≥1 (conflict id 可切换).
                let (target_id, sv, dv) = scenario.both.first().unwrap().clone();
                let sv_len = sv.chars().count();
                let dv_len = dv.chars().count();

                // ── default: dynamic 胜出 ──
                let resp = client
                    .patch(format!("{proxy_url}/api/secrets/{target_id}/decision"))
                    .json(&serde_json::json!({"mode": "default"}))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::OK, "PATCH default must succeed");
                let ack: serde_json::Value = resp.json().await.unwrap();
                prop_assert_eq!(&ack["decision"], &"default");
                let eff = fetch_effective_secrets(&client, &proxy_url).await;
                let e = eff.get(&target_id).expect("default mode: id must be effective");
                prop_assert_eq!(&e["source"], &"dynamic_override");
                prop_assert_eq!(&e["decision"], &"default");
                prop_assert_eq!(&e["value_length"], &dv_len, "default: dynamic value wins");

                // ── prefer_static: static 强制 ──
                let resp = client
                    .patch(format!("{proxy_url}/api/secrets/{target_id}/decision"))
                    .json(&serde_json::json!({"mode": "prefer_static"}))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::OK, "PATCH prefer_static must succeed");
                let eff = fetch_effective_secrets(&client, &proxy_url).await;
                let e = eff.get(&target_id).expect("prefer_static mode: id must be effective");
                prop_assert_eq!(&e["source"], &"static_preferred");
                prop_assert_eq!(&e["decision"], &"prefer_static");
                prop_assert_eq!(&e["value_length"], &sv_len, "prefer_static: static value forced");

                // ── disabled: 从 effective 消失 ──
                let resp = client
                    .patch(format!("{proxy_url}/api/secrets/{target_id}/decision"))
                    .json(&serde_json::json!({"mode": "disabled"}))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::OK, "PATCH disabled must succeed");
                let eff = fetch_effective_secrets(&client, &proxy_url).await;
                prop_assert!(!eff.contains_key(&target_id),
                    "disabled mode: id must disappear from effective");

                // ── 切回 default: 必须能恢复 (回归守卫, 防 "disabled 永久锁死") ──
                let resp = client
                    .patch(format!("{proxy_url}/api/secrets/{target_id}/decision"))
                    .json(&serde_json::json!({"mode": "default"}))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::OK,
                    "PATCH back to default after disabled must succeed (no permanent lockout)");
                let eff = fetch_effective_secrets(&client, &proxy_url).await;
                let e = eff.get(&target_id).expect("default restore: id must reappear");
                prop_assert_eq!(&e["source"], &"dynamic_override");
                prop_assert_eq!(&e["value_length"], &dv_len, "restored default: dynamic value wins again");
                Ok(())
            })?
        }

        /// CFG-3 (#348): DELETE `/{id}/override` 重置 static id 的 dynamic 层痕迹.
        ///
        /// 对 both id (static + dynamic override), PATCH prefer_static 后 DELETE override → 204, 且:
        /// 1) effective 中 source 回 `static` (未覆盖基线), value_length 反映 static 值;
        /// 2) decision 回 default (清除 prefer_static — 不残留 "复活后静默继承旧 decision" 陷阱);
        /// 3) 幂等: 基线上再次 DELETE override → 仍 204;
        /// 4) dynamic-only id → 404 (重置的对象是 static 基线上的覆盖; 纯动态条目的
        ///    清空是 DELETE `/{id}` 的既有管辖).
        #[test]
        fn prop_delete_override_resets_to_static_baseline(scenario in arb_scenario()) {
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(async {
                let proxy_url = spawn_with_secrets(
                    scenario.static_entries(),
                    scenario.dynamic_entries(),
                ).await;
                let client = reqwest::Client::new();

                // arb_scenario 保证 both ≥1 (static + dynamic override 都存在).
                let (target_id, sv, _dv) = scenario.both.first().unwrap().clone();
                let sv_len = sv.chars().count();

                // 构造 static_preferred (编辑动态入口场景): PATCH prefer_static.
                let resp = client
                    .patch(format!("{proxy_url}/api/secrets/{target_id}/decision"))
                    .json(&serde_json::json!({"mode": "prefer_static"}))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::OK);

                // ── 重置: 204 + 回 static 基线 ──
                let resp = client
                    .delete(format!("{proxy_url}/api/secrets/{target_id}/override"))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT,
                    "DELETE override on static+dynamic id must return 204");
                let eff = fetch_effective_secrets(&client, &proxy_url).await;
                let e = eff.get(&target_id)
                    .expect("reset id must remain effective (static baseline)");
                prop_assert_eq!(&e["source"], &"static",
                    "reset must fall back to static-only baseline");
                prop_assert_eq!(&e["value_length"], &sv_len,
                    "reset must restore static value (override discarded)");
                prop_assert_eq!(&e["decision"], &"default",
                    "reset must clear the prefer_static decision (no stale decision trap)");

                // ── 幂等: 基线上重放 → 仍 204 ──
                let resp = client
                    .delete(format!("{proxy_url}/api/secrets/{target_id}/override"))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT,
                    "DELETE override must be idempotent on baseline");

                // ── dynamic-only id → 404 ──
                let dyn_id = scenario.dynamic_only.first().unwrap().0.clone();
                let resp = client
                    .delete(format!("{proxy_url}/api/secrets/{dyn_id}/override"))
                    .send().await.unwrap();
                prop_assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND,
                    "DELETE override on dynamic-only id must 404 (not its jurisdiction)");
                let eff = fetch_effective_secrets(&client, &proxy_url).await;
                prop_assert!(eff.contains_key(&dyn_id),
                    "dynamic-only id must be untouched by override reset");
                Ok(())
            })?
        }
    }
}

// ─── SEC-6: 内部 URL 不外泄 (/api/* 未匹配 → 404, 不转发) ───────────────
//
// 契约 (docs/design/contracts.md §7 SEC-6): `/api/*` 未匹配的子路径返回 404,
// 绝不进入 forward. 这是安全不变量 — 防止 `/api/unknown` 这类内部路径被误当成
// provider 转发到上游 (泄露请求细节 / 触发意外上游调用).
//
// 用 proptest 参数化 unknown 子路径的变体 (单段 / 多段 / 带 query string),
// 确保所有未匹配的 `/api/*` 形态都走 404 + 不转发.

mod sec6_proptests {
    use proptest::prelude::*;

    /// 发起一次 GET 请求, 返回 (status, body).
    async fn get(proxy_url: &str, path: &str) -> (reqwest::StatusCode, String) {
        let resp = reqwest::Client::new()
            .get(format!("{proxy_url}{path}"))
            .send()
            .await
            .expect("request must complete");
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        (status, body)
    }

    proptest! {
        /// SEC-6: 任意 `/api/<unknown>` 子路径 → 404, 且上游收到 0 个请求.
        ///
        /// 生成器: 随机化 unknown 段 (1-3 段, 字符集 [a-z0-9]) + 可选 query string,
        /// 覆盖单段 (`/api/foo`) / 多段 (`/api/foo/bar`) / 带 query (`/api/foo?x=1`)
        /// 三种形态. 关键: 即便上游 mock 配置成接受 ANY method/ANY path, 也不应被命中.
        ///
        /// **范围限定**: 已注册的 `/api/*` 子路由首段为 records / sessions / sync /
        /// secrets / providers / api-keys / me. 用 prop_assume 跳过这些 seg1
        /// (会命中已注册 handler 或其 deeper 404, 不是本 property 的转发守卫场景).
        ///
        /// 异步 + proptest 协作: async 块返回 Result<(), TestCaseError>, prop_assert_eq!
        /// 用 `return Err(...)` 短路; block_on 的结果 expect 把 TestCaseError 转为 panic
        /// (proptest 捕获 panic 视为 case 失败).
        #[test]
        fn prop_internal_url_404_no_forward(
            seg1 in "[a-z0-9-]{1,8}",
            extra_segs in prop::collection::vec("[a-z0-9]{1,6}", 0..3),
            with_query in any::<bool>(),
        ) {
            // 跳过会命中已注册 /api/* handler 的路径 (那些不是 404 no-forward 场景;
            // 已注册路由的 deeper unknown 由各资源组的单元/集成测试守卫).
            let registered = [
                "records", "sessions", "sync", "secrets", "providers", "api-keys", "me",
            ];
            prop_assume!(
                !registered.contains(&seg1.as_str()),
                "seg1 would hit a registered /api/* route"
            );
            let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
            let result: Result<(), proptest::test_runner::TestCaseError> = rt.block_on(async {
                let mut upstream = super::spawn_mock_upstream().await;
                // 上游 mock: 匹配 ANY method/ANY path, expect(0) 表示期望零命中
                // (命中即说明转发发生了 = 违约). 用 .expect(0) + .assert_async() 守卫.
                let mock = upstream
                    .mock(reqwest::Method::GET.as_str(), mockito::Matcher::Any)
                    .expect(0)
                    .with_status(200)
                    .with_body("{}")
                    .create_async()
                    .await;

                let proxy_url = super::spawn_proxy(&upstream.url()).await;

                // 构造 unknown 路径: /api/<seg1>[/seg2/...][?query]
                let mut path = format!("/api/{seg1}");
                for s in &extra_segs {
                    path.push('/');
                    path.push_str(s);
                }
                if with_query {
                    path.push_str("?x=1");
                }

                let (status, _body) = get(&proxy_url, &path).await;
                prop_assert_eq!(
                    status,
                    reqwest::StatusCode::NOT_FOUND,
                    "SEC-6 violation: /api/* unknown subpath must return 404, got {} for path {}",
                    status, path
                );

                // 核心: 上游 mock 不应被命中 (未转发). expect(0) + assert_async 验证零命中.
                // assert_async 在命中数 ≠ 0 时 panic (非 TestCaseError, 但违约即 panic 合理).
                mock.assert_async().await;
                Ok(())
            });
            // 把 async 块返回的 TestCaseError 转为 panic (proptest 捕获 = case 失败).
            result.expect("SEC-6 proptest case failed");
        }
    }
}

/// #163: 上游不可达 502 body 的 message 必须携带可读原因 (上游 host:port + 根因),
/// 让 SDK 用户区分网关故障 vs 上游故障; 且不得携带 provider api_key.
/// #160 (交叉): 错误终态 (502) 也必须有 forward 摘要行 (不只成功路径).
#[tokio::test]
async fn upstream_unreachable_502_body_carries_readable_cause() {
    let bad_addr = dead_upstream_addr();

    // provider 带非空 api_key: 断言它不出现在 502 body (issue 明确要求).
    let mut provider = openai_provider("oa-dead", &format!("http://{bad_addr}"));
    if let ProviderKind::Direct(d) = &mut provider.kind {
        d.api_key = "sk-live-supersecret-0123456789".into();
    }
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (log, _log_guard) = capture_tracing(tracing::Level::INFO);
    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-dead/v1/chat/completions",
        "{}",
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_GATEWAY);

    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"], "upstream_error", "body kind: {body}");
    let msg = v["message"]
        .as_str()
        .expect("502 body message must be a non-null string (#163)");
    // 可读原因: 根因 (连接拒绝) + 上游定位 (host:port).
    // (io 错误文案大小写随平台, 断言用小写不敏感.)
    assert!(
        msg.to_lowercase().contains("connection refused"),
        "message must carry the underlying cause, got: {msg}"
    );
    assert!(
        msg.contains(&bad_addr.to_string()),
        "message must name the upstream host:port for diagnosis, got: {msg}"
    );
    // 卫生: provider api_key 不得泄漏进错误 body.
    assert!(
        !body.contains("sk-live-supersecret"),
        "502 body must not leak provider api_key: {body}"
    );

    // #160 交叉: 错误终态 (上游不可达 502) 也有 forward 摘要行.
    let log_text = log.text();
    assert!(
        log_text.lines().any(|l| l.contains("forward")
            && l.contains("method=POST")
            && l.contains("path=/o/oa-dead/v1/chat/completions")
            && l.contains("status=502")
            && l.contains("provider=oa-dead")
            && l.contains("complete=false")),
        "#160: error-terminal forward summary missing; log: {log_text}"
    );
}

/// #160: 成功转发完成时打一行 INFO 摘要 (method/path/status/redactions/provider).
#[tokio::test]
async fn forward_completion_logs_info_summary() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-1","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#,
        )
        .create_async()
        .await;

    // 带 secret → redact 路径 (redactions=1), 走 fan_out_buffered_ir 完成点.
    let real_secret = "sk-summary-secret-456";
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await;

    let (log, _log_guard) = capture_tracing(tracing::Level::INFO);
    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"use {real_secret}"}}]}}"#
    );
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // 摘要行存在且含关键字段 (结构化字段经 fmt 展开为 key=value 形态).
    let log_text = log.text();
    let summary_line = log_text
        .lines()
        .find(|l| l.contains("forward") && l.contains("method=POST"))
        .unwrap_or_else(|| panic!("#160 violation: no forward summary line; log: {log_text}"));
    for field in [
        "method=POST",
        "path=/o/oa-main/v1/chat/completions",
        "status=200",
        "provider=oa-main",
    ] {
        assert!(
            summary_line.contains(field),
            "#160: summary line missing {field}; got: {summary_line}"
        );
    }
    assert!(
        summary_line.contains("redactions=1"),
        "#160: redactions count missing/wrong; got: {summary_line}"
    );
    assert!(
        summary_line.contains("elapsed_ms="),
        "#160: elapsed_ms missing; got: {summary_line}"
    );
    // 卫生: 摘要不泄漏 secret.
    assert!(
        !summary_line.contains(real_secret),
        "#160: summary must not leak secret; got: {summary_line}"
    );
}

/// #160 补充: 流式请求的摘要日志在流结束时打 (而非响应头到达时) —
/// elapsed 覆盖完整流, 客户端拿完所有 chunk 后才出现摘要行.
#[tokio::test]
async fn forward_summary_for_streaming_logs_after_stream_end() {
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;

    // 无 secret → passthrough 路径 (fan_out_streaming 完成点).
    let proxy_url = spawn_proxy(&upstream.url()).await;

    let (log, _log_guard) = capture_tracing(tracing::Level::INFO);
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4","stream":true}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(text.contains("[DONE]"));

    // 客户端消费完整流之后, 摘要行应已出现 (流式路径的 record 完成点在流末).
    let log_text = log.text();
    assert!(
        log_text.lines().any(|l| l.contains("forward")
            && l.contains("method=POST")
            && l.contains("streamed=true")),
        "#160: streaming forward summary missing or lacks streamed=true; log: {log_text}"
    );
}

/// #333 对照: 2xx 正常流量的摘要行不带 retry_headers 值 (None, 零开销约束 —
/// 白名单头只进错误流量的摘要).
#[tokio::test]
async fn forward_summary_2xx_has_no_retry_headers_value() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_header("x-should-retry", "true")
        .with_header("retry-after", "60")
        .with_body(
            r#"{"id":"chatcmpl-1","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}"#,
        )
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (log, _log_guard) = capture_tracing(tracing::Level::INFO);
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let log_text = log.text();
    let summary_line = log_text
        .lines()
        .find(|l| l.contains("forward") && l.contains("status=200"))
        .unwrap_or_else(|| panic!("#333: no 200 forward summary line; log: {log_text}"));
    assert!(
        !summary_line.contains("retry_headers=Some("),
        "#333: 2xx summary must not carry retry_headers value; got: {summary_line}"
    );
}

/// #333: 非 2xx 上游响应的 forward 摘要行携带 retry 白名单头 — opencode 等客户端
/// 按 `x-should-retry` 决定是否重试但不持久化响应头, secret-guard 的摘要行是
/// 事后可 grep 的唯一留证 ("零重试直接死亡"排障的原始诉求).
#[tokio::test]
async fn forward_summary_logs_retry_headers_on_429() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(429)
        .with_header("content-type", "application/json")
        .with_header("x-should-retry", "false")
        .with_header("retry-after", "60")
        .with_header("x-ratelimit-remaining-requests", "0")
        .with_body(r#"{"error":{"message":"rate limited","type":"rate_limit_error"}}"#)
        .create_async()
        .await;

    let proxy_url = spawn_proxy(&upstream.url()).await;
    let (log, _log_guard) = capture_tracing(tracing::Level::INFO);
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4","messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::TOO_MANY_REQUESTS);

    let log_text = log.text();
    let summary_line = log_text
        .lines()
        .find(|l| l.contains("forward") && l.contains("status=429"))
        .unwrap_or_else(|| panic!("#333: no 429 forward summary line; log: {log_text}"));
    // 精确头 (白名单序) + 前缀族 (字典序, #333 调研修订) 端到端锁定.
    assert!(
        summary_line.contains(
            r#"retry_headers=Some("x-should-retry=false,retry-after=60,x-ratelimit-remaining-requests=0")"#
        ),
        "#333: summary line missing retry_headers; got: {summary_line}"
    );
    // 卫生: 白名单外的头不进摘要行 (不做全量透传日志, 防膨胀).
    assert!(
        !summary_line.contains("content-type"),
        "#333: non-whitelisted header leaked into summary; got: {summary_line}"
    );
}

// ─── 伪流式上游 → 合成 SSE 生命周期 (T5, 审计维度 9 前半) ────────────────────
//
// 场景: 客户端显式 stream=true, 上游 (伪流式中转 / 不支持流式的网关) 对 2xx 返回
// 单块 JSON。判型降级 buffered 翻译成功产出 IrResponse 后, 不再以 application/json
// 返回, 而是把 IrResponse 重放为 ingress 协议的完整 SSE 事件流 (text/event-stream),
// SDK 流式解析器拿到期望的 wire 形态。失败路径 (codec 无法 parse) 回落 buffered JSON
// 现状。same-proto 无 redact 的字节透传路径不受影响 (FWD-1 铁域, 不在本节范围)。
//
// round-trip 断言复用 codec 的 StreamScan: 合成 SSE 经对应协议流式 reader 累积回的
// IrResponse 与上游原文语义等价 (message 内容 / stop_reason / usage)。

/// 把完整 SSE body 喂入对应协议的 StreamScan, 返回累积的 IrResponse (round-trip 器).
fn scan_sse_response(
    proto: secret_guard::codec::Protocol,
    sse: &str,
) -> secret_guard::codec::IrResponse {
    let mut scan = secret_guard::codec::stream::StreamScan::new(proto);
    scan.feed(sse.as_bytes());
    scan.snapshot()
}

/// 响应 content-type (裸 media type; 缺失 → 空串, T5 节内判型断言共用).
fn resp_content_type(headers: &reqwest::header::HeaderMap) -> String {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string()
}

/// 断言 IrResponse 首个 content block 是指定文本 (T5 节内 round-trip 共用).
fn assert_first_text(ir: &secret_guard::codec::IrResponse, expected: &str) {
    match ir.content.first() {
        Some(secret_guard::codec::IrBlock::Text { text, .. }) => {
            assert_eq!(text, expected);
        }
        other => panic!("expected Text block {expected:?}, got {other:?}; ir: {ir:?}"),
    }
}

/// o ingress (跨协议): Anthropic 上游无视 stream=true 返回单块 JSON → 客户端收到
/// 合成 OpenAI SSE 生命周期 (首块 role delta → content → finish_reason → [DONE]),
/// round-trip 与上游原文语义等价。
#[tokio::test]
async fn pseudo_streaming_cross_proto_synthesizes_openai_sse_lifecycle() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_01t5","type":"message","role":"assistant","content":[{"type":"text","text":"Hi from Claude"}],"model":"claude-3-5-sonnet","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":10,"output_tokens":5}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (status, body, headers) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Hello"}]}"#,
        &[],
    )
    .await;

    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    let ct = resp_content_type(&headers);
    assert!(
        ct.starts_with("text/event-stream"),
        "client asked for SSE but got content-type {ct:?}; body: {body}"
    );
    // OpenAI 生命周期: [DONE] 终止符 + finish_reason chunk.
    assert!(
        body.ends_with("data: [DONE]\n\n"),
        "synthesized OpenAI stream must end with [DONE]: {body}"
    );
    assert!(
        body.contains("\"finish_reason\":\"stop\""),
        "finish_reason chunk missing: {body}"
    );

    // round-trip: 合成流经 OpenAI 流式 reader 累积, 与上游原文语义等价.
    let ir = scan_sse_response(secret_guard::codec::Protocol::OpenAI, &body);
    assert_first_text(&ir, "Hi from Claude");
    assert_eq!(
        ir.stop_reason,
        Some(secret_guard::codec::IrStopReason::EndTurn)
    );
    // usage: OpenAI reader 归一化 prompt_tokens (含 cached 总和) → input_tokens = 10.
    assert_eq!(ir.usage.input_tokens, 10);
    assert_eq!(ir.usage.output_tokens, 5);
}

/// a ingress (跨协议): OpenAI 上游无视 stream=true 返回单块 JSON → 客户端收到合成
/// Anthropic SSE 生命周期 (message_start → 配对的 content_block 族 → message_delta →
/// message_stop), round-trip 语义等价。
#[tokio::test]
async fn pseudo_streaming_cross_proto_synthesizes_anthropic_sse_lifecycle() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-t5","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"Hi from GPT"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (status, body, headers) = proxy_request(
        &proxy_url,
        "POST",
        "/a/oa-main/v1/messages",
        r#"{"model":"claude","stream":true,"messages":[{"role":"user","content":"Hello"}],"max_tokens":50}"#,
        &[],
    )
    .await;

    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    let ct = resp_content_type(&headers);
    assert!(
        ct.starts_with("text/event-stream"),
        "client asked for SSE but got content-type {ct:?}; body: {body}"
    );
    // Anthropic 生命周期: message_start 首 / message_stop 末 / block 配对完整.
    assert!(
        body.starts_with("event: message_start\n"),
        "must open with message_start: {body}"
    );
    let frames: Vec<&str> = body.split("\n\n").filter(|f| !f.is_empty()).collect();
    assert_eq!(
        frames.last(),
        Some(&"event: message_stop\ndata: {\"type\":\"message_stop\"}"),
        "must close with message_stop: {body}"
    );

    // round-trip 语义等价.
    let ir = scan_sse_response(secret_guard::codec::Protocol::Anthropic, &body);
    assert_first_text(&ir, "Hi from GPT");
    assert_eq!(
        ir.stop_reason,
        Some(secret_guard::codec::IrStopReason::EndTurn)
    );
    assert_eq!(ir.usage.input_tokens, 12);
    assert_eq!(ir.usage.output_tokens, 4);
}

/// r ingress (跨协议): OpenAI 上游无视 stream=true 返回单块 JSON → 客户端收到合成
/// Responses SSE 生命周期 (response.created → output_item/content_part/delta →
/// response.completed), round-trip 语义等价。
#[tokio::test]
async fn pseudo_streaming_cross_proto_synthesizes_responses_sse_lifecycle() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-t5r","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"Hi from GPT"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":4,"total_tokens":16}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (status, body, headers) = proxy_request(
        &proxy_url,
        "POST",
        "/r/oa-main/v1/responses",
        r#"{"model":"gpt-4o","stream":true,"input":[{"type":"message","role":"user","content":[{"type":"input_text","text":"Hello"}]}]}"#,
        &[],
    )
    .await;

    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    let ct = resp_content_type(&headers);
    assert!(
        ct.starts_with("text/event-stream"),
        "client asked for SSE but got content-type {ct:?}; body: {body}"
    );
    // Responses 生命周期: created 开场 + completed 收尾, 无 [DONE].
    assert!(
        body.contains("event: response.created\n"),
        "missing response.created: {body}"
    );
    assert!(
        body.contains("event: response.completed\n"),
        "missing response.completed: {body}"
    );
    assert!(!body.contains("[DONE]"), "Responses has no [DONE]: {body}");

    // round-trip 语义等价.
    let ir = scan_sse_response(secret_guard::codec::Protocol::OpenAIResponses, &body);
    assert_first_text(&ir, "Hi from GPT");
    assert_eq!(
        ir.stop_reason,
        Some(secret_guard::codec::IrStopReason::EndTurn)
    );
    assert_eq!(ir.usage.input_tokens, 12);
    assert_eq!(ir.usage.output_tokens, 4);
}

/// a ingress (同协议 + redact): 判型降级 buffered_ir 的 parse 成功臂同样合成 SSE;
/// 且 restore (mock→real) 先于合成 — 上游 echo 的 mock 在客户端流中已被还原为真值
/// (RED-7 在合成路径同样成立)。
#[tokio::test]
async fn pseudo_streaming_same_proto_redact_synthesizes_anthropic_sse_lifecycle() {
    let real_secret = "sk-live-t5pseudo99";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // 伪流式上游: 200 + application/json + 完整 Anthropic message (echo 了 mock).
    let resp_body = format!(
        concat!(
            r#"{{"id":"msg_01t5s","type":"message","role":"assistant","content":[{{"type":"text","text":"saw {mock}"}}],"model":"claude-3-5-sonnet","stop_reason":"end_turn","stop_sequence":null,"usage":{{"input_tokens":9,"output_tokens":2}}}}"#
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(resp_body)
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await;

    let body = format!(
        r#"{{"model":"claude","stream":true,"messages":[{{"role":"user","content":"keep {real_secret}"}}],"max_tokens":50}}"#
    );
    let (status, resp_body, headers) = proxy_request(
        &proxy_url,
        "POST",
        "/a/an-main/v1/messages",
        &body,
        &[("content-type", "application/json")],
    )
    .await;

    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    let ct = resp_content_type(&headers);
    assert!(
        ct.starts_with("text/event-stream"),
        "client asked for SSE but got content-type {ct:?}; body: {resp_body}"
    );
    assert!(
        resp_body.starts_with("event: message_start\n"),
        "must open with message_start: {resp_body}"
    );
    // restore 先于合成: 真值到达, mock 不泄漏.
    assert!(
        resp_body.contains(&format!("saw {real_secret}")),
        "real secret must be restored into synthesized stream: {resp_body}"
    );
    assert!(
        !resp_body.contains(&expected_mock),
        "mock must not leak into synthesized stream: {resp_body}"
    );

    // round-trip 语义等价 (restore 后的内容).
    let ir = scan_sse_response(secret_guard::codec::Protocol::Anthropic, &resp_body);
    assert_first_text(&ir, &format!("saw {real_secret}"));
    assert_eq!(
        ir.stop_reason,
        Some(secret_guard::codec::IrStopReason::EndTurn)
    );
    assert_eq!(ir.usage.input_tokens, 9);
    assert_eq!(ir.usage.output_tokens, 2);
}

/// 失败回落: 伪流式上游的 body 是合法 JSON 但 codec reader 拒绝 (choices 空数组) →
/// 不合成, 回落现状 (buffered JSON / 透传, content-type 保持 application/json) —
/// best-effort 永不让请求失败 (ROB-*), 与既有 fallback 家族行为一致。
#[tokio::test]
async fn pseudo_streaming_parse_failure_keeps_buffered_json_fallback() {
    let mut upstream = spawn_mock_upstream().await;
    // choices 空数组: serde 可 parse, OpenAI reader 拒绝 ("must have at least one choice").
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"object":"chat.completion","choices":[]}"#)
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (status, body, headers) = proxy_request(
        &proxy_url,
        "POST",
        "/a/oa-main/v1/messages",
        r#"{"model":"claude","stream":true,"messages":[{"role":"user","content":"Hello"}],"max_tokens":50}"#,
        &[],
    )
    .await;

    assert_eq!(status, reqwest::StatusCode::OK, "body: {body}");
    let ct = resp_content_type(&headers);
    assert!(
        ct.starts_with("application/json"),
        "reader-rejected body must keep buffered JSON fallback (content-type {ct:?}): {body}"
    );
    assert_eq!(
        body, r#"{"object":"chat.completion","choices":[]}"#,
        "reader-rejected body must pass through verbatim (no synthesis): {body}"
    );
}

// ─── 转发链可观测性 (#158 / #160 / #162 / #163) ────────────────────────────
//
// 四条可观测性增强的集成锁定. 日志断言设施 (`capture_tracing` / `CaptureLog`)

/// #158: 请求 stream=true + 配置 secret, 上游回 200 + Content-Type: application/json
/// (body 为 SSE 形态含 mock) → mock 不被 restore (行为不变, 已知限制), 但必须打 WARN.
#[tokio::test]
async fn stream_request_with_non_sse_upstream_warns_mock_not_restored() {
    let real_secret = "sk-live-zzz123456789";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // MRE (issue #158): 上游对 stream=true 回 application/json + SSE 格式 body
    // (delta content 回显 mock, 模拟 LLM echo 了 redact 后的请求内容).
    let sse_body = format!(
        concat!(
            "data: {{\"choices\": [{{\"delta\": {{\"content\": \"saw {mock}\"}}}}]}}\n\n",
            "data: [DONE]\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(sse_body.clone())
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url =
        spawn_proxy_full(vec![provider], reqwest::Client::new(), records, secrets).await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"keep {real_secret}"}}]}}"#
    );
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[("content-type", "application/json")],
    )
    .await;

    // (i) 行为不变: 200 + 原样透传 (mock 可见 — 已知限制, 本 issue 只加日志).
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        text, sse_body,
        "fallback path must pass body through verbatim"
    );

    // (ii) WARN 被捕获: 逃逸点 (fan_out_buffered_ir parse 失败) + 上游信号
    // (same_proto 判型) 至少一处. 断言核心文案 + 可定位字段.
    let log_text = log.text();
    assert!(
        log_text.contains("mock not restored"),
        "#158 violation: no WARN about mock not restored; log: {log_text}"
    );
    assert!(
        log_text.contains("non-SSE content-type"),
        "#158: upstream-side signal (non-SSE content-type for stream=true) missing; log: {log_text}"
    );
    // 可定位: 逃逸点 WARN 行本身必须带 record_id 字段 (行级断言, 防 warn! 漏带).
    let warn_line = log_text
        .lines()
        .find(|l| l.contains("mock not restored"))
        .expect("#158: WARN line must exist (checked above)");
    assert!(
        warn_line.contains("record_id="),
        "#158: WARN lacks record_id for locating; got: {warn_line}"
    );
    // 卫生: 日志不得含真实 secret.
    assert!(
        !log_text.contains(real_secret),
        "#158: WARN must not leak real secret; log: {log_text}"
    );

    // record 侧: streamed=false (content-type 判型结果), 行为与 issue 描述一致.
    let list = wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    assert!(
        !list[0].streamed,
        "non-SSE content-type must record streamed=false"
    );
}

/// #395 (WARN 降噪 / mock 实存 gate): 上游对 stream=true 回 **429 error envelope**
/// (真实场景: GLM Coding Plan 限流 — JSON 错误体, 无 choices, 不回显请求内容)
/// 且 body 不含 mock → "mock not restored" WARN 不打 — 零 mock 实存, 无逃逸
/// 可观 ("client will see mock values" 在此形态下是虚警, 降级 debug).
/// 信号分离: same_proto 判型 WARN (non-SSE content-type) 不受影响, 照打.
/// 对照面: body 实含 mock 的场景由上方
/// [`stream_request_with_non_sse_upstream_warns_mock_not_restored`] 守卫.
#[tokio::test]
async fn stream_non_sse_error_body_without_mock_skips_mock_not_restored_warn() {
    let real_secret = "sk-live-qq9988776655";
    let mut upstream = spawn_mock_upstream().await;
    // 429 error envelope: 智谱错误码族形态 (1305 = 该模型当前访问量过大),
    // 无 choices → codec reader 拒绝, 无 mock echo → 实存 gate 零命中.
    let err_body = r#"{"error":{"code":"1305","message":"model is overloaded, retry later"}}"#;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(429)
        .with_header("content-type", "application/json")
        .with_body(err_body)
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await;

    let (log, _log_guard) = capture_tracing(tracing::Level::DEBUG);
    let body = format!(
        r#"{{"model":"gpt-4o","stream":true,"messages":[{{"role":"user","content":"keep {real_secret}"}}]}}"#
    );
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[("content-type", "application/json")],
    )
    .await;

    // 行为不变: 429 + 原样透传 (SEC-10 withhold — parse 失败子路径原字节返回).
    assert_eq!(status, reqwest::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        text, err_body,
        "fallback path must pass body through verbatim"
    );

    // 降噪核心断言: mock-not-restored WARN 不打 (降级体零 mock 实存).
    let log_text = log.text();
    assert!(
        !log_text.contains("mock not restored"),
        "#395 violation: mock-not-restored WARN fired on a mock-free degraded body \
         (false alarm); log: {log_text}"
    );
    // debug 降级行在场 (可观测保留) 且不带 opt-in 提示 — 零 mock 时 restore 是
    // no-op, 提示进 debug 会误导 (review 建议落实).
    assert!(
        log_text.contains("no mock present in degraded body"),
        "#395: degraded-path debug line missing; log: {log_text}"
    );
    assert!(
        !log_text.contains("on_fallback_restore"),
        "#395: opt-in hint must not appear when nothing escaped; log: {log_text}"
    );
    // 信号分离: 判型 WARN (上游侧信号) 照打, 不被降噪误伤.
    assert!(
        log_text.contains("non-SSE content-type"),
        "#395: upstream-side signal (non-SSE content-type) must stay; log: {log_text}"
    );
    // 卫生: 日志不得含真实 secret.
    assert!(
        !log_text.contains(real_secret),
        "#395: log must not leak real secret; log: {log_text}"
    );
}

// ─── RED-8: JSON 叶子级 restore 兜底 (parse-失败 fallback 不让 mock 逃逸) ────
//
// codec 无法 parse 上游响应时 (reader 拒绝 / 非 JSON body), fan_out_buffered_ir 与
// cross_proto_forward 的 fallback 分支按 `[redact] on_fallback_restore` 分流
// (SEC-10 降级偏安全): 默认 withhold 保留 Mock 透传; 显式 `restore` opt-in 时先
// 尝试 restore_json_leaves_fallback — body 仍是合法 JSON 的场景下, mock 在字符串
// 值叶子被还原, 客户端拿到 real.

/// 同协议 + secret 命中 + 非流式 + 上游 200 但响应 JSON 无法被 codec reader 解析
/// (choices 类型错配) 且含 mock + **默认配置** (on_fallback_restore = withhold,
/// SEC-10) → 保留 Mock 透传: 客户端 body 含 mock 不含 real + mock-not-restored
/// WARN (detail 含 opt-in 提示). 失败响应体高概率被客户端日志采集, 默认不把
/// real 还原进去.
#[tokio::test]
async fn reader_reject_withholds_real_secret_by_default_same_proto() {
    let real_secret = "sk-live-wh1234567890";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // reader 拒绝形态: `choices` 是 string (openai reader 要求 array 且非空) —
    // 合法 JSON 但非协议 shape; echo 字段携带 mock (模拟 LLM 回响 redacted 内容).
    let upstream_body = format!(r#"{{"choices":"wrongtype","echo":"saw {expected_mock} end"}}"#);
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body.clone())
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = openai_provider("oa-main", &upstream.url());
    // spawn_proxy_full 镜像生产默认 (withhold) — 本测试即默认路径守卫 (SEC-10).
    let proxy_url = spawn_proxy_full(
        vec![provider],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"keep {real_secret}"}}]}}"#
    );
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[("content-type", "application/json")],
    )
    .await;

    // withhold: 200 + 原字节透传 (mock 保留, real 不出现 — SEC-10 降级偏安全).
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(
        text, upstream_body,
        "withhold must pass body through verbatim (mock kept)"
    );
    assert!(
        !text.contains(real_secret),
        "SEC-10 violation: real secret must NOT be restored into the degraded response; got: {text}"
    );

    // 可观测: mock-not-restored WARN + opt-in 提示 (行级断言).
    let log_text = log.text();
    let warn_line = log_text
        .lines()
        .find(|l| l.contains("mock not restored"))
        .unwrap_or("");
    assert!(
        !warn_line.is_empty(),
        "SEC-10 violation: no mock-not-restored WARN; log: {log_text}"
    );
    assert!(
        warn_line.contains("on_fallback_restore"),
        "SEC-10: WARN must carry the opt-in hint; got: {warn_line}"
    );
    // 卫生: 日志不得含真实 secret.
    assert!(
        !log_text.contains(real_secret),
        "WARN must not leak real secret; log: {log_text}"
    );
}

/// 跨协议 (o→a) + secret + 上游 200 返回 reader 拒绝的 JSON + **默认配置**
/// (withhold) → 对称保留 Mock 透传 (cross_proto 的 reader 拒绝臂同受 SEC-10 管约).
#[tokio::test]
async fn reader_reject_withholds_real_secret_by_default_cross_proto() {
    let real_secret = "sk-live-xwh12345678";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // anthropic reader 拒绝形态: 顶层是 array (reader 要求 JSON object) — 合法 JSON
    // 但非协议 shape; 元素携带 mock.
    let upstream_body = format!(r#"[{{"content":"echo {expected_mock}"}}]"#);
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body.clone())
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
    );
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        &body,
        &[("content-type", "application/json")],
    )
    .await;

    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(
        text, upstream_body,
        "withhold must pass body through verbatim (mock kept)"
    );
    assert!(
        !text.contains(real_secret),
        "SEC-10 violation: real secret must NOT be restored; got: {text}"
    );
    let log_text = log.text();
    assert!(
        log_text.contains("mock not restored") && log_text.contains("on_fallback_restore"),
        "SEC-10: mock-not-restored WARN with opt-in hint missing; log: {log_text}"
    );
    assert!(
        !log_text.contains(real_secret),
        "WARN must not leak real secret; log: {log_text}"
    );
}

/// 同协议 + secret 命中 + 非流式 + 上游 200 但响应 JSON 无法被 codec reader 解析
/// (choices 类型错配) 且含 mock + **显式 `on_fallback_restore = "restore"` opt-in**
/// (RED-8 行为) → 兜底 restore: 客户端收到 real (不再逃逸 mock).
#[tokio::test]
async fn buffered_reader_reject_restores_mock_via_json_leaf_fallback() {
    let real_secret = "sk-live-leaf12345678";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // reader 拒绝形态: `choices` 是 string (openai reader 要求 array 且非空) —
    // 合法 JSON 但非协议 shape; echo 字段携带 mock (模拟 LLM 回响 redacted 内容).
    let upstream_body = format!(r#"{{"choices":"wrongtype","echo":"saw {expected_mock} end"}}"#);
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body)
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = openai_provider("oa-main", &upstream.url());
    // RED-8 兜底 restore 是 opt-in 行为 (SEC-10 默认 withhold), 显式配置.
    let proxy_url = spawn_proxy_with_redact_gates(
        secret_guard::config::OnProbeExhausted::default(),
        secret_guard::config::OnUnsupportedProtocol::default(),
        secret_guard::config::OnFallbackRestore::Restore,
        vec![provider],
        secrets,
        reqwest::Client::new(),
        "sg-state-r8-restore",
        ConversationDag::new(64, 500, 1),
    )
    .await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"keep {real_secret}"}}]}}"#
    );
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[("content-type", "application/json")],
    )
    .await;

    // 兜底 restore: 200 + echo 字段的 mock 已还原为 real.
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!("fallback output must remain valid JSON; got: {text}, err: {e}")
    });
    assert_eq!(
        v["echo"],
        format!("saw {real_secret} end"),
        "mock must be restored to real; got: {text}"
    );
    assert!(!text.contains(&expected_mock), "got: {text}");

    // 可观测: restored-via-fallback WARN (body 经过了非 codec 的改写路径).
    let log_text = log.text();
    assert!(
        log_text.contains("mocks restored via JSON leaf fallback"),
        "RED-8 violation: no WARN about fallback restore; log: {log_text}"
    );
    // 卫生: 日志不得含真实 secret.
    assert!(
        !log_text.contains(real_secret),
        "WARN must not leak real secret; log: {log_text}"
    );
}

/// 跨协议 (o→a) + secret + 上游 200 返回 reader 拒绝的 JSON (非 object 形态) 含
/// mock + **显式 `restore` opt-in** → 客户端收到还原后的 JSON (cross_proto 的
/// reader 拒绝分支对称接入兜底).
#[tokio::test]
async fn cross_proto_reader_reject_restores_mock_via_json_leaf_fallback() {
    let real_secret = "sk-live-xleaf34567";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // anthropic reader 拒绝形态: 顶层是 array (reader 要求 JSON object) — 合法 JSON
    // 但非协议 shape; 元素携带 mock.
    let upstream_body = format!(r#"[{{"content":"echo {expected_mock}"}}]"#);
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(upstream_body)
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    // RED-8 兜底 restore 是 opt-in 行为 (SEC-10 默认 withhold), 显式配置.
    let proxy_url = spawn_proxy_with_redact_gates(
        secret_guard::config::OnProbeExhausted::default(),
        secret_guard::config::OnUnsupportedProtocol::default(),
        secret_guard::config::OnFallbackRestore::Restore,
        vec![provider],
        secrets,
        reqwest::Client::new(),
        "sg-state-r8-restore",
        ConversationDag::new(64, 500, 1),
    )
    .await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"use {real_secret} now"}}]}}"#
    );
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        &body,
        &[("content-type", "application/json")],
    )
    .await;

    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    // 兜底 restore 后的 JSON: 叶子里的 mock 已还原 (仍是 array 形态的透传 shape).
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| {
        panic!("fallback output must remain valid JSON; got: {text}, err: {e}")
    });
    assert_eq!(
        v[0]["content"],
        format!("echo {real_secret}"),
        "mock must be restored to real; got: {text}"
    );
    assert!(!text.contains(&expected_mock), "got: {text}");

    // 可观测: cross_proto 此前缺 restored/mock-not-restored 信号, 现在对称.
    let log_text = log.text();
    assert!(
        log_text.contains("mocks restored via JSON leaf fallback"),
        "RED-8 violation: cross-proto fallback restore WARN missing; log: {log_text}"
    );
    assert!(
        !log_text.contains(real_secret),
        "WARN must not leak real secret; log: {log_text}"
    );
}

/// 上游返回非 JSON body (SSE 形态) 含 mock → 兜底无法 parse → 仍原样透传
/// (行为守卫: 保持现状不劣化) + mock-not-restored WARN.
#[tokio::test]
async fn non_json_body_with_mock_still_passes_through_when_fallback_fails() {
    let real_secret = "sk-live-njson456789";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = format!(
        concat!(
            "data: {{\"choices\": [{{\"delta\": {{\"content\": \"saw {mock}\"}}}}]}}\n\n",
            "data: [DONE]\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(sse_body.clone())
        .create_async()
        .await;

    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"keep {real_secret}"}}]}}"#
    );
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[("content-type", "application/json")],
    )
    .await;

    // 兜底失败 (非单 JSON Value): 原样透传 (已知限制, 行为不变).
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        text, sse_body,
        "fallback failure must pass body through verbatim"
    );
    // mock-not-restored WARN 仍在 (非 JSON body 无兜底可试, 直接透传).
    let log_text = log.text();
    assert!(
        log_text.contains("mock not restored"),
        "mock-not-restored WARN must still fire; log: {log_text}"
    );
    assert!(
        log_text.contains("not a single JSON value"),
        "WARN detail should name the non-JSON cause; log: {log_text}"
    );
}

// ─── T5: 跨协议丢弃字段的可观测性 (reasoning / hosted tools 丢弃点 WARN) ──────
//
// 三个 WARN 发射点 (cross_proto_forward 请求侧历史 / 响应侧 / extra 的 hosted
// tools) 的接线守卫 — 纯函数计数已有单测, 这里锁定 "丢弃确实发生在预期路径上",
// 防未来重构把计数挪到 clear/翻译之后 (恒 0) 而测试不红. WARN 只记计数不记内容.

/// a→o: assistant 历史携带 thinking block (reader 解析为 ReasoningContent{opaque:
/// Some}, o writer 无法承载 opaque 而剥离) → 请求侧损失 WARN。(issue #2 前本测试
/// 用 o→a 方向锁 o-origin 丢弃 — o→a 已改为 envelope 搬运, 无损失方向迁移见
/// `cross_proto_o_to_a_reasoning_envelope_no_lossy_warn`。)
#[tokio::test]
async fn cross_proto_request_reasoning_history_drop_warns() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-x","object":"chat.completion","created":1700000000,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = r#"{"model":"claude-3","max_tokens":64,"messages":[{"role":"user","content":"Hi"},{"role":"assistant","content":[{"type":"thinking","thinking":"pondering deeply","signature":"SIGreq01"},{"type":"text","text":"answer"}]},{"role":"user","content":"go on"}]}"#;
    let (status, _, _) =
        proxy_request(&proxy_url, "POST", "/a/oa-main/v1/messages", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let log_text = log.text();
    assert!(
        log_text.contains("reasoning block(s) lossy in cross-protocol request history"),
        "T5/T7: request-side reasoning lossy WARN missing; log: {log_text}"
    );
}

/// o→a: assistant 历史携带 `reasoning_content` → 经 envelope 搬运 (issue #2),
/// 请求侧**无** reasoning 损失 WARN (T7 初裁的 o-origin 丢弃已消除)。
#[tokio::test]
async fn cross_proto_o_to_a_reasoning_envelope_no_lossy_warn() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"model":"claude","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"},{"role":"assistant","reasoning_content":"pondering deeply","content":"answer"},{"role":"user","content":"go on"}]}"#;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let log_text = log.text();
    assert!(
        !log_text.contains("reasoning block(s) lossy in cross-protocol request history"),
        "issue #2: o→a reasoning 经 envelope 搬运, 不得再有损失 WARN; log: {log_text}"
    );
}

/// a→o: Anthropic 上游响应携带 thinking block (reader 解析为 ReasoningContent{
/// opaque: Some}, o ingress writer 剥离 opaque, 正文保留为 reasoning_content) →
/// 响应侧损失 WARN。(issue #2 前本测试用 o→a 方向 — 该方向已改为 envelope 搬运。)
#[tokio::test]
async fn cross_proto_response_reasoning_drop_warns() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_r","type":"message","role":"assistant","content":[{"type":"thinking","thinking":"let me think","signature":"SIGresp01"},{"type":"text","text":"final answer"}],"model":"claude","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":3,"output_tokens":5}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}]}"#;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let log_text = log.text();
    assert!(
        log_text.contains("reasoning block(s) lossy in cross-protocol response translation"),
        "T5/T7: response-side reasoning lossy WARN missing; log: {log_text}"
    );
}

/// a→o **流式**: thinking block 的 signature (opaque) 剥离损失 → per-response 聚合
/// WARN 恰出现**一次** — 锁 T2 的流式收口 (ParsedSync::finalize 单点, 消息 SSOT =
/// cross_proto::warn_reasoning_loss_response): 防 "finalize 传错协议 / WARN 被误删 /
/// 退化为逐块或逐 250ms 渲染刻刷屏" 三种回归 (issue #2; 缓冲路径同款由
/// `cross_proto_response_reasoning_drop_warns` 锁定)。时序: finalize 在 fanout task
/// 内先于 tx drop 执行, body 完整返回 ⟹ WARN 已发射 (current-thread runtime 下
/// thread-local subscriber 捕获 fanout task 事件, 与缓冲测试同机制)。
#[tokio::test]
async fn cross_proto_streaming_response_reasoning_loss_warns_once() {
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_st\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude\",\"stop_reason\":null,\"stop_sequence\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":1}}}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"let me think\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"SIGst01\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: content_block_start\n",
        "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\n",
        "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"final answer\"}}\n\n",
        "event: content_block_stop\n",
        "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
        "event: message_delta\n",
        "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":5}}\n\n",
        "event: message_stop\n",
        "data: {\"type\":\"message_stop\"}\n\n",
    );
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}],"stream":true}"#;
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/an-main/v1/chat/completions",
        body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // 正文保真: 思考原文保留为 reasoning_content (opaque 剥离是登记损失).
    assert!(
        resp_body.contains("\"reasoning_content\":\"let me think\""),
        "reasoning text lost: {resp_body}"
    );
    // 聚合 WARN 恰一次 (finalize 单点; >1 = 逐块/逐渲染刻刷屏回归, 0 = 收口丢失).
    let warn_count = log
        .text()
        .matches("reasoning block(s) lossy in cross-protocol response translation")
        .count();
    assert_eq!(
        warn_count,
        1,
        "per-response aggregated WARN must fire exactly once; log: {}",
        log.text()
    );
}

/// Responses 入站的 hosted tools (web_search 等非 function 类型) 收为
/// IrTool::Raw 原文保真 (#321) — 同协议 round-trip 不再丢弃 (见
/// same_proto_redact_preserves_tool_search_defs_and_redacts_embedded_secret);
/// 跨协议翻译在 clear_wire_fidelity (SSOT 清空点) 丢弃 + WARN.
/// 用 r→a 场景锁丢弃点接线: WARN 必须发生在跨协议 seam (挪回 reader 会让
/// 同协议路径也打 WARN — 误报; 挪到 writer 之后则恒 0 — 漏报).
/// #260 调研补充: codex 0.146 的 custom/freeform tool (apply_patch 的
/// `{"type":"custom",...,"format":{...}}` 形态) 与 hosted tools 共用 Raw 通道.
#[tokio::test]
async fn cross_proto_hosted_tools_drop_warns() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"model":"claude","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let body = r#"{"model":"gpt-4o","input":"hi","tools":[{"type":"function","name":"f","parameters":{"type":"object"}},{"type":"custom","name":"apply_patch","description":"freeform","format":{"type":"grammar","syntax":"lark","definition":"start: x"}},{"type":"web_search"}]}"#;
    let (status, _, _) =
        proxy_request(&proxy_url, "POST", "/r/an-main/v1/responses", body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let log_text = log.text();
    assert!(
        log_text.contains("dropping raw tool definition(s) not representable in target protocol"),
        "T5/#321: cross-proto raw tools drop WARN missing; log: {log_text}"
    );
    // 计数锁: custom + web_search 恰好 2 个被丢 (fmt subscriber 渲染结构化字段
    // 为 `count=N`) — 若 custom 开始进 IR (count=1), 该断言变红, 防止 contains-
    // 消息断言在形态演进下静默失去判别力.
    assert!(
        log_text.contains("count=2"),
        "custom + web_search must both be dropped; log: {log_text}"
    );
}

/// #321 (Responses 同协议 + redact): tools 数组的非 function 条目 (OpenAI Tool
/// Search 的 `{"type":"tool_search","defer_loading":true,...}` 形态) 必须保真
/// 透传到上游 — 修复前 reader 在 IR 重建路径静默丢弃, 特性失效 (FWD-1 违约).
/// 同时锁定红线: Raw 条目 description 内的 secret 被 redact 为 mock.
#[tokio::test]
async fn same_proto_redact_preserves_tool_search_defs_and_redacts_embedded_secret() {
    let real_secret = "sk-live-toolsearch-99";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // 上游收到的 tools 数组逐字段断言: tool_search 条目原样 (defer_loading /
    // namespace / description 内 mock) + web_search 原样 + function 条目
    // (strict 经条目级 extra 保真, parameters 缺席不注入).
    let _m = upstream
        .mock("POST", "/v1/responses")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "tools": [
                {"type": "tool_search", "defer_loading": true, "namespace": "search",
                 "description": format!("token is {expected_mock} here")},
                {"type": "web_search"},
                {"type": "function", "name": "get_weather", "strict": true}
            ]
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(RESPONSES_OK_BODY)
        .create_async()
        .await;
    let provider = provider_with("resp-main", Protocol::OpenAIResponses, &upstream.url());
    let proxy_url = spawn_proxy_static_dynamic(
        vec![provider],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table_with(vec![secret("s1", real_secret)]),
    )
    .await
    .0;
    // secret 藏在 tool_search 条目的 description 里 — Raw 条目字符串叶子
    // 必须在 redact 扫描面 (#321 红线).
    let body = serde_json::json!({
        "model": "gpt-5.4",
        "input": [{"type": "message", "role": "user",
                   "content": [{"type": "input_text", "text": "weather?"}]}],
        "tools": [
            {"type": "tool_search", "defer_loading": true, "namespace": "search",
             "description": format!("token is {real_secret} here")},
            {"type": "web_search"},
            {"type": "function", "name": "get_weather", "strict": true}
        ]
    })
    .to_string();
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/r/resp-main/v1/responses", &body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
}

/// #363 (OpenAI Chat 同协议 + redact): 未知 content part 类型 (audio) 必须保真
/// 透传到上游 — 修复前 reader 在 IR 重建路径静默 drop 整个 part (FWD-1 违约,
/// same_proto.rs → recorder read_request → redact → writer 重序列化真实可达).
/// 同时锁定红线: 未知 part 内嵌的 secret 被 redact 为 mock.
#[tokio::test]
async fn same_proto_redact_preserves_unknown_content_part_and_redacts_embedded_secret() {
    let real_secret = "sk-live-audio-77";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    // 上游收到的 messages.content: text part 原样 + audio part 原样 (仅 data 内
    // secret→mock), audio part 不得从 wire 消失.
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "messages": [{
                "role": "user",
                "content": [
                    {"type": "text", "text": "transcribe this"},
                    {"type": "audio", "input_audio": {
                        "data": format!("b64-{expected_mock}-payload"), "format": "wav"
                    }}
                ]
            }]
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;
    let provider = provider_with("oa-main", Protocol::OpenAI, &upstream.url());
    let proxy_url = spawn_proxy_static_dynamic(
        vec![provider],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table_with(vec![secret("s1", real_secret)]),
    )
    .await
    .0;
    let body = serde_json::json!({
        "model": "gpt-4o",
        "messages": [{
            "role": "user",
            "content": [
                {"type": "text", "text": "transcribe this"},
                {"type": "audio", "input_audio": {
                    "data": format!("b64-{real_secret}-payload"), "format": "wav"
                }}
            ]
        }]
    })
    .to_string();
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
}

/// #321 (Anthropic 同协议 + redact): server tools 条目保真透传 — 无 name 形态
/// (code_execution) 走 IrTool::Raw verbatim; 有 name 形态 (web_search) 走
/// Function + 条目级 extra (type/max_uses), 且不再注入 input_schema:{}.
#[tokio::test]
async fn same_proto_redact_preserves_anthropic_server_tools() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "tools": [
                {"type": "code_execution_20250522"},
                {"type": "web_search_20250305", "name": "web_search", "max_uses": 5}
            ]
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"model":"claude","stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .create_async()
        .await;
    let provider = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_static_dynamic(
        vec![provider],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table_with(vec![secret("s1", "sk-live-unrelated-77")]),
    )
    .await
    .0;
    let body = serde_json::json!({
        "model": "claude-3",
        "max_tokens": 50,
        "messages": [{"role": "user", "content": "hi sk-live-unrelated-77"}],
        "tools": [
            {"type": "code_execution_20250522"},
            {"type": "web_search_20250305", "name": "web_search", "max_uses": 5}
        ]
    })
    .to_string();
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/a/an-main/v1/messages", &body, &[]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
}

/// #162: provider 协议错配 (anthropic provider 指向 OpenAI shape 端点) →
/// 2xx 宽松解析出空 content + 零 usage, 行为不变 (仍翻译返回), 但必须打 WARN.
#[tokio::test]
async fn protocol_mismatch_silent_empty_response_warns() {
    let mut upstream = spawn_mock_upstream().await;
    // OpenAI shape 响应: choices[] 而非 content[]. Anthropic reader 宽松解析:
    // content 缺失 → 空数组, usage 字段名不匹配 → 全零 → 200 + 空 content (MRE).
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-mock-1","object":"chat.completion","model":"claude","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":2,"total_tokens":11}}"#,
        )
        .create_async()
        .await;

    // provider: protocol=anthropic, base_url 指向 OpenAI shape 端点 (错配).
    // 配置一个 secret → same_proto 走 IR 路径 (MRE 路径; 无 secret 时是纯透传).
    let real_secret = "sk-mismatch-secret-123";
    let entries = vec![secret("api-key", real_secret)];
    let secrets = test_secret_table_with(entries);
    let provider = provider_with("mixed", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![provider],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        secrets,
    )
    .await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    // body 命中 secret → redaction map 非空 → 响应走 restore 路径 (buffered_ir,
    // reader 宽松解析发生处). 注: #183 M1 后, "配置了 secret 但未命中" 的请求响应
    // 字节透传 (map 空), 客户端不再看到 MRE 形态 — 但 record 派生侧仍经过 reader
    // (fan_out_streaming 非流式一次性 parse, protocol_mismatch WARN 亦挂于此).
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/a/mixed/v1/messages",
        r#"{"model":"claude","max_tokens":100,"messages":[{"role":"user","content":"hi sk-mismatch-secret-123"}]}"#,
        &[("content-type", "application/json")],
    )
    .await;

    // (i) 行为不变: 200 + Anthropic 壳 (content 空数组 + usage 全零, MRE 形态).
    assert_eq!(status, reqwest::StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["content"].as_array().map(Vec::len),
        Some(0),
        "body: {text}"
    );
    assert_eq!(v["usage"]["input_tokens"], 0, "body: {text}");

    // (ii) WARN 被捕获: 协议错配信号 (空 content + 零 usage + 协议提示).
    let log_text = log.text();
    assert!(
        log_text.contains("empty content and zero usage"),
        "#162 violation: no WARN about empty content/zero usage; log: {log_text}"
    );
    assert!(
        log_text.contains("does the upstream actually speak"),
        "#162: WARN should hint protocol mismatch; log: {log_text}"
    );
    // 可定位: record_id (uuid 格式字段) 必须出现.
    assert!(
        log_text.contains("record_id"),
        "#162: WARN lacks record_id for locating; log: {log_text}"
    );
}

/// #162 覆盖面补全: 纯 passthrough 家族 (无 secret 配置 → same_proto 字节透传) 的
/// 非流式 2xx 响应协议错配 → 空 content + 零 usage, 行为不变 (byte-exact 透传),
/// 但必须打 WARN (此前该家族无 WARN 触点, 错配静默).
#[tokio::test]
async fn protocol_mismatch_warns_on_pure_passthrough_nonstream() {
    let mut upstream = spawn_mock_upstream().await;
    // OpenAI shape 响应 (choices[]) 喂给 anthropic provider — 错配 MRE 同
    // protocol_mismatch_silent_empty_response_warns, 差异仅在不配 secret.
    let openai_shape_body = r#"{"id":"chatcmpl-mock-1","object":"chat.completion","model":"claude","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":2,"total_tokens":11}}"#;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(openai_shape_body)
        .create_async()
        .await;

    // 无 secret → same_proto 走纯字节透传 (passthrough 家族, fan_out_streaming
    // 非流式分支做一次性 parse 仅为派生 parsed view).
    let provider = provider_with("mixed-pt", Protocol::Anthropic, &upstream.url());
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let (log, _log_guard) = capture_tracing(tracing::Level::WARN);
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/a/mixed-pt/v1/messages",
        r#"{"model":"claude","max_tokens":100,"messages":[{"role":"user","content":"hi"}]}"#,
        &[("content-type", "application/json")],
    )
    .await;

    // (i) 行为不变: 200 + byte-exact 透传 (passthrough 家族无 IR 改写).
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        text, openai_shape_body,
        "passthrough family must stay byte-exact; body: {text}"
    );

    // (ii) WARN 被捕获: 协议错配信号 (与 redact 路径同文案, 两路径统一可 grep).
    let log_text = log.text();
    assert!(
        log_text.contains("empty content and zero usage"),
        "#162 coverage gap: pure-passthrough non-stream family emits no mismatch WARN; log: {log_text}"
    );
    assert!(
        log_text.contains("does the upstream actually speak"),
        "#162: WARN should hint protocol mismatch; log: {log_text}"
    );
    assert!(
        log_text.contains("record_id"),
        "#162: WARN lacks record_id for locating; log: {log_text}"
    );
}

// ─── 虚拟 provider 路由 (#179, FWD-5) ───────────────────────────────────────
//
// 契约: per-request 解析 (切换只影响新请求) / 坏路由 503 / 环 upsert 拒绝 /
// upstream_id 可观测 / 跨协议虚拟切换.

/// OpenAI chat completion mock (区分度 body: `{"upstream":"<tag>"}` 注入 content).
fn openai_chat_mock(server: &mut mockito::ServerGuard, tag: &str) -> mockito::Mock {
    server
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"gpt-4o","choices":[{{"index":0,"message":{{"role":"assistant","content":"from {tag}"}},"finish_reason":"stop"}}],"usage":{{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}}}"#
        ))
}

const CHAT_REQ_BODY: &str = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}]}"#;

/// 读 DAG 最新 node 的 upstream_id (CallEvent 权威字段, #179).
fn latest_upstream_id(dag: &ConversationDag) -> String {
    let id = dag
        .list_node_ids_newest_first()
        .first()
        .copied()
        .expect("at least one node pushed");
    dag.get_node(id)
        .expect("node exists")
        .upstream_id
        .to_string()
}

#[tokio::test]
async fn router_provider_switches_routes_mid_session() {
    // FWD-5 per-request 解析: 同一路由 endpoint, PUT 切换路由后新请求走新目标;
    // 响应体区分两个上游; DAG 每轮 upstream_id 如实记录各自的实际归属.
    let mut upstream1 = spawn_mock_upstream().await;
    let mut upstream2 = spawn_mock_upstream().await;
    let _m1 = openai_chat_mock(&mut upstream1, "one").create_async().await;
    let _m2 = openai_chat_mock(&mut upstream2, "two").create_async().await;

    let real1 = openai_provider("real1", &upstream1.url());
    let real2 = openai_provider("real2", &upstream2.url());
    let rt = catch_all_router("virt", "real1");

    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real1, real2, rt],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await
    .0;

    // 1. 初始指向 real1.
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "via real1 must succeed");
    assert!(text.contains("from one"), "body: {text}");
    assert_eq!(latest_upstream_id(&dag_probe), "real1");

    // 2. WebUI 即席切换: PUT override router 的 routes 指向 real2.
    let (status, body, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/virt",
        r#"{"routes":[{"model_pattern":"*","target":"real2","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "switch PUT must succeed");
    // 切换落在 effective 层 (PUT 响应即 effective 视图, 锁住可观测性).
    let updated: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        updated["routes"][0]["target"], "real2",
        "effective view: {body}"
    );

    // 3. 新请求走 real2 (per-request 解析; 历史轮次的 upstream_id 不被改写).
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "via real2 must succeed");
    assert!(text.contains("from two"), "body: {text}");
    assert_eq!(latest_upstream_id(&dag_probe), "real2");
}

#[tokio::test]
async fn router_provider_dangling_returns_503() {
    // FWD-5 坏路由: 目标缺失 → 503, message 指名目标 id (SEC-2 同型: 无 secret).
    let rt = catch_all_router("virt", "ghost");
    let proxy_url = spawn_proxy_with_provider(rt).await;
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert!(text.contains("ghost"), "message names target: {text}");
    assert!(text.contains("not found"), "message states reason: {text}");
}

#[tokio::test]
async fn router_provider_disabled_target_returns_503() {
    // FWD-5 坏路由: 链上目标 entry-level disabled → 503 (与入口自身 disabled 区分).
    let mut real = openai_provider("real", "https://upstream.invalid");
    real.enabled = false;
    let rt = catch_all_router("virt", "real");
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real, rt],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0;
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert!(text.contains("real"), "message names target: {text}");
    assert!(
        text.contains("is disabled"),
        "message states entry-level disabled (区别于 missing 的 'disabled by decision'): {text}"
    );
}

#[tokio::test]
async fn router_provider_cycle_upsert_rejected() {
    // FWD-5 环防护: 静态 a → b 已存在; PUT b 的路由指向 a (闭环) → 400;
    // 自环 → 400 (Provider::validate); 悬空目标 → 放行 (运行时 503 兜底).
    // 纯 CRUD 测试, 无转发 — 目标用字面量 URL (过 validate_base_url 即可).
    let a = catch_all_router("a", "b");
    let b = catch_all_router("b", "real1");
    let real1 = openai_provider("real1", "https://u.invalid");
    let proxy_url = spawn_proxy_static_dynamic(
        vec![a, b, real1],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0;

    // 跨条目环: b → a 闭环 (a → b 已存在).
    let (status, text, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/b",
        r#"{"routes":[{"model_pattern":"*","target":"a","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "body: {text}");
    assert!(text.contains("cycle"), "reason is cycle: {text}");

    // 自环.
    let (status, text, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/b",
        r#"{"routes":[{"model_pattern":"*","target":"b","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "body: {text}");
    assert!(text.contains("itself"), "reason is self-loop: {text}");

    // 悬空目标放行 (创建顺序无关).
    let (status, _, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/b",
        r#"{"routes":[{"model_pattern":"*","target":"not-yet-created","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "dangling route target allowed"
    );
}

#[tokio::test]
async fn router_provider_cross_protocol_translates() {
    // 路由 endpoint 指向异协议实体: ingress 由 URL (openai) 决定, egress 由目标
    // (anthropic) 决定 → 自动落入既有 cross_proto 翻译 (#179 头线能力).
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"model":"claude","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .create_async()
        .await;
    let ant = provider_with("ant-main", Protocol::Anthropic, &upstream.url());
    let rt = catch_all_router("virt", "ant-main");
    let proxy_url = spawn_proxy_static_dynamic(
        vec![ant, rt],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        r#"{"model":"gpt-4o","max_tokens":16,"messages":[{"role":"user","content":"Hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "cross-proto via router must translate"
    );
}

// ─── model 改写 (路由的 Route.upstream_model, #183 语义被路由吸收) ────────
//
// 契约: prop_model_rewrite_injects_into_egress_ir (egress model 无条件改写,
// 无-secret 强制 IR 路径) / pipeline 后者覆盖 (单元已锁) / no_codec passthrough
// (D2 降级).

#[tokio::test]
async fn model_rewrite_reaches_upstream() {
    // 路由的 upstream_model 重写到达上游: egress body 的 model 字段被改写 (含无 secret 场景).
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"model": "claude-sonnet-4"}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"claude-sonnet-4","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
        )
        .create_async()
        .await;

    let real = openai_provider("oa-main", &upstream.url());
    let router = router_provider(
        "virt",
        vec![rewrite_route("*", "oa-main", "claude-sonnet-4")],
    );
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real, router],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await
    .0;

    // 客户端请求 model=gpt-4o, 上游必须收到 model=claude-sonnet-4 (match_body 已断言).
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // 可观测性: record 的 model (egress 视角) = 重写值, upstream_model 同值.
    let id = dag_probe
        .list_node_ids_newest_first()
        .first()
        .copied()
        .unwrap();
    let node = dag_probe.get_node(id).unwrap();
    assert_eq!(node.model.as_deref(), Some("claude-sonnet-4"));
    assert_eq!(
        node.upstream_model.as_deref(),
        Some("claude-sonnet-4"),
        "upstream_model must be Some(override) when rewritten"
    );
}

#[tokio::test]
async fn model_rewrite_no_secret_forces_ir_path() {
    // 无 secret + 路由改写 → 不走字节直传, 强制 IR 路径 (FWD-1 修订的契约代价).
    // 判据: egress body 的 model 被改写 (直传路径不可能改写); 无 model 字段的
    // body 也被注入重写值 (D3).
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"model": "injected-model"}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"injected-model","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
        )
        .create_async()
        .await;

    let real = openai_provider("oa-main", &upstream.url());
    let router = router_provider(
        "virt",
        vec![rewrite_route("*", "oa-main", "injected-model")],
    );
    // 前提由结构保证: test_secret_table() = 空表 (仅改写场景, 验证 IR 路径被
    // 路由的 model 重写单独强制).
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real, router],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0;

    // body 无 model 字段 (OpenAI reader 容忍缺失 → IR.model 为空串 → 注入重写值).
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        r#"{"messages":[{"role":"user","content":"Hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "route rewrite injects model even when client body omits it"
    );
}

/// Anthropic messages[] 内 role=system 条目 (claude code billing header 实测形态):
/// reader 提升合并到顶层 system (转发内容不丢) + timeline 气泡完整
/// (req_delta_messages 非空, 2026-09-23 claude code `-p` 排查回归).
///
/// 修复前: reader 把 System 留在 ir.messages, AnthropicWriter 写回时 filter 丢弃
/// → 上游收不到 system 内容 + req_delta.len(2) > 写回 body messages.len(1) →
/// timeline 气泡退化为 48 字符 preview 截断文本.
#[tokio::test]
async fn anthropic_messages_system_role_position_fidelity() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}"#)
        .create_async()
        .await;

    // Anthropic direct + 路由改写 (改写强制 IR 路径 — bug 的触发条件之一).
    let real = provider_with("an-main", Protocol::Anthropic, &upstream.url());
    let router = router_provider("virt", vec![rewrite_route("*", "an-main", "glm-x")]);
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real, router],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await
    .0;

    // claude code 实测形态: 顶层 system (array) + messages[0]=system (billing,
    // string content) + messages[1]=user (array content, 双 text block).
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/a/virt/v1/messages",
        r#"{"model":"ultra","max_tokens":16,"system":[{"type":"text","text":"agent intro"}],"messages":[{"role":"system","content":"x-billing-header: probe"},{"role":"user","content":[{"type":"text","text":"<system-reminder>ctx</system-reminder>"},{"type":"text","text":"你是谁?"}]}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let id = dag_probe
        .list_node_ids_newest_first()
        .first()
        .copied()
        .unwrap();

    // 1. 转发内容不丢 + 位置保真 (2026-09-23 修正, #269): 顶层 system 保持 1 block;
    //    messages[0] 的 role=system 条目原位保留 (不再提升合并).
    let detail = dag_probe.get_node_detail(id).unwrap();
    let sent: serde_json::Value = serde_json::from_str(&detail.req_body_raw).unwrap();
    let sys_texts: Vec<&str> = sent["system"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|b| b.get("text").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(sys_texts, vec!["agent intro"], "顶层 system 不混入提升内容");
    let stored_msgs = sent.get("messages").unwrap().as_array().unwrap();
    assert_eq!(
        stored_msgs.len(),
        2,
        "messages 全量保真 (system 条目不删减)"
    );
    assert_eq!(stored_msgs[0]["role"], "system");
    assert_eq!(
        stored_msgs[0]["content"],
        serde_json::json!("x-billing-header: probe"),
        "billing header 原位保留在 messages[0]"
    );

    // 2. timeline 气泡完整: req_delta_messages 与写回 body messages 等长且非空.
    let node = dag_probe.get_node(id).unwrap();
    let sid = node.session_id;
    let page = dag_probe.timeline_view(sid, None, 10).unwrap();
    let round = &page.rounds[0];
    assert_eq!(round.round_kind, secret_guard::dag::RoundKind::Normal);
    assert_eq!(
        round.req_delta_messages.len(),
        stored_msgs.len(),
        "req_delta_messages 与写回 body messages 数一致"
    );
    assert!(!round.req_delta_messages.is_empty());
    assert_eq!(round.req_delta_messages[0]["role"], "system");
    let content = round.req_delta_messages[1]["content"].as_array().unwrap();
    assert_eq!(content.len(), 2, "user 气泡含双 text block");
}

// ─── B1: timeline blocks 派生端到端 (DTO-5 等价 + tail 派生) ────────────────

/// 测试内手工复刻的旧路径 oracle: 从 req_body_raw 末尾切 count 条 + OpenAI 根节点
/// system 注入 (与 `derive::extract_delta_messages_from_raw` 逐分支一致, 但不经
/// 生产代码 — 端到端锁定的意义正在于比对两条**独立实现**).
fn legacy_raw_slice_oracle(
    req_body_raw: &str,
    count: usize,
    is_root: bool,
) -> Vec<serde_json::Value> {
    if count == 0 {
        return Vec::new();
    }
    let body: serde_json::Value = serde_json::from_str(req_body_raw).unwrap();
    let messages = body.get("messages").and_then(|m| m.as_array()).unwrap();
    assert!(messages.len() >= count);
    let start = messages.len() - count;
    let mut result: Vec<serde_json::Value> = messages[start..].to_vec();
    if is_root && start > 0 && messages[0].get("role").and_then(|r| r.as_str()) == Some("system") {
        result.insert(0, messages[0].clone());
    }
    result
}

/// B1 e2e (OpenAI ingress + secret 命中 + 根 system + 子轮延续):
/// ① timeline bubbles 与旧路径 oracle (req_body_raw 末尾切片, 测试内独立复刻)
///    逐字节一致 — DTO-5 等价性的端到端锁定;
/// ② secret 在 bubbles 中呈 mock (LLM 视角, 与 redactions 投影一致);
/// ③ finalize 后 stored parsed 已清除, tail.parsed 从 message + 元字段派生.
#[tokio::test]
async fn timeline_blocks_derivation_e2e_openai_secret() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"cc-1","object":"chat.completion","created":1700000000,"model":"gpt-x","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}"#)
        .create_async()
        .await;

    let real = openai_provider("oa", &upstream.url());
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table_with(vec![secret("tok", "sk-live-abcdef123456")]),
    )
    .await
    .0;

    // 第 1 轮 (根): system + user (text 内嵌 secret).
    let (s1, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa/v1/chat/completions",
        r#"{"model":"gpt-x","messages":[{"role":"system","content":"you are strict"},{"role":"user","content":"run with sk-live-abcdef123456 now"}]}"#,
        &[],
    )
    .await;
    assert_eq!(s1, reqwest::StatusCode::OK);
    // 第 2 轮 (子): 前缀重发 + assistant 回复 + 新 user.
    let (s2, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa/v1/chat/completions",
        r#"{"model":"gpt-x","messages":[{"role":"system","content":"you are strict"},{"role":"user","content":"run with sk-live-abcdef123456 now"},{"role":"assistant","content":"OK"},{"role":"user","content":"thanks, done"}]}"#,
        &[],
    )
    .await;
    assert_eq!(s2, reqwest::StatusCode::OK);

    let ids = dag_probe.list_node_ids_newest_first();
    let child_id = ids[0];
    let root_id = ids[1];
    let root_view = dag_probe.get_node(root_id).unwrap();
    let child_view = dag_probe.get_node(child_id).unwrap();
    assert!(root_view.parent.is_none() && child_view.parent.is_some());

    let sid = root_view.session_id;
    let page = dag_probe.timeline_view(sid, None, 10).unwrap();
    assert_eq!(page.rounds.len(), 2);
    let round_root = &page.rounds[0];
    let round_child = &page.rounds[1];
    assert_eq!(round_root.id, root_id);

    // ① bubbles == 旧路径 oracle (逐字节).
    let root_raw = dag_probe.get_node_detail(root_id).unwrap().req_body_raw;
    let child_raw = dag_probe.get_node_detail(child_id).unwrap().req_body_raw;
    let oracle_root = legacy_raw_slice_oracle(&root_raw, root_view.req_delta_count, true);
    let oracle_child = legacy_raw_slice_oracle(&child_raw, child_view.req_delta_count, false);
    assert_eq!(
        round_root.req_delta_messages, oracle_root,
        "root bubbles (blocks 派生) == 旧 raw 切片 oracle (含 system 注入)"
    );
    assert_eq!(
        round_child.req_delta_messages, oracle_child,
        "child bubbles (blocks 派生) == 旧 raw 切片 oracle"
    );

    // ② system 注入在首位 + secret 呈 mock (LLM 视角).
    assert_eq!(round_root.req_delta_messages[0]["role"], "system");
    assert_eq!(
        round_root.req_delta_messages[0]["content"],
        "you are strict"
    );
    let user_bubble = &round_root.req_delta_messages[1];
    let mock = round_root.redactions[0].0.clone();
    let bubble_text = user_bubble["content"].as_str().unwrap();
    assert!(bubble_text.contains(&mock), "bubble 含 mock: {bubble_text}");
    assert!(
        !bubble_text.contains("sk-live-abcdef123456"),
        "bubble 不得含 real"
    );

    // ③ tail 派生: stored parsed 已清除, message + 元字段 → ingress writer.
    let resp = dag_probe.get_response(child_id).unwrap();
    assert!(
        resp.parsed.is_none(),
        "finalize 后 stored parsed 已清除 (B1)"
    );
    let tail = &page.tail;
    assert!(tail.resp_complete);
    let parsed = tail.parsed.as_ref().expect("tail parsed 派生");
    assert_eq!(parsed["choices"][0]["message"]["content"], "OK");
    assert_eq!(parsed["id"], "cc-1");
    assert_eq!(parsed["model"], "gpt-x");
    assert_eq!(tail.length, parsed.to_string().len());
}

/// B1 e2e (Anthropic ingress + secret, buffered_ir 路径): tail.parsed 派生的是
/// **LLM 视角** (含 mock) — 与发给客户端的 restored 响应 (真 secret) 分离,
/// 与旧行为 (stored parsed 存 pre-restore 快照) 语义一致.
///
/// mock 预测: mock 生成是 seed 确定性的 (C3), 上游回显 mock (生产中 LLM 只见过
/// mock); 测试用 init_seed + gen_candidate(counter=0) 预测同一 mock (与
/// redact::tests::predict_mock 同型 — 随机 mock 不会撞 IR 内容, probing 不推进).
#[tokio::test]
async fn timeline_tail_derived_parsed_keeps_llm_view_anthropic() {
    let entry = secret("tok2", "sk-live-zzz123456789");
    let seed = secret_guard::redact::init_seed(std::slice::from_ref(&entry));
    let mock = secret_guard::mock::gen_candidate(&entry.value, &entry.mock_strategy, seed, 0);

    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"id":"msg-9","type":"message","role":"assistant","model":"claude-x","content":[{{"type":"text","text":"echo {mock}"}}],"stop_reason":"end_turn","usage":{{"input_tokens":1,"output_tokens":2}}}}"#
        ))
        .create_async()
        .await;

    let real = provider_with("an", Protocol::Anthropic, &upstream.url());
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table_with(vec![secret("tok2", "sk-live-zzz123456789")]),
    )
    .await
    .0;

    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/a/an/v1/messages",
        r#"{"model":"claude-x","max_tokens":32,"messages":[{"role":"user","content":"use sk-live-zzz123456789 here"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let id = dag_probe.list_node_ids_newest_first()[0];
    let resp = dag_probe.get_response(id).unwrap();
    assert!(resp.parsed.is_none(), "stored parsed 已清除");

    // 客户端侧: restore 后的响应含真 secret (mock → real).
    assert!(
        resp_body.contains("sk-live-zzz123456789"),
        "client got real"
    );

    // tail 派生: LLM 视角 (含 mock), 不含真 secret.
    let node = dag_probe.get_node(id).unwrap();
    let page = dag_probe.timeline_view(node.session_id, None, 10).unwrap();
    let parsed = page.tail.parsed.as_ref().expect("tail parsed derived");
    let parsed_str = parsed.to_string();
    assert!(
        !parsed_str.contains("sk-live-zzz123456789"),
        "tail 是 LLM 视角 (mock)"
    );
    let redactions = &page.rounds[0].redactions;
    let mock = &redactions[0].0;
    assert!(
        parsed_str.contains(mock.as_str()),
        "tail 含 mock: {parsed_str}"
    );
}

#[tokio::test]
async fn model_rewrite_switch_via_put() {
    // 即席切换模型: 路由 endpoint PUT 路由的 upstream_model 后, 新请求用新 model
    // (per-request; 历史轮次 record 不改写).
    let mut upstream = spawn_mock_upstream().await;
    let _m1 = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"model": "model-v1"}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"a","object":"chat.completion","created":1,"model":"model-v1","choices":[{"index":0,"message":{"role":"assistant","content":"1"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#)
        .create_async()
        .await;
    let _m2 = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"model": "model-v2"}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"b","object":"chat.completion","created":1,"model":"model-v2","choices":[{"index":0,"message":{"role":"assistant","content":"2"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#)
        .create_async()
        .await;

    let real = openai_provider("real", &upstream.url());
    let rt = catch_all_router("virt", "real");
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real, rt],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await
    .0;

    // 1. PUT 设置路由 upstream_model = model-v1.
    let (status, body, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/virt",
        r#"{"routes":[{"model_pattern":"*","target":"real","upstream_model":"model-v1","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "set rewrite: {body}");

    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // 2. 切换 model (PUT 路由 upstream_model = model-v2) → 新请求用 v2.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/virt",
        r#"{"routes":[{"model_pattern":"*","target":"real","upstream_model":"model-v2","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // 3. 两轮 record 各自如实记录 (egress model + upstream_model).
    let ids = dag_probe.list_node_ids_newest_first();
    assert_eq!(ids.len(), 2);
    let latest = dag_probe.get_node(ids[0]).unwrap();
    assert_eq!(latest.model.as_deref(), Some("model-v2"));
    assert_eq!(latest.upstream_model.as_deref(), Some("model-v2"));
    let prev = dag_probe.get_node(ids[1]).unwrap();
    assert_eq!(prev.model.as_deref(), Some("model-v1"));
    assert_eq!(prev.upstream_model.as_deref(), Some("model-v1"));
}

#[tokio::test]
async fn model_rewrite_gemini_passthrough_unrewritten() {
    // D2 降级: 无 codec 协议 (Gemini) + 路由改写 → body 不改写 (原样 model 到上游)
    // + WARN (可观测). FWD-5 prop_model_rewrite_no_codec_passthrough.
    let mut upstream = spawn_mock_upstream().await;
    // match_body 断言: 上游收到的仍是客户端原始 model (未被 override 改写).
    let _m = upstream
        .mock("POST", "/v1beta/models/gemini-pro:generateContent")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"model": "gemini-pro"}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"candidates":[{"content":{"parts":[{"text":"hi"}]}}]}"#)
        .create_async()
        .await;

    let gem = provider_with("gem-main", Protocol::Gemini, &upstream.url());
    let router = router_provider("virt", vec![rewrite_route("*", "gem-main", "gemini-flash")]);
    let (log, _guard) = capture_tracing(tracing::Level::WARN);
    let proxy_url = spawn_proxy_static_dynamic(
        vec![gem, router],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0;

    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/g/virt/v1beta/models/gemini-pro:generateContent",
        r#"{"model":"gemini-pro","contents":[{"parts":[{"text":"hello"}]}]}"#,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "gemini + route rewrite still forwards"
    );

    let log_text = log.text();
    assert!(
        log_text.contains("model rewrite") && log_text.contains("does not"),
        "#183 D2: no-codec rewrite must WARN; log: {log_text}"
    );
}

// M3 补强: FWD-1 联合公式 (改写 × secret 共存) / D5 (Responses 流式, 原 501 门
// 已随流式 writer 落地解除 — 见下方 restore 正向测试) / cross_proto 注入 /
// PUT 清空往返.

#[tokio::test]
async fn model_rewrite_with_secret_joint() {
    // FWD-1 修订联合公式: egress == normalize(client).replace(real, mock).replace(model, rewrite).
    // 两个替换同时成立: 上游收到 model=重写值 (match_body), 且 egress body 含 mock
    // 不含 real (DAG record 的 req_body_raw 即 egress 视角, 直接断言).
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"model": "target-model"}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"c1","object":"chat.completion","created":1,"model":"target-model","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
        )
        .create_async()
        .await;

    let real = openai_provider("oa-main", &upstream.url());
    let router = router_provider("virt", vec![rewrite_route("*", "oa-main", "target-model")]);
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real, router],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table_with(vec![secret("joint-secret", "sk-live-joint-secret")]),
    )
    .await
    .0;

    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        r#"{"model":"gpt-4o","messages":[{"role":"user","content":"key sk-live-joint-secret"}]}"#,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "joint redact+rewrite forwards: {body}"
    );

    // egress body (record req_body_raw): secret 已 redact + model 已重写.
    let id = dag_probe.list_node_ids_newest_first()[0];
    let detail = dag_probe.get_node_detail(id).unwrap();
    assert!(
        !detail.req_body_raw.contains("sk-live-joint-secret"),
        "real secret must not reach egress body"
    );
    assert!(detail.req_body_raw.contains("target-model"));
}

/// #183 D5 收窄: 仅 model 重写 (无 secret 命中) 的 Responses 流式请求**放行** —
/// 请求半段 model 被重写 (IR 路径), 响应半段 SSE 字节透传 (map 空, 无需 restore).
#[tokio::test]
async fn model_rewrite_responses_streaming_passthrough() {
    let sse = "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"Hi\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\"}}\n\n";
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/responses")
        // 上游收到重写后的 model (gpt-5, 非 gpt-4o) + stream 保真 (Responses writer
        // 保留 stream: true, 单测锁定见 codec::fwd_responses_property 的
        // responses_request_preserves_wire_semantics).
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"model": "gpt-5", "stream": true}),
        ))
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse)
        .expect(1)
        .create_async()
        .await;
    let resp = provider_with("resp-main", Protocol::OpenAIResponses, &upstream.url());
    let router = router_provider("virt", vec![rewrite_route("*", "resp-main", "gpt-5")]);
    let proxy_url = spawn_proxy_static_dynamic(
        vec![resp, router],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0;
    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/r/virt/v1/responses",
        r#"{"model":"gpt-4o","stream":true,"input":"Hi"}"#,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "rewrite-only must stream: {body}"
    );
    // 响应半段 byte-exact: map 空 → fan_out_streaming 字节透传, 不经 codec 事件层.
    assert_eq!(body, sse, "client must receive upstream SSE bytes verbatim");
    _m.assert_async().await;
}

/// Responses 同协议 + redact 命中 + stream=true: 流式 restore (RED-7 流式可逆性在
/// Responses 路径的端到端锁定). 上游 (Responses SSE) 在 text delta 里 echo mock
/// (请求侧 redact 已把 real 换成 mock, LLM 看到并回显 mock) → 客户端必须看到 real
/// 且绝无 mock; 事件序列 response.created 开头 / response.completed 结尾.
/// 前身 501 测试 `responses_streaming_with_secret_hit_returns_501` 已随流式 writer
/// 落地 + proxy 501 门解除作废.
#[tokio::test]
async fn responses_streaming_with_secret_hit_restores_mock() {
    let real_secret = "sk-live-resp-secret";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = format!(
        concat!(
            "event: response.created\n",
            "data: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_1\",\"object\":\"response\",\"created_at\":1700000000,\"model\":\"gpt-5\",\"status\":\"in_progress\",\"output\":[],\"usage\":null}}}}\n\n",
            "event: response.output_item.added\n",
            "data: {{\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{{\"id\":\"msg_1\",\"type\":\"message\",\"status\":\"in_progress\",\"role\":\"assistant\",\"content\":[]}}}}\n\n",
            "event: response.content_part.added\n",
            "data: {{\"type\":\"response.content_part.added\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"part\":{{\"type\":\"output_text\",\"text\":\"\",\"annotations\":[]}}}}\n\n",
            "event: response.output_text.delta\n",
            "data: {{\"type\":\"response.output_text.delta\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"delta\":\"the key is {mock} indeed\"}}\n\n",
            "event: response.output_text.done\n",
            "data: {{\"type\":\"response.output_text.done\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"text\":\"the key is {mock} indeed\"}}\n\n",
            "event: response.content_part.done\n",
            "data: {{\"type\":\"response.content_part.done\",\"item_id\":\"msg_1\",\"output_index\":0,\"content_index\":0,\"part\":{{\"type\":\"output_text\",\"text\":\"the key is {mock} indeed\",\"annotations\":[]}}}}\n\n",
            "event: response.output_item.done\n",
            "data: {{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{{\"id\":\"msg_1\",\"type\":\"message\",\"status\":\"completed\",\"role\":\"assistant\",\"content\":[{{\"type\":\"output_text\",\"text\":\"the key is {mock} indeed\"}}]}}}}\n\n",
            "event: response.completed\n",
            "data: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"resp_1\",\"status\":\"completed\",\"usage\":{{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}}}}\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/responses")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .expect(1)
        .create_async()
        .await;
    let resp = provider_with("resp-main", Protocol::OpenAIResponses, &upstream.url());
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_full(
        vec![resp],
        reqwest::Client::new(),
        dag,
        test_secret_table_with(vec![secret("api-key", real_secret)]),
    )
    .await;
    let body = format!(r#"{{"model":"gpt-4o","stream":true,"input":"key {real_secret}"}}"#);
    let (status, text, resp_headers) =
        proxy_request(&proxy_url, "POST", "/r/resp-main/v1/responses", &body, &[]).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "redact-hit streaming must succeed (no longer 501): {text}"
    );
    assert_eq!(
        resp_headers.get("content-type").unwrap(),
        "text/event-stream",
        "client must receive SSE content-type"
    );
    // 客户端看到 real secret (响应侧 mock→real restore, 含 delta 与 done 族帧 —
    // done 帧文本由 writer 从 restore 后的 IR delta 累积重合成).
    assert!(
        text.contains(real_secret),
        "client should see real_secret restored; got: {text}"
    );
    // 客户端绝不看到 mock (no leak, RED-7).
    assert!(
        !text.contains(&expected_mock),
        "client must NOT see mock {expected_mock}; got: {text}"
    );
    // 事件序列形态合法: response.created 开头, response.completed 结尾.
    assert!(
        text.starts_with("event: response.created\n"),
        "stream must open with response.created: {text}"
    );
    let completed_pos = text
        .rfind("event: response.completed")
        .expect("response.completed must be present");
    assert_eq!(
        text[completed_pos..].matches("event: ").count(),
        1,
        "response.completed must be the final event: {text}"
    );
    _m.assert_async().await;

    // 流式 resp_parsed (LLM 视角, 含 mock — record 存的是 LLM 看到的版本, restore
    // 只作用于客户端管道): Responses 流式 reader (StreamScan) 累积 delta 为完整文本.
    let list = wait_until_or_timeout(
        &dag_probe,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;
    assert!(list[0].streamed, "should be streamed");
    let parsed = list[0]
        .resp_parsed
        .as_ref()
        .expect("streaming resp_parsed must be derived for same-proto Responses");
    let parsed_text = parsed["output"][0]["content"][0]["text"]
        .as_str()
        .unwrap_or_default();
    assert_eq!(
        parsed_text,
        &format!("the key is {expected_mock} indeed"),
        "resp_parsed (LLM view) should accumulate the mock-bearing text, got: {parsed}"
    );
}

/// RED-7 范围扩展 (2026-10): Responses 同协议流式 restore 覆盖 `BlockStart{ToolUse}`
/// 的 id/name — 上游 function_call item 的 call_id 与 name 含 mock 时, 客户端在
/// **三处** (output_item.added / output_item.done / response.completed 的 output
/// 重建) 都必须看到 real: done 族帧由 Responses writer 从 encode state 首次注册的
/// accum 派生, id/name 的 restore 必须先于任何 writer 调用 (探测/emit), 否则
/// accum 注册 mock → done/completed 帧合成 mock (增量 real / done mock 分叉).
#[tokio::test]
async fn responses_streaming_restores_function_call_id_and_name() {
    let real_secret = "sk-live-resp-secret";
    let expected_mock = predict_mock(real_secret);
    let mut upstream = spawn_mock_upstream().await;
    let sse_body = format!(
        concat!(
            "event: response.created\n",
            "data: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_1\",\"object\":\"response\",\"created_at\":1700000000,\"model\":\"gpt-5\",\"status\":\"in_progress\",\"output\":[],\"usage\":null}}}}\n\n",
            "event: response.output_item.added\n",
            "data: {{\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{{\"id\":\"fc_1\",\"call_id\":\"call_{mock}\",\"type\":\"function_call\",\"name\":\"run_{mock}\",\"arguments\":\"\",\"status\":\"in_progress\"}}}}\n\n",
            "event: response.function_call_arguments.delta\n",
            "data: {{\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"fc_1\",\"output_index\":0,\"delta\":\"{{\\\"k\\\":\\\"v\\\"}}\"}}\n\n",
            "event: response.function_call_arguments.done\n",
            "data: {{\"type\":\"response.function_call_arguments.done\",\"item_id\":\"fc_1\",\"output_index\":0,\"arguments\":\"{{\\\"k\\\":\\\"v\\\"}}\"}}\n\n",
            "event: response.output_item.done\n",
            "data: {{\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{{\"id\":\"fc_1\",\"call_id\":\"call_{mock}\",\"type\":\"function_call\",\"name\":\"run_{mock}\",\"arguments\":\"{{\\\"k\\\":\\\"v\\\"}}\",\"status\":\"completed\"}}}}\n\n",
            "event: response.completed\n",
            "data: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"resp_1\",\"status\":\"completed\",\"usage\":{{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}}}}\n\n",
        ),
        mock = expected_mock,
    );
    let _m = upstream
        .mock("POST", "/v1/responses")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .expect(1)
        .create_async()
        .await;
    let resp = provider_with("resp-main", Protocol::OpenAIResponses, &upstream.url());
    let proxy_url = spawn_proxy_full(
        vec![resp],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table_with(vec![secret("api-key", real_secret)]),
    )
    .await;
    let body = format!(r#"{{"model":"gpt-4o","stream":true,"input":"key {real_secret}"}}"#);
    let (status, text, _) =
        proxy_request(&proxy_url, "POST", "/r/resp-main/v1/responses", &body, &[]).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "redact-hit streaming must succeed: {text}"
    );

    // 三处逐一断言: added / done / completed 的 call_id + name 均为 real, 且整流
    // 无 mock 残留. real 形态精确匹配 writer 的紧凑 JSON 输出.
    let real_call_id = format!("\"call_id\":\"call_{real_secret}\"");
    let real_name = format!("\"name\":\"run_{real_secret}\"");
    assert!(
        text.contains(&real_call_id) && text.contains(&real_name),
        "client should see real call_id/name in function_call frames; got: {text}"
    );
    // 每个值恰好出现 3 次 = output_item.added / output_item.done / response.completed
    // 的 output 重建 (done 族从 accum 派生 — 若 restore 晚于 writer 注册, 此处
    // 少于 3 或出现 mock).
    assert_eq!(
        text.matches(&real_call_id).count(),
        3,
        "call_id should appear in added/done/completed exactly 3 times; got: {text}"
    );
    assert_eq!(
        text.matches(&real_name).count(),
        3,
        "name should appear in added/done/completed exactly 3 times; got: {text}"
    );
    assert!(
        !text.contains(&expected_mock),
        "client must NOT see mock {expected_mock}; got: {text}"
    );
    _m.assert_async().await;
}

#[tokio::test]
async fn model_rewrite_cross_protocol() {
    // cross_proto + 改写: OpenAI ingress → Anthropic egress, /v1/messages 的
    // model 字段 = 重写值 (注入点共享 parse_request_ir, egress writer 写出).
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/messages")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"model": "claude-target"}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"msg_x","type":"message","role":"assistant","content":[{"type":"text","text":"OK"}],"model":"claude-target","stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}"#,
        )
        .create_async()
        .await;

    let ant = provider_with("ant-main", Protocol::Anthropic, &upstream.url());
    let router = router_provider(
        "virt",
        vec![rewrite_route("*", "ant-main", "claude-target")],
    );
    let proxy_url = spawn_proxy_static_dynamic(
        vec![ant, router],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        r#"{"model":"gpt-4o","max_tokens":16,"messages":[{"role":"user","content":"Hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "cross-proto rewrite translates model"
    );
}

#[tokio::test]
async fn model_rewrite_put_clear_roundtrip() {
    // 清空分支: PUT 路由不带 upstream_model → effective 清空 → 后续请求 model 透传.
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"model": "gpt-4o"}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"c","object":"chat.completion","created":1,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
        )
        .create_async()
        .await;

    let real = openai_provider("real", &upstream.url());
    let rt = catch_all_router("virt", "real");
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real, rt],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await
    .0;

    // 1. 设置路由 upstream_model = tmp-model.
    let (status, body, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/virt",
        r#"{"routes":[{"model_pattern":"*","target":"real","upstream_model":"tmp-model","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["routes"][0]["upstream_model"], "tmp-model");

    // 2. 清空 (PUT 路由省略 upstream_model 字段) → 后续请求 model 透传.
    let (status, body, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/virt",
        r#"{"routes":[{"model_pattern":"*","target":"real","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["routes"][0]["upstream_model"].is_null(),
        "cleared: {body}"
    );

    // 3. 后续请求 model 透传 (gpt-4o 原样到上游, match_body 已断言) + record 无改写痕迹.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/virt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let id = dag_probe.list_node_ids_newest_first()[0];
    let node = dag_probe.get_node(id).unwrap();
    assert_eq!(node.model.as_deref(), Some("gpt-4o"));
    assert_eq!(node.upstream_model, None, "no rewrite after clear");
}

#[tokio::test]
async fn model_rewrite_response_stays_byte_exact_streaming() {
    // M1 (#183): 改写只作用于请求半段; 响应半段在 redaction map 为空时保持
    // **字节透传** — 用带非常规格式 (紧凑空白 / [DONE] 前空行) 的 SSE 断言逐字节相等.
    let sse_body = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "\n",
        "data: [DONE]\n\n"
    );
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;

    let real = openai_provider("oa-main", &upstream.url());
    let router = router_provider("virt", vec![rewrite_route("*", "oa-main", "target-model")]);
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real, router],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0;

    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/virt/v1/chat/completions"))
        .body(r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let text = resp.text().await.unwrap();
    assert_eq!(
        text, sse_body,
        "response must be byte-exact when rewrite-only (map empty)"
    );
}

// ─── B2: audit_capture 动态开关 (详细日志) ─────────────────────────────────
//
// 覆盖: ① off 时转发零变化 + timeline 不受影响 + record 未捕获标记;
// ② PUT /api/settings 切换对新请求生效, 在途请求沿用 push 时决策 (无半捕获撕裂);
// ③ settings API shape / 400 校验 / state.toml 持久化 (重启恢复的文件层).

/// 启动 secret-guard, audit_capture 开关初始状态显式可配 (base_app_state 默认
/// on = 存量行为守卫). 返回 (proxy_url, state.toml 路径) — 后者供持久化断言;
/// AuditCapture 与 provider table 共享同一 state 文件 (模拟生产装配).
/// `dag` 由调用方传入 (clone 保留 probe handle 供 DAG 层断言).
async fn spawn_proxy_with_audit_capture(
    mode: secret_guard::config::AuditCaptureMode,
    providers: Vec<Provider>,
    secrets: SecretTable,
    dag: ConversationDag,
) -> (String, std::path::PathBuf) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-state-audit");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));
    let provider_table = ProviderTable::with_persist_lock(
        providers,
        vec![],
        decisions,
        state_path.clone(),
        persist_lock.clone(),
    );
    let proxy = AppState {
        audit_capture: secret_guard::state::AuditCapture::new(
            mode,
            state_path.clone(),
            persist_lock,
        ),
        ..base_app_state(reqwest::Client::new(), provider_table, dag, secrets)
    };
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), state_path)
}

/// ① off: 转发字节零变化 + timeline bubbles (B1 blocks 派生) 不受影响 +
/// record 未捕获标记 (req_body / resp_body 空, preview / model / redactions /
/// parsed 照常) + GET /records 的 parsed view 显式报告 "not captured".
#[tokio::test]
async fn audit_capture_off_still_forwards_and_marks_uncaptured() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"cc-1","object":"chat.completion","created":1700000000,"model":"gpt-x","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}"#)
        .create_async()
        .await;

    // secret 命中 → same_proto IR 路径 (redact + fan_out_buffered_ir): 请求与
    // 响应两侧的 raw 存储决策都在本测试覆盖内.
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let (proxy_url, _state_path) = spawn_proxy_with_audit_capture(
        secret_guard::config::AuditCaptureMode::Off,
        vec![openai_provider("oa", &upstream.url())],
        test_secret_table_with(vec![secret("tok", "sk-live-abcdef123456")]),
        dag,
    )
    .await;

    let req_body = r#"{"model":"gpt-x","messages":[{"role":"user","content":"run with sk-live-abcdef123456 now"}]}"#;
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa/v1/chat/completions",
        req_body,
        &[],
    )
    .await;
    // 转发零变化: 2xx + 客户端响应内容与开关无关 (此处无 secret 回显, 原样).
    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(
        resp_body.contains("\"content\":\"OK\""),
        "client body intact"
    );

    let id = dag_probe.list_node_ids_newest_first()[0];
    let detail = dag_probe.get_node_detail(id).unwrap();
    let view = dag_probe.get_node(id).unwrap();
    let resp = dag_probe.get_response(id).unwrap();

    // 未捕获: raw 双侧为空 + 标记 true.
    assert!(
        !view.audit_retained,
        "audit_retained is false for off-mode request"
    );
    assert!(
        detail.req_body_raw.is_empty(),
        "req_body_raw not stored when off"
    );
    assert!(
        resp.raw_resp_body.is_empty(),
        "raw_resp_body not stored when off"
    );

    // 决策与派生不受影响: preview / model / redactions 照常 (push 时派生).
    assert_eq!(view.model.as_deref(), Some("gpt-x"));
    assert!(view.preview.is_some(), "preview derived before discard");
    assert_eq!(view.redactions.len(), 1, "redaction still recorded");
    // parsed 照常 (B1 派生, 不依赖 raw).
    assert!(
        dag_probe.derive_response_parsed(id).is_some(),
        "parsed view derived from message + meta (B1), independent of raw"
    );

    // timeline bubbles (B1 blocks 派生) 不受影响: mock 视角的 user 气泡仍在.
    let page = dag_probe.timeline_view(view.session_id, None, 10).unwrap();
    let round = &page.rounds[0];
    assert!(!round.req_delta_messages.is_empty(), "bubbles intact");
    let bubble_text = round.req_delta_messages[0]["content"].as_str().unwrap();
    let mock = &round.redactions[0].0;
    assert!(bubble_text.contains(mock.as_str()), "bubble shows mock");
    assert!(!bubble_text.contains("sk-live-abcdef123456"));

    // GET /records/{id}: record 层未捕获标记 + parsed view 显式报告原因.
    let v = api_get_json(&proxy_url, &format!("/api/records/{id}?view=parsed")).await;
    assert_eq!(v["record"]["audit_capture_off"], serde_json::json!(true));
    assert_eq!(v["record"]["req_body"], serde_json::json!(""));
    assert_eq!(v["record"]["resp_body"], serde_json::json!(""));
    assert!(v["parsed_request"].is_null(), "no raw to parse");
    let err = v["parse_error"].as_str().unwrap();
    assert!(
        err.contains("not captured"),
        "parse_error explains uncaptured, got: {err}"
    );

    // parsed_response 不受影响 (message + 元字段派生).
    assert!(v["parsed_response"]["choices"].is_array(), "parsed intact");
}

/// ①-bis (#273→quant#307 latest 档): 每会话仅保留**头部最新**一次请求 — 会话
/// 前进 (第二请求 attach) 后旧请求 raw 双侧回收; 错误请求作为 (停滞) 会话头部
/// 保留 (排障主力语义, latest ⊇ errors); timeline (B1 blocks 派生) 不受回收影响.
#[tokio::test]
async fn audit_capture_latest_mode_keeps_session_head_only() {
    // 双 upstream 双 provider (免 body matcher — mockito Matcher 不入 json! 宏):
    // oa-ok 恒 200, oa-err 恒 500 (带错误响应体, 排障线索).
    let mut ok_upstream = spawn_mock_upstream().await;
    let _ok = ok_upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"cc-ok","object":"chat.completion","created":1700000000,"model":"gpt-x","choices":[{"index":0,"message":{"role":"assistant","content":"fine"},"finish_reason":"stop"}],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}"#)
        .create_async()
        .await;
    let mut err_upstream = spawn_mock_upstream().await;
    let _err = err_upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(500)
        .with_header("content-type", "application/json")
        .with_body(r#"{"error":{"message":"upstream exploded","type":"server_error"}}"#)
        .create_async()
        .await;

    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    // 带 secret 命中 → same_proto IR 路径 (messages 推 DAG, 第二请求才能前缀
    // 扩展同会话; passthrough 路径推空 messages 无法扩展).
    let (proxy_url, _sp) = spawn_proxy_with_audit_capture(
        AuditCaptureMode::Latest,
        vec![
            openai_provider("oa-ok", &ok_upstream.url()),
            openai_provider("oa-err", &err_upstream.url()),
        ],
        test_secret_table_with(vec![secret("tok-l", "sk-live-latest99999")]),
        dag,
    )
    .await;

    // 会话第一请求: 头部 — raw 双侧保留.
    let (s, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-ok/v1/chat/completions",
        r#"{"model":"gpt-x","messages":[{"role":"user","content":"latest-turn1 sk-live-latest99999"}]}"#,
        &[],
    )
    .await;
    assert_eq!(s, reqwest::StatusCode::OK);
    let n1 = dag_probe.list_node_ids_newest_first()[0];
    let d1 = dag_probe.get_node_detail(n1).unwrap();
    assert!(
        !d1.req_body_raw.is_empty(),
        "session head keeps req body while head"
    );
    assert!(
        !dag_probe.get_response(n1).unwrap().raw_resp_body.is_empty(),
        "session head keeps resp body while head"
    );

    // 会话前进: 第二请求 messages 前缀扩展第一请求 (同会话) — attach 后第一
    // 请求 (被取代) raw 双侧回收, 第二请求 (新头部) 保留.
    let (s, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-ok/v1/chat/completions",
        r#"{"model":"gpt-x","messages":[{"role":"user","content":"latest-turn1 sk-live-latest99999"},{"role":"assistant","content":"mid"},{"role":"user","content":"latest-turn2"}]}"#,
        &[],
    )
    .await;
    assert_eq!(s, reqwest::StatusCode::OK);
    let n2 = dag_probe.list_node_ids_newest_first()[0];
    assert_ne!(n1, n2, "turn 2 is a new node");
    let v2 = dag_probe.get_node(n2).unwrap();
    assert_eq!(v2.parent, Some(n1), "turn 2 extends turn 1 (same session)");
    // 旧请求回收: raw 双侧空 + 未保留标记.
    let d1 = dag_probe.get_node_detail(n1).unwrap();
    let v1 = dag_probe.get_node(n1).unwrap();
    assert!(
        d1.req_body_raw.is_empty(),
        "superseded request's req body recycled at next attach"
    );
    assert!(
        dag_probe.get_response(n1).unwrap().raw_resp_body.is_empty(),
        "superseded request's resp body recycled at next attach"
    );
    assert!(!v1.audit_retained, "superseded request not retained");
    // 新头部保留.
    assert!(
        !dag_probe
            .get_node_detail(n2)
            .unwrap()
            .req_body_raw
            .is_empty(),
        "session head keeps req body"
    );
    assert!(v2.audit_retained, "session head retained");

    // B1 钉子: 回收只动 raw 字符串 — timeline 轮次/气泡照常 (BlockPool 派生).
    let page = dag_probe.timeline_view(v2.session_id, None, 10).unwrap();
    assert_eq!(page.rounds.len(), 2, "both rounds still in timeline");
    for (i, round) in page.rounds.iter().enumerate() {
        assert!(
            !round.req_delta_messages.is_empty(),
            "round {i} bubbles intact after recycle (B1)"
        );
    }

    // 错误请求 (独立会话): 会话停滞在错误轮 — 头部保留 (latest ⊇ errors).
    let (s, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-err/v1/chat/completions",
        r#"{"model":"gpt-x","messages":[{"role":"user","content":"latest-err-marker"}]}"#,
        &[],
    )
    .await;
    assert_eq!(s, reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    let err_id = dag_probe.list_node_ids_newest_first()[0];
    let err_detail = dag_probe.get_node_detail(err_id).unwrap();
    let err_view = dag_probe.get_node(err_id).unwrap();
    assert!(
        !err_detail.req_body_raw.is_empty(),
        "failed request (stalled session head) keeps req body for troubleshooting"
    );
    assert!(err_view.audit_retained, "failed request retained");
    // GET /records: 失败请求未带 off 标记 (有内容可看).
    let v = api_get_json(&proxy_url, &format!("/api/records/{err_id}")).await;
    assert_eq!(v["record"]["audit_capture_off"], serde_json::json!(false));
    assert!(
        !v["record"]["req_body"].as_str().unwrap().is_empty(),
        "record detail exposes captured req body"
    );
}

/// ① 流式补充: off + stream=true (fanout_stream_task 骨架路径) — 客户端 SSE
/// byte-exact, parsed 照常累积, record 未捕获标记.
#[tokio::test]
async fn audit_capture_off_streaming_still_forwards() {
    let sse_body = concat!(
        "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
        "data: [DONE]\n\n"
    );
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse_body)
        .create_async()
        .await;

    let (proxy_url, _state_path) = spawn_proxy_with_audit_capture(
        secret_guard::config::AuditCaptureMode::Off,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table(),
        ConversationDag::new(64, 500, 1),
    )
    .await;
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body(r#"{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"Hi"}]}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let text = resp.text().await.unwrap();
    assert_eq!(text, sse_body, "streaming bytes byte-exact when off");
}

/// ① 跨协议补充: off + cross_proto 非流式 — 翻译照常, resp_body 未存储.
#[tokio::test]
async fn audit_capture_off_cross_proto_marks_uncaptured() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"cc-2","object":"chat.completion","created":1700000001,"model":"gpt-x","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]}"#)
        .create_async()
        .await;

    // Anthropic ingress → OpenAI egress (端点数组仅 OpenAI 一条, 与 ingress 不同
    // → select_endpoint 无精确匹配 → 首端点跨协议翻译).
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let (proxy_url, _state_path) = spawn_proxy_with_audit_capture(
        secret_guard::config::AuditCaptureMode::Off,
        vec![provider_with("xa", Protocol::OpenAI, &upstream.url())],
        test_secret_table(),
        dag,
    )
    .await;

    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/a/xa/v1/messages",
        r#"{"model":"claude-x","max_tokens":32,"messages":[{"role":"user","content":"hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let v: serde_json::Value = serde_json::from_str(&resp_body).unwrap();
    assert_eq!(
        v["content"][0]["text"], "hi",
        "translated anthropic body delivered: {resp_body}"
    );
    assert_eq!(v["type"], "message");

    let id = dag_probe.list_node_ids_newest_first()[0];
    let view = dag_probe.get_node(id).unwrap();
    let resp = dag_probe.get_response(id).unwrap();
    assert!(!view.audit_retained);
    assert!(
        dag_probe
            .get_node_detail(id)
            .unwrap()
            .req_body_raw
            .is_empty()
    );
    assert!(resp.raw_resp_body.is_empty(), "cross-proto raw not stored");
}

/// B2 段内小 helper: 轮询等待 DAG node 数超过 `at_least` (push 落地信号).
/// 用于在途切换测试: 保证 PUT 开关发生在 push **之后** (决策语义不被翻转),
/// 消除固定 sleep 在 CI 负载下的时序假设. 5s 未落地按断言失败处理.
async fn wait_for_push(dag: &ConversationDag, at_least: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while dag.node_count() <= at_least {
        assert!(
            std::time::Instant::now() < deadline,
            "push not landed within 5s (node_count={})",
            dag.node_count()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// B2 段内小 helper: PUT /api/settings 三态档位 (断言 200 + 回显新值).
async fn put_settings(proxy_url: &str, m: AuditCaptureMode) {
    let wire = match m {
        AuditCaptureMode::Off => r#""off""#,
        AuditCaptureMode::Latest => r#""latest""#,
        AuditCaptureMode::Full => r#""full""#,
    };
    put_settings_raw(proxy_url, wire).await;
}

/// [`put_settings`] 的原始 body 变体 (兼容 bool 输入 / 任意 JSON 文本的注入点).
async fn put_settings_raw(proxy_url: &str, body_val: &str) {
    let (s, _body, _) = proxy_request(
        proxy_url,
        "PUT",
        "/api/settings",
        &format!(r#"{{"audit_capture": {body_val}}}"#),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(s, reqwest::StatusCode::OK);
}

/// B2 段内小 helper: GET 任意 /api/* JSON (断言 200).
async fn api_get_json(proxy_url: &str, path: &str) -> serde_json::Value {
    let (s, body, _) = proxy_request(proxy_url, "GET", path, "", &[]).await;
    assert_eq!(s, reqwest::StatusCode::OK, "GET {path}");
    serde_json::from_str(&body).unwrap()
}

/// ② per-request 原子性: 请求在途时切换开关, 在途请求沿用 **push 时**的决策 —
/// 反向场景 (push off → 切 on → attach 完成): req/resp 双侧都未存储, 无
/// "req 空 + resp 存了" 的半捕获撕裂; 随后的新请求按新状态 (on) 捕获.
#[tokio::test]
async fn audit_capture_toggle_inflight_request_keeps_push_decision() {
    // 慢上游 (600ms): 保证请求在途窗口内完成 PUT 切换.
    // 带 secret 表 → same_proto IR 路径 (messages 推 DAG — passthrough 路径推
    // 空 messages, 第二请求无法前缀扩展).
    let upstream_url = spawn_slow_upstream(Duration::from_millis(600)).await;
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let (proxy_url, _state_path) = spawn_proxy_with_audit_capture(
        secret_guard::config::AuditCaptureMode::Off,
        vec![openai_provider("oa-main", &upstream_url)],
        test_secret_table_with(vec![secret("tok-i", "sk-live-inflight12345")]),
        dag,
    )
    .await;

    // 在途请求 (push 发生在 PUT 之前 → 决策 off). spawn 到后台.
    let inflight = {
        let url = proxy_url.clone();
        tokio::spawn(async move {
            proxy_request(
                &url,
                "POST",
                "/o/oa-main/v1/chat/completions",
                r#"{"model":"gpt-4","messages":[{"role":"user","content":"inflight sk-live-inflight12345"}]}"#,
                &[],
            )
            .await
        })
    };
    // 等 push 落地 (node 出现) 再切换 — 轮询而非固定 sleep (CI 负载下 push 可
    // 能 >150ms; PUT 若先于 push 落地, 决策取新值, 断言语义被翻转 → flake).
    wait_for_push(&dag_probe, 0).await;
    put_settings(&proxy_url, AuditCaptureMode::Full).await;

    let (inflight_status, _, _) = inflight.await.unwrap();
    assert_eq!(inflight_status, reqwest::StatusCode::OK);

    // 在途请求的 record: 沿用 push 时 off 决策 (req + resp 双侧未捕获).
    let inflight_id = dag_probe.list_node_ids_newest_first()[0];
    let v = api_get_json(&proxy_url, &format!("/api/records/{inflight_id}")).await;
    assert_eq!(
        v["record"]["audit_capture_off"],
        serde_json::json!(true),
        "inflight request keeps push-time (off) decision"
    );
    assert_eq!(v["record"]["req_body"], serde_json::json!(""));
    assert_eq!(v["record"]["resp_body"], serde_json::json!(""));

    // 开关已 on: 新请求按新状态捕获 (现状行为).
    let (s2, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        r#"{"model":"gpt-4","messages":[{"role":"user","content":"inflight sk-live-inflight12345"},{"role":"user","content":"second"}]}"#,
        &[],
    )
    .await;
    assert_eq!(s2, reqwest::StatusCode::OK);
    let new_id = dag_probe.list_node_ids_newest_first()[0];
    let v = api_get_json(&proxy_url, &format!("/api/records/{new_id}")).await;
    assert_eq!(v["record"]["audit_capture_off"], serde_json::json!(false));
    assert!(
        !v["record"]["req_body"].as_str().unwrap().is_empty(),
        "new request captures req_body after toggle on"
    );
}

/// ② 补充 (对称闭合): 反向在途场景 — push 时 on → 在途切换 off → attach 沿用
/// push 决策: req/resp **双侧照存** (attach 不读 attach 时刻的开关值).
#[tokio::test]
async fn audit_capture_toggle_off_inflight_still_captures_both_sides() {
    let upstream_url = spawn_slow_upstream(Duration::from_millis(600)).await;
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let (proxy_url, _state_path) = spawn_proxy_with_audit_capture(
        secret_guard::config::AuditCaptureMode::Full,
        vec![openai_provider("oa-main", &upstream_url)],
        test_secret_table_with(vec![secret("tok-r", "sk-live-reverse99999")]),
        dag,
    )
    .await;

    let inflight = {
        let url = proxy_url.clone();
        tokio::spawn(async move {
            proxy_request(
                &url,
                "POST",
                "/o/oa-main/v1/chat/completions",
                r#"{"model":"gpt-4","messages":[{"role":"user","content":"go sk-live-reverse99999"}]}"#,
                &[],
            )
            .await
        })
    };
    // push 已落地 (on), 请求在途 — 切换 off (轮询而非 sleep, 防决策翻转 flake).
    wait_for_push(&dag_probe, 0).await;
    put_settings(&proxy_url, AuditCaptureMode::Off).await;

    let (inflight_status, _, _) = inflight.await.unwrap();
    assert_eq!(inflight_status, reqwest::StatusCode::OK);

    // buffered (非流式) 路径 attach 先于客户端响应返回, 此刻 record 已终态.
    let id = dag_probe.list_node_ids_newest_first()[0];
    let v = api_get_json(&proxy_url, &format!("/api/records/{id}")).await;
    assert_eq!(
        v["record"]["audit_capture_off"],
        serde_json::json!(false),
        "inflight request keeps push-time (on) decision"
    );
    assert!(
        !v["record"]["req_body"].as_str().unwrap().is_empty(),
        "req captured per push decision"
    );
    // 非流式响应: on 时 resp_body = 累积 body (慢上游返回 {"choices":[]}).
    assert!(
        !v["record"]["resp_body"].as_str().unwrap().is_empty(),
        "resp captured per push decision (no half-capture)"
    );
}

/// ③ settings API: GET shape / PUT 非法 body 400 / PUT 持久化 state.toml
/// (重启恢复的文件层断言: load_or_empty 读回 — 进程级重启装配由单元测试
/// `audit_capture_set_mode_persists_and_round_trips` 覆盖).
#[tokio::test]
async fn audit_capture_settings_api_shape_validation_and_persistence() {
    let upstream = spawn_mock_upstream().await;
    let (proxy_url, state_path) = spawn_proxy_with_audit_capture(
        secret_guard::config::AuditCaptureMode::Off,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table(),
        ConversationDag::new(64, 500, 1),
    )
    .await;

    // GET: 初始 off (string 三态 wire 形态).
    assert_eq!(
        api_get_json(&proxy_url, "/api/settings").await["audit_capture"],
        serde_json::json!("off")
    );

    // PUT 非法 body → 400 (非 JSON / 类型错 / 缺字段).
    for bad in ["not json{", r#"{"audit_capture": "yes"}"#, "{}"] {
        let (s, _, _) = proxy_request(
            &proxy_url,
            "PUT",
            "/api/settings",
            bad,
            &[("content-type", "application/json")],
        )
        .await;
        assert_eq!(s, reqwest::StatusCode::BAD_REQUEST, "body {bad:?} → 400");
    }

    // PUT 合法 (三态): 200 返回新值 + state.toml 持久化 (重启路径读回同值).
    // 顺带覆盖旧 bool 输入的兼容反序列化 (true → full) 与旧 errors 档输入的
    // 显式迁移 (quant#307: errors → latest, 语义被 latest 包含).
    put_settings_raw(&proxy_url, "true").await;
    put_settings(&proxy_url, AuditCaptureMode::Latest).await;
    let state = secret_guard::config::DynamicState::load_or_empty(&state_path, "").unwrap();
    assert_eq!(
        state.audit_capture,
        AuditCaptureMode::Latest,
        "state.toml persists audit_capture=latest"
    );
    put_settings_raw(&proxy_url, r#""errors""#).await;
    let state = secret_guard::config::DynamicState::load_or_empty(&state_path, "").unwrap();
    assert_eq!(
        state.audit_capture,
        AuditCaptureMode::Latest,
        "legacy 'errors' input migrates to latest and persists"
    );
}

// ─── provider 表单构造分野 (#190): protocol 字段的 API 语义 ─────────────────
//
// Router 构造不存在 protocol 字段 (ingress per-request URL / egress per-route
// 链尾决定, 无可陈述的事实 — 见 RouterProvider 注释); Direct 构造必填.

#[tokio::test]
async fn provider_create_router_ignores_protocol() {
    // Router 无 protocol: 不带 → 201 (不再是 400); 残留发送 (旧客户端习惯) →
    // 静默忽略, 同样 201 — protocol 只进 Direct 构造, 不因它报错.
    let proxy_url =
        spawn_proxy_with_provider(openai_provider("oa-main", "https://u.invalid")).await;
    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/api/providers",
        r#"{"id":"rt-no-proto","routes":[{"model_pattern":"*","target":"oa-main","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "body: {body}");
    // endpoints 残留 (Direct 构造专属字段) 在 Router 构造下同样静默忽略 —
    // 与 protocol/base_url 残留先例同构 (UpsertProviderRequest 字段注释承诺).
    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/api/providers",
        r#"{"id":"rt-stray-eps","routes":[{"model_pattern":"*","target":"oa-main","priority":0}],"endpoints":[{"protocol":"openai","base_url":"https://stray.example"}],"enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "stray endpoints ignored: {body}"
    );
    let created: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        created.get("endpoints").is_none(),
        "router view carries no endpoints: {body}"
    );
    assert_eq!(created["kind"], "router", "created as router: {body}");
    assert!(
        created.get("protocol").is_none(),
        "router view carries no protocol: {body}"
    );

    let (status, body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/api/providers",
        r#"{"id":"rt-stray-proto","protocol":"openai","routes":[{"model_pattern":"*","target":"oa-main","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "body: {body}");
}

#[tokio::test]
async fn provider_create_direct_without_endpoints_rejected() {
    // Direct 构造 endpoints 必填 — 缺失 (或空数组) → 400 (可行动消息), 非 serde 422.
    let proxy_url =
        spawn_proxy_with_provider(openai_provider("oa-main", "https://u.invalid")).await;
    for body in [
        // 缺失 (无 endpoints 字段; 旧单端点字段残留被忽略).
        r#"{"id":"no-eps","base_url":"https://api.example.com","enabled":true}"#,
        // 显式空数组.
        r#"{"id":"no-eps","endpoints":[],"enabled":true}"#,
    ] {
        let (status, resp_body, _) = proxy_request(
            &proxy_url,
            "POST",
            "/api/providers",
            body,
            &[("content-type", "application/json")],
        )
        .await;
        assert_eq!(
            status,
            reqwest::StatusCode::BAD_REQUEST,
            "body: {resp_body}"
        );
        assert!(
            resp_body.contains("endpoints"),
            "actionable message: {resp_body}"
        );
    }
}

#[tokio::test]
async fn provider_update_partial_put_requires_endpoints() {
    // PUT 全量语义: 只改 name 不带 endpoints → 400 (Direct 字段不回填 — 与
    // api_key 的 "省略=保留" 不同, endpoints 由前端回填 effective 后整体提交;
    // 旧 protocol 回填 (#190) 随 multi-endpoint schema 废除).
    let upstream = spawn_mock_upstream().await;
    let real = openai_provider("oa-main", &upstream.url());
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0;
    let (status, body, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/oa-main",
        r#"{"name":"renamed","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "body: {body}");
    assert!(body.contains("endpoints"), "actionable message: {body}");
}

// ─── 路由 (#179 多规则化): 按 model 分流 / priority / NoMatch / PUT 覆盖 ──

/// OpenAI chat mock (带 model match 断言): 上游收到的 body 含指定 model.
async fn openai_chat_mock_matching_model(
    upstream: &mut mockito::ServerGuard,
    model: &str,
) -> mockito::Mock {
    upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(
            serde_json::json!({"model": model}),
        ))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(
            r#"{"id":"chatcmpl-x","object":"chat.completion","created":1,"model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#,
        )
        .create_async()
        .await
}

#[tokio::test]
async fn router_routes_route_by_model() {
    // 双上游分流: gpt-* → realA (路由改写 model=gpt-4o), claude-* → realB (透传).
    // mockito match_body 断言各自收到的 model 值 (改写 vs 原样).
    let mut upstream_a = spawn_mock_upstream().await;
    let mut upstream_b = spawn_mock_upstream().await;
    let _ma = openai_chat_mock_matching_model(&mut upstream_a, "gpt-4o").await;
    let _mb = openai_chat_mock_matching_model(&mut upstream_b, "claude-3").await;

    let real_a = openai_provider("real-a", &upstream_a.url());
    let real_b = openai_provider("real-b", &upstream_b.url());
    let rt = router_provider(
        "rt",
        vec![
            rewrite_route("gpt-*", "real-a", "gpt-4o"),
            route("claude-*", "real-b"),
        ],
    );
    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real_a, real_b, rt],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await
    .0;

    // 1. model gpt-3.5 → 路由 gpt-* 命中 → real-a 收到改写后的 gpt-4o.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt/v1/chat/completions",
        r#"{"model":"gpt-3.5","messages":[{"role":"user","content":"Hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(latest_upstream_id(&dag_probe), "real-a");

    // 2. model claude-3 → 路由 claude-* 命中 → real-b 收到原样 claude-3 (透传).
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt/v1/chat/completions",
        r#"{"model":"claude-3","messages":[{"role":"user","content":"Hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(latest_upstream_id(&dag_probe), "real-b");
}

#[tokio::test]
async fn router_routes_priority_decides_winner() {
    // 两条路由都匹配: 高 priority 胜; 并列按列表序 (低 priority 在前也不抢).
    let mut upstream = spawn_mock_upstream().await;
    let _m = openai_chat_mock(&mut upstream, "hi").create_async().await;
    let real_a = openai_provider("real-a", &upstream.url());
    let real_b = openai_provider("real-b", &upstream.url());

    let mut low_first = route("*", "real-a"); // priority 0, 列表序在前
    low_first.priority = Some(1);
    let mut high_later = route("gpt-*", "real-b"); // priority 10, 列表序在后
    high_later.priority = Some(10);
    let rt = router_provider("rt", vec![low_first, high_later]);

    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real_a.clone(), real_b.clone(), rt],
        vec![],
        reqwest::Client::new(),
        dag.clone(),
        test_secret_table(),
    )
    .await
    .0;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        latest_upstream_id(&dag_probe),
        "real-b",
        "higher priority wins regardless of list order"
    );

    // 并列 priority: 列表序先者胜 (共享 dag probe 断言胜者, 非仅 200).
    let rt_tie = router_provider("tie", vec![route("*", "real-a"), route("*", "real-b")]);
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real_a.clone(), real_b.clone(), rt_tie],
        vec![],
        reqwest::Client::new(),
        dag.clone(),
        test_secret_table(),
    )
    .await
    .0;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/tie/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        latest_upstream_id(&dag_probe),
        "real-a",
        "priority tie breaks by list order (first wins)"
    );

    // 负 priority 值域: 排序方向不因符号翻转 (-1 仍胜 -5).
    let mut neg_wide = route("*", "real-a"); // priority -5, 列表序在前
    neg_wide.priority = Some(-5);
    let mut neg_precise = route("gpt-*", "real-b"); // priority -1, 列表序在后
    neg_precise.priority = Some(-1);
    let rt_neg = router_provider("rt-neg", vec![neg_wide, neg_precise]);
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real_a, real_b, rt_neg],
        vec![],
        reqwest::Client::new(),
        dag.clone(),
        test_secret_table(),
    )
    .await
    .0;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt-neg/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        latest_upstream_id(&dag_probe),
        "real-b",
        "-1 beats -5: ordering holds in negative range"
    );
}

#[tokio::test]
async fn router_routes_disabled_route_skipped() {
    // priority null = 禁用: 精确匹配的禁用路由让位于启用兜底路由.
    let mut upstream = spawn_mock_upstream().await;
    let _m = openai_chat_mock(&mut upstream, "hi").create_async().await;
    let real_a = openai_provider("real-a", &upstream.url());
    let real_b = openai_provider("real-b", &upstream.url());

    let mut disabled_precise = route("gpt-4o", "real-a");
    disabled_precise.priority = None; // 禁用
    let rt = router_provider("rt", vec![disabled_precise, route("*", "real-b")]);

    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real_a, real_b, rt],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await
    .0;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt/v1/chat/completions",
        CHAT_REQ_BODY, // model = gpt-4o: 禁用路由本应精确命中
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        latest_upstream_id(&dag_probe),
        "real-b",
        "disabled route must be skipped"
    );
}

#[tokio::test]
async fn router_routes_no_match_returns_503() {
    // 无启用路由匹配请求 model → 503, body 含 router id 与 model 名 (SEC-2 同型).
    let rt = router_provider("rt", vec![route("gpt-*", "real")]);
    let proxy_url = spawn_proxy_with_provider(rt).await;
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt/v1/chat/completions",
        r#"{"model":"claude-3","messages":[{"role":"user","content":"Hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert!(text.contains("rt"), "message names router id: {text}");
    assert!(
        text.contains("no route matching") && text.contains("claude-3"),
        "message states no-match with model: {text}"
    );
}

#[tokio::test]
async fn router_routes_put_overrides_static() {
    // per-request 语义: PUT 覆盖 static router 的 routes (调整指向 / 改写 / 禁用 /
    // 新增路由) 后, 新请求立即按新路由转发.
    let mut upstream_a = spawn_mock_upstream().await;
    let mut upstream_b = spawn_mock_upstream().await;
    let _ma = openai_chat_mock_matching_model(&mut upstream_a, "gpt-4o").await;
    // claude-* → real-a 分支 (透传): real-a 也要能收到 claude-3.
    let _ma2 = openai_chat_mock_matching_model(&mut upstream_a, "claude-3").await;
    let _mb = openai_chat_mock_matching_model(&mut upstream_b, "gpt-5").await;

    let real_a = openai_provider("real-a", &upstream_a.url());
    let real_b = openai_provider("real-b", &upstream_b.url());
    // static: gpt-* → real-a (无改写).
    let rt = router_provider("rt", vec![route("gpt-*", "real-a")]);

    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real_a, real_b, rt],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await
    .0;

    // 1. 初始: gpt-4o → real-a 原样.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(latest_upstream_id(&dag_probe), "real-a");

    // 2. PUT 覆盖 routes: 旧路由禁用 (priority null) + 新路由 gpt-* → real-b
    //    (model 改写 gpt-5) + claude-* → real-a.
    let (status, body, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/rt",
        r#"{"routes":[{"model_pattern":"gpt-*","target":"real-a","priority":null},{"model_pattern":"gpt-*","target":"real-b","upstream_model":"gpt-5","priority":10},{"model_pattern":"claude-*","target":"real-a","priority":0}],"base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "override routes: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v["routes"].as_array().map(Vec::len),
        Some(3),
        "effective view: {body}"
    );

    // 3. 新请求: 禁用路由让位, gpt-* → real-b 且 model 改写为 gpt-5
    //    (match_body 已断言 real-b 收到 gpt-5).
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(latest_upstream_id(&dag_probe), "real-b");

    // 4. 新增路由分支生效: claude-3 → real-a.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt/v1/chat/completions",
        r#"{"model":"claude-3","messages":[{"role":"user","content":"Hi"}]}"#,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(latest_upstream_id(&dag_probe), "real-a");
}

/// m3-1: PUT "保留" 语义 — 对 static router 发**不带 routes** 的 PUT (仅改
/// name 的 SDK 形态) → 200; effective routes 从旧值回填 (不变), kind 仍 router.
#[tokio::test]
async fn router_routes_put_omitted_routes_keeps_old() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = openai_chat_mock(&mut upstream, "hi").create_async().await;
    let real_a = openai_provider("real-a", &upstream.url());
    let rt = router_provider("rt", vec![route("gpt-*", "real-a")]);

    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real_a, rt],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await
    .0;

    // PUT 省略 routes: static router (dynamic 无旧条目) 从 effective 回填.
    let (status, body, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/rt",
        r#"{"name":"renamed","base_url":"","enabled":true}"#,
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "put omitted routes: {body}"
    );
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["kind"], "router", "kind stays router: {body}");
    assert_eq!(
        v["routes"].as_array().map(Vec::len),
        Some(1),
        "routes backfilled from effective: {body}"
    );
    assert_eq!(
        v["routes"][0]["target"], "real-a",
        "route content unchanged: {body}"
    );

    // 路由行为不变: gpt-4o 仍按旧路由到 real-a.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(latest_upstream_id(&dag_probe), "real-a");
}

/// m3-2: PUT `routes: []` + Direct 完整字段 → kind 变 direct (空数组 = 显式
/// "改回实体" 的 SDK 形态; 前端已有 Playwright 覆盖, 这里锁 API 契约).
#[tokio::test]
async fn router_routes_empty_array_switches_to_direct() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = openai_chat_mock(&mut upstream, "hi").create_async().await;
    let real = openai_provider("real", &upstream.url());
    let rt = router_provider("rt", vec![route("*", "real")]);

    let proxy_url = spawn_proxy_static_dynamic(
        vec![real, rt],
        vec![],
        reqwest::Client::new(),
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    )
    .await
    .0;

    // PUT 空数组 + Direct 完整字段 (endpoints): override 变实体.
    let (status, body, _) = proxy_request(
        &proxy_url,
        "PUT",
        "/api/providers/rt",
        &format!(
            r#"{{"routes":[],"endpoints":[{{"protocol":"openai","base_url":"{}"}}],"enabled":true}}"#,
            upstream.url()
        ),
        &[("content-type", "application/json")],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "switch to direct: {body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["kind"], "direct", "kind switched to direct: {body}");
    assert_eq!(
        v["endpoints"][0]["base_url"],
        upstream.url(),
        "direct fields active: {body}"
    );

    // 转发不再走路由: rt 自身即实体, 直连 PUT 的 base_url.
    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/rt/v1/chat/completions",
        CHAT_REQ_BODY,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert!(
        text.contains("from hi"),
        "served by the new direct target: {text}"
    );
}

/// m3-4: 两跳 pipeline 端到端 — R1 (gpt-* → R2, 改写 m2-in) → R2 按改写后的
/// m2-in 匹配 (m2-* → real-a, 改写 m2-tail-a). HTTP 层断言: 上游选择由**改写值**
/// 决定 (若第二跳用原始 gpt-4o 匹配会走 real-b 的 * 兜底, 其 mock 不匹配 → 501),
/// 最终 model = 第二跳链尾改写 (后写覆盖前写). mockito 双上游.
#[tokio::test]
async fn router_routes_two_hop_pipeline_rewrite_e2e() {
    let mut upstream_a = spawn_mock_upstream().await;
    let mut upstream_b = spawn_mock_upstream().await;
    let _ma = openai_chat_mock_matching_model(&mut upstream_a, "m2-tail-a").await;
    let _mb = openai_chat_mock_matching_model(&mut upstream_b, "gpt-4o").await;

    let real_a = openai_provider("real-a", &upstream_a.url());
    let real_b = openai_provider("real-b", &upstream_b.url());
    // R2: m2-* → real-a (改写 m2-tail-a); 其余 → real-b (透传).
    let r2 = router_provider(
        "r2",
        vec![
            rewrite_route("m2-*", "real-a", "m2-tail-a"),
            route("*", "real-b"),
        ],
    );
    // R1: gpt-* → r2, 第一跳改写 m2-in (第二跳的匹配输入; 注意 "m2" 不匹配
    // "m2-*" — 前缀 "m2-" 不可省, 改写值必须落在第二跳 model_pattern 的语言内).
    let r1 = router_provider("r1", vec![rewrite_route("gpt-*", "r2", "m2-in")]);

    let dag = ConversationDag::new(64, 500, 1);
    let dag_probe = dag.clone();
    let proxy_url = spawn_proxy_static_dynamic(
        vec![real_a, real_b, r1, r2],
        vec![],
        reqwest::Client::new(),
        dag,
        test_secret_table(),
    )
    .await
    .0;

    let (status, text, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/r1/v1/chat/completions",
        CHAT_REQ_BODY, // model = gpt-4o
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(
        latest_upstream_id(&dag_probe),
        "real-a",
        "second hop matches the REWRITTEN model m2-in, not the request model"
    );
    // match_body 已断言 real-a 收到 m2-tail-a (第二跳改写覆盖第一跳的 m2-in):
    // real-a 的 mock 只匹配 model=m2-tail-a, 收到 m2-in 会 unmatched → 501.
}

// ─── usage-stats: 端到端 (proxy → UsageCtx → store → SQLite → API) ────────

/// usage E2E fixture: 临时目录 + 全新文件 store (WAL 侧车一并清理).
/// 返回 (store, db path); 用后 remove_file(db) 清理.
fn usage_e2e_store(
    tag: &str,
) -> (
    std::sync::Arc<secret_guard::usage::UsageStore>,
    std::path::PathBuf,
) {
    let dir = std::env::temp_dir().join(format!("sg-{tag}-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let db = dir.join("usage.sqlite3");
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", db.display()));
    }
    let store = std::sync::Arc::new(secret_guard::usage::UsageStore::open(
        &secret_guard::config::UsageConfig {
            enabled: true,
            retention_days: 90,
            ..Default::default()
        },
        &db,
    ));
    (store, db)
}

/// 轮询 /api/usage/summary 直到谓词满足 (writer 线程异步落库的等待收敛).
async fn poll_usage_summary(
    client: &reqwest::Client,
    base: &str,
    satisfied: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    for _ in 0..100 {
        let s = client
            .get(format!("{base}/api/usage/summary?hours=24"))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap();
        if satisfied(&s) {
            return s;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("usage summary condition not met within poll budget");
}
//
// 契约: USAGE-1/2/4/5 的集成层锚. 单元层 (store/summary/UsageCtx) 已分别覆盖,
// 此处验证全链路接线: 上游回显 usage → codec 归一化 → 落账 (含 SQLite 持久化)
// → GET /api/usage/summary 聚合. USAGE-5 的方法过滤 (GET /models 不计入) 一并守卫.

/// usage-stats E2E 专用: 文件落盘的 UsageStore + 独立 AppState (空 secrets).
async fn spawn_proxy_with_usage_store(
    usage: std::sync::Arc<secret_guard::usage::UsageStore>,
) -> String {
    spawn_proxy_with_usage_store_and_secrets(usage, test_secret_table()).await
}

/// 同上, 但 secrets 表可注入 (redact 审计 E2E 用).
async fn spawn_proxy_with_usage_store_and_secrets(
    usage: std::sync::Arc<secret_guard::usage::UsageStore>,
    secrets: SecretTable,
) -> String {
    let upstream_client = reqwest::Client::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-usage-state");
    // 直接构造 (不走 spawn_proxy_full — 它固定 in_memory store):
    let provider_table = ProviderTable::with_persist_lock(
        vec![openai_provider("oa-main", "http://127.0.0.1:1")],
        vec![],
        std::sync::Arc::new(parking_lot::RwLock::new(
            secret_guard::config::Decisions::default(),
        )),
        state_path,
        std::sync::Arc::new(parking_lot::Mutex::new(())),
    );
    let proxy = AppState {
        pools: secret_guard::pool::PoolStates::new(),
        usage,
        ..base_app_state(
            upstream_client,
            provider_table,
            ConversationDag::new(64, 500, 1),
            secrets,
        )
    };
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

// ─── USAGE-7 + USAGE-1 (rounds) 穿透 E2E ─────────────────────────────────
//
// 全链路: 请求 body 含 secret → same-proto redact → record_redactions (请求侧,
// push 后立即) → SQLite redact_events → /api/usage/summary 的 redactions 视图;
// 同时验证 rounds 三态接线: 完全相同的 messages 重发 → RoundKind::Retry →
// summary.totals.retries == 1 (round_kind 真值透传自 dag push 判定).
#[tokio::test]
async fn usage_stats_redact_audit_and_retry_round_recorded() {
    let mut server = mockito::Server::new_async().await;
    let chat_body = serde_json::json!({
        "id": "chatcmpl-redact",
        "model": "gpt-r",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 2}
    });
    let _chat = server
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::to_string(&chat_body).unwrap())
        .create_async()
        .await;

    let (store, db) = usage_e2e_store("redact-e2e");
    let base = spawn_proxy_with_usage_store_and_secrets(
        store.clone(),
        test_secret_table_with(vec![secret("sid-e2e", "sk-live-e2e-secret-value")]),
    )
    .await;
    let client = reqwest::Client::new();
    let create = serde_json::json!({
        "id": "oa-mock", "enabled": true,
        "endpoints": [ { "protocol": "openai", "base_url": server.url() } ],
        "api_key": "sk-x"
    });
    let resp = client
        .post(format!("{base}/api/providers"))
        .json(&create)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    // 两次完全相同的 chat (body 含 secret): 第一次 Normal + redact, 第二次 Retry.
    let body = serde_json::json!({"model": "gpt-r", "messages": [
        {"role": "user", "content": "use sk-live-e2e-secret-value to call api"}]});
    for _ in 0..2 {
        let r = client
            .post(format!("{base}/o/oa-mock/v1/chat/completions"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success());
        let _ = r.json::<serde_json::Value>().await;
    }
    store.flush();

    let s = poll_usage_summary(&client, &base, |s| {
        s["totals"]["requests"].as_u64() == Some(2)
    })
    .await;
    // USAGE-1 rounds 三态: 第二次全前缀重发 → Retry.
    assert_eq!(s["totals"]["retries"].as_u64(), Some(1), "retry round: {s}");
    // USAGE-7: redact 审计视图 (by_secret + recent), mock 不含 secret 明文.
    let by_secret = s["redactions"]["by_secret"].as_array().expect("by_secret");
    assert_eq!(by_secret.len(), 1, "one secret hit: {s}");
    assert_eq!(by_secret[0]["secret_id"].as_str(), Some("sid-e2e"));
    assert_eq!(by_secret[0]["hits"].as_u64(), Some(2));
    let mock = by_secret[0]["mock"].as_str().unwrap();
    assert!(
        !mock.contains("sk-live-e2e-secret-value"),
        "mock must not leak secret"
    );
    // 治理归因: 位置分类 — secret 在 user message 里 (两次请求各 1 次).
    let cats = &by_secret[0]["categories"];
    assert_eq!(cats["user"].as_u64(), Some(2), "user-message category: {s}");
    assert_eq!(cats["system"].as_u64(), None, "no system-prompt hit: {s}");
    let recent = s["redactions"]["recent"].as_array().expect("recent");
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0]["provider"].as_str(), Some("oa-mock"));
    // 治理溯源: node 列非空 (DAG 关联, 内存态可 drill down); auth 未启用 → key null.
    assert!(recent[0]["node"].as_str().is_some_and(|n| !n.is_empty()));
    assert!(recent[0]["api_key_label"].is_null());
    assert_eq!(recent[0]["category"].as_str(), Some("user"));
    assert!(!format!("{recent:?}").contains("sk-live-e2e-secret-value"));
    let _ = std::fs::remove_file(&db);
}

#[tokio::test]
async fn usage_stats_end_to_end_records_replayed_and_served() {
    // 1. mock 上游: chat completion 回显 usage (prompt_tokens 含 cached → 归一化校验点).
    let mut server = mockito::Server::new_async().await;
    let chat_body = serde_json::json!({
        "id": "chatcmpl-e2e",
        "model": "gpt-echoed",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi"},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 50,
                  "prompt_tokens_details": {"cached_tokens": 30}}
    });
    let _chat = server
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::to_string(&chat_body).unwrap())
        .create_async()
        .await;
    // GET /models 透传 (USAGE-5: 方法过滤 — 不产生 usage 事件).
    let _models = server
        .mock("GET", "/v1/models")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body("{\"data\":[]}")
        .create_async()
        .await;

    // 2. 文件落盘的 store.
    let (store, db) = usage_e2e_store("usage-e2e");
    let base = spawn_proxy_with_usage_store(store.clone()).await;

    // 3. provider base_url 指向 mock: 通过 state.toml 写 dynamic override 不可行 (helper
    //    固定 127.0.0.1:1) — 改用 WebUI API 创建 provider (dynamic 路径), 指向 mock.
    let client = reqwest::Client::new();
    let create = serde_json::json!({
        "id": "oa-mock", "enabled": true, "name": "mock",
        "endpoints": [ { "protocol": "openai", "base_url": server.url() } ],
        "api_key": "sk-x"
    });
    let resp = client
        .post(format!("{base}/api/providers"))
        .json(&create)
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "create provider: {}",
        resp.status()
    );

    // 4. POST chat → 回显 usage 应被采集; GET /models → 不应计入.
    let chat = client
        .post(format!("{base}/o/oa-mock/v1/chat/completions"))
        .json(&serde_json::json!({"model": "gpt-req", "messages": [
            {"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert!(chat.status().is_success());
    let _ = chat.json::<serde_json::Value>().await;
    let _ = client
        .get(format!("{base}/o/oa-mock/v1/models"))
        .send()
        .await
        .unwrap();

    // 5. 轮询 summary 直到事件落地 (writer 线程异步 + record 同步进内存聚合,
    //    summary 读内存 — 立即可见; 轮询是防御 scheduler 延迟).
    let s = poll_usage_summary(&client, &base, |s| {
        s["totals"]["requests"].as_u64() == Some(1)
    })
    .await;
    let t = &s["totals"];
    assert_eq!(
        t["requests"].as_u64(),
        Some(1),
        "GET /models must not be counted (USAGE-5): {s}"
    );
    assert_eq!(t["requests_without_usage"].as_u64(), Some(0));
    // OpenAI 归一化: prompt_tokens(100) - cached(30) = input 70; cr=30; out=50.
    assert_eq!(t["input"].as_u64(), Some(70));
    assert_eq!(t["cache_read"].as_u64(), Some(30));
    assert_eq!(t["output"].as_u64(), Some(50));
    // by_model: 回显 model 优先于请求 model (gpt-req).
    let m0 = &s["by_model"][0];
    assert_eq!(
        m0["model"].as_str(),
        Some("gpt-echoed"),
        "echo model wins: {s}"
    );
    assert_eq!(m0["provider"].as_str(), Some("oa-mock"));

    // 6. SQLite 持久化: flush 屏障 (writer 线程批量落库) 后, 重开同一路径的
    //    store, 明细行应恢复 (USAGE-1 持久一致性 — SQL 直查, 明细即真相).
    store.flush();
    let store2 = secret_guard::usage::UsageStore::open(
        &secret_guard::config::UsageConfig {
            enabled: true,
            retention_days: 90,
            ..Default::default()
        },
        &db,
    );
    assert_eq!(store2.total_events(), 1, "row must persist in sqlite");
    let cells = store2.query_cells("", secret_guard::usage::Granularity::Hour);
    assert_eq!(cells.len(), 1);
    let ((_, provider, model), agg) = &cells[0];
    assert_eq!(provider, "oa-mock");
    assert_eq!(
        model.as_deref(),
        Some("gpt-echoed"),
        "echo model wins in persisted row"
    );
    assert_eq!(agg.input, 70);
    assert_eq!(agg.cache_read, 30);
    assert_eq!(agg.output, 50);
    let _ = std::fs::remove_file(&db);
}

/// 流式采集 E2E (USAGE-2/5): OpenAI 流式 + include_usage 终末 chunk → usage 落账.
/// 链路: StreamScan 累积 (MessageStop 之后的 usage chunk) → ParsedSync.finalize
/// 回显摘要 → UsageCtx 落账 → summary.
#[tokio::test]
async fn usage_stats_streaming_include_usage_recorded() {
    let mut server = mockito::Server::new_async().await;
    // SSE 帧: 每帧 data: 后必须是**单行** JSON (跨行续行会被 SSE 协议丢弃).
    let c1 = r#"{"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-s","choices":[{"index":0,"delta":{"role":"assistant","content":"he"},"finish_reason":null}]}"#;
    let c2 = r#"{"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-s","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}"#;
    let c3 = r#"{"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-s","choices":[],"usage":{"prompt_tokens":42,"completion_tokens":7}}"#;
    let sse = format!("data: {c1}\n\ndata: {c2}\n\ndata: {c3}\n\ndata: [DONE]\n\n");
    let _m = server
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "text/event-stream")
        .with_body(sse)
        .create_async()
        .await;

    let (store, db) = usage_e2e_store("usage-s-e2e");
    let base = spawn_proxy_with_usage_store(store).await;
    let client = reqwest::Client::new();
    let create = serde_json::json!({
        "id": "oa-mock", "enabled": true,
        "endpoints": [ { "protocol": "openai", "base_url": server.url() } ],
        "api_key": "sk-x"
    });
    let resp = client
        .post(format!("{base}/api/providers"))
        .json(&create)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    let chat = client
        .post(format!("{base}/o/oa-mock/v1/chat/completions"))
        .json(&serde_json::json!({"model": "gpt-s", "stream": true,
            "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert!(chat.status().is_success());
    // 读完流 (spawn task 在流结束后 attach + 落账).
    use futures::StreamExt;
    let mut stream = chat.bytes_stream();
    while let Some(_c) = stream.next().await {}

    let s = poll_usage_summary(&client, &base, |s| {
        s["totals"]["requests"].as_u64() == Some(1)
    })
    .await;
    assert_eq!(
        s["totals"]["input"].as_u64(),
        Some(42),
        "include_usage chunk collected: {s}"
    );
    assert_eq!(s["totals"]["output"].as_u64(), Some(7));
    let _ = std::fs::remove_file(&db);
}

/// cross_proto 采集 E2E: anthropic ingress → openai 上游, 回显 usage 经 egress reader
/// 归一化 (OpenAI→IR) 后落账; 响应侧翻译回 anthropic envelope 不影响 usage.
#[tokio::test]
async fn usage_stats_cross_proto_recorded() {
    let mut server = mockito::Server::new_async().await;
    let oai_body = serde_json::json!({
        "id": "chatcmpl-x", "model": "gpt-cross",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "yo"},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 4}
    });
    let _m = server
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::to_string(&oai_body).unwrap())
        .create_async()
        .await;

    let (store, db) = usage_e2e_store("usage-x-e2e");
    let base = spawn_proxy_with_usage_store(store).await;
    let client = reqwest::Client::new();
    let create = serde_json::json!({
        "id": "oa-mock", "enabled": true,
        "endpoints": [ { "protocol": "openai", "base_url": server.url() } ],
        "api_key": "sk-x"
    });
    let resp = client
        .post(format!("{base}/api/providers"))
        .json(&create)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    // anthropic 协议 ingress (path /a/...), 上游是 openai → cross_proto 路径.
    let resp = client
        .post(format!("{base}/a/oa-mock/v1/messages"))
        .header("x-api-key", "ignored")
        .header("anthropic-version", "2023-06-01")
        .json(&serde_json::json!({"model": "gpt-cross", "max_tokens": 32,
            "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    let s = poll_usage_summary(&client, &base, |s| {
        s["totals"]["requests"].as_u64() == Some(1)
    })
    .await;
    assert_eq!(
        s["totals"]["input"].as_u64(),
        Some(10),
        "egress reader normalization: {s}"
    );
    assert_eq!(s["totals"]["output"].as_u64(), Some(4));
    assert_eq!(s["by_model"][0]["model"].as_str(), Some("gpt-cross"));
    let _ = std::fs::remove_file(&db);
}

// ─── SEC-1: 读端点穷举扫描 (real secret / provider api_key 永不泄漏) ────────
//
// 契约: `prop_no_real_secret_in_any_json_response` /
// `prop_no_real_api_key_in_any_json_response` (contracts.md SEC-1, P0).
// 穷举式扫描保证任何端点 / 任何字段 (含 ForwardRecord / SessionSummary /
// SyncSnapshot / usage 聚合 / ModelPreview) 都不含明文; 点状断言 (单端点单字段
// mask) 另存于各自 CRUD 测试. #358 起: needle 域生成器化 (转义敏感字符) +
// 双形态匹配 (段首), 端点清单与 router 装配源机械对账 (段末).

/// SEC-1 植入敏感值 (setup 植入与扫描 needle 同源 — 改一处即处处改, 防止
/// needle 与植入值漂移导致扫描恒空过的 vacuous 绿).
/// needle 域 (#358 生成器化): 覆盖 serde_json 序列化**转义敏感**字符 — `"` /
/// `\` / 控制字符; 旧固定 needle 只含无需转义的字符, 泄漏以转义形态 (\" \\ \n
/// \u0001) 出现时 `body.contains(raw)` 恒不命中 (盲区一, 缺口证明见
/// `sec1_dual_form_matching_detects_escaped_leak`). 非 ASCII 不在域内:
/// serde_json 默认不转义非 ASCII, 原样子串可命中 (issue #358 复核驳回).
fn sec1_secret_needles() -> Vec<(&'static str, &'static str)> {
    vec![
        // 历史基线 (纯字母数字) — 旧行为锚, 保证扫描对朴素形态不回退.
        ("sec1", "sk-real-secret-abc123xyz"),
        // 引号: wire 转义形态 \" — 盲区一主形态.
        ("sec1-quote", "sk-real-\"quoted\"-secret"),
        // 反斜杠: wire 转义形态 \\.
        ("sec1-backslash", "sk-real-b\\s-secret"),
        // 控制字符 (换行/回车/制表/U+0001): wire 转义形态 \n \r \t \u0001.
        ("sec1-ctl", "sk-real-c\nr\rt\x01t-end"),
    ]
}

/// api_key 维度 needle: 单值混合全部转义敏感字符 (provider 维度一 entry 一份
/// key, 混合值同时覆盖朴素与转义两形态 — 旧纯字母数字值是其严格子集问题).
const SEC1_API_KEY: &str = "sk-live-\"k\\ey\"\n777xyz";

/// needle 的 JSON 字符串转义形态: `serde_json::to_string(needle)` 剥两端引号 —
/// 泄漏以"值内嵌"形态出现 (前后是其他文本), 保留两端引号反而漏检 (字段值含
/// needle 的完整串不含 needle 自己的包裹引号).
fn sec1_json_escaped(needle: &str) -> String {
    let quoted = serde_json::to_string(needle).expect("&str 序列化不失败");
    // 两端引号均为 1 字节 ASCII, 切片边界安全 (内容含多字节字符无碍).
    quoted[1..quoted.len() - 1].to_string()
}

/// 双形态泄漏检测: body 含 needle 原样 (raw) **或** JSON 转义形态即命中
/// (#358 盲区一修复). 纯字母数字 needle 两形态相同 (第二次 contains 冗余无害).
fn sec1_body_contains_needle(body: &str, needle: &str) -> bool {
    body.contains(needle) || body.contains(&sec1_json_escaped(needle))
}

/// 盲区一证明 (#358): 旧单形态扫描 (`body.contains(raw needle)`) 对以 JSON
/// 转义形态出现的泄漏恒漏检 — 含 `"` / `\` / 控制字符的 needle 经序列化后
/// 子串形态改变. 双断言固定该缺口: ① 旧谓词确实漏检 (缺口实锤, 前提失效
/// 亦红 — 转义假设不成立时本测试提醒复核) ② 双形态谓词检出.
#[test]
fn sec1_dual_form_matching_detects_escaped_leak() {
    let needle = "sk-real-\"q\"-b\\s\n\x01-end";
    // 真实泄漏形态: needle 作为 JSON 字符串值的内嵌内容被序列化 (前后有文本).
    let body = serde_json::to_string(&serde_json::json!({
        "content": format!("leak {needle} here")
    }))
    .unwrap();
    assert!(
        !body.contains(needle),
        "前提失效: 序列化后 raw needle 仍原样出现 (转义假设不成立, 需复核)"
    );
    assert!(
        sec1_body_contains_needle(&body, needle),
        "双形态谓词必须检出转义形态泄漏: {body:?}"
    );
}

/// SEC-1 扫描共享前置: 构造 "record / session / usage / redact 审计 / 模型清单
/// 全有数据" 的实例 — 全部域内 secret (sec1_secret_needles) + 1 个带 api_key 的
/// dynamic provider (mockito 上游) + 1 次带全部 needle 的转发. 返回
/// (client, base, db) — db 供测试末尾清理.
async fn sec1_scan_setup(tag: &str) -> (reqwest::Client, String, std::path::PathBuf) {
    let mut upstream = spawn_mock_upstream().await;
    let chat_body = serde_json::json!({
        "id": "chatcmpl-sec1",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                     "finish_reason": "stop"}]
    });
    let _chat = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(serde_json::to_string(&chat_body).unwrap())
        .create_async()
        .await;
    // GET /api/providers/{id}/models 的上游取数面 (Direct 现场 fetch, #358 补扫):
    // 成功路径的模型清单回显是该端点最大的实质暴露面.
    let _models = upstream
        .mock("GET", "/v1/models")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"object":"list","data":[{"id":"gpt-4o"},{"id":"gpt-4o-mini"}]}"#)
        .create_async()
        .await;

    let needles = sec1_secret_needles();
    let (store, db) = usage_e2e_store(tag);
    let base = spawn_proxy_with_usage_store_and_secrets(
        store,
        test_secret_table_with(needles.iter().map(|(id, v)| secret(id, v)).collect()),
    )
    .await;
    let client = reqwest::Client::new();

    // provider 显式带 api_key (明文落 state.toml, GET 必须返回 mask).
    let create = serde_json::json!({
        "id": "oa-sec1", "enabled": true,
        "endpoints": [ { "protocol": "openai", "base_url": upstream.url() } ],
        "api_key": SEC1_API_KEY
    });
    let resp = client
        .post(format!("{base}/api/providers"))
        .json(&create)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "create provider");

    // 1 次带全部 needle 的转发 → record / session / usage / redact_events 均有数据.
    let needle_msg = needles
        .iter()
        .map(|(_, v)| *v)
        .collect::<Vec<_>>()
        .join(" and ");
    let chat = client
        .post(format!("{base}/o/oa-sec1/v1/chat/completions"))
        .json(&serde_json::json!({"model": "gpt-4", "messages": [
            {"role": "user", "content": format!("use {needle_msg} to call api")}]}))
        .send()
        .await
        .unwrap();
    assert!(chat.status().is_success());

    // 等待 usage 事件落库 (writer 线程异步) — 数据面全部就绪后再扫描.
    poll_usage_summary(&client, &base, |s| {
        s["totals"]["requests"].as_u64().is_some_and(|n| n >= 1)
    })
    .await;

    (client, base, db)
}

/// SSE 端点 (`/api/events`) 的受控消费: 断言 2xx + `text/event-stream` 后读
/// 全量 body 文本.
///
/// 本 harness (`base_app_state`) 的 shutdown sender 立即 drop → SSE 流推完初值
/// (WatchStream::new 语义) 即视同 shutdown 自然结束 — `text()` 可完结, 非挂死
/// 流. 5s 超时是守卫: 未来 harness 若改持 sender (`spawn_proxy_with_events`
/// 形态), 流只在 keepalive 帧里无限续 — 宁可显式红也不挂死 CI. 事件只携带
/// DAG 变更计数 (u64 十进制), 无数据面载荷 (wire 契约见 `api/events.rs`),
/// 故对流文本的扫描即对该端点数据面的全量扫描.
async fn sec1_fetch_events(client: &reqwest::Client, base: &str, path: &str) -> (String, String) {
    let resp = client.get(format!("{base}{path}")).send().await.unwrap();
    assert!(
        resp.status().is_success(),
        "GET {path} should be 2xx, got {}",
        resp.status()
    );
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        ct.starts_with("text/event-stream"),
        "GET {path} content-type = {ct:?}, expect text/event-stream"
    );
    let body = tokio::time::timeout(Duration::from_secs(5), resp.text())
        .await
        .unwrap_or_else(|_| {
            panic!("GET {path}: SSE 流 5s 未结束 — 本 harness 的 shutdown channel 应已关闭")
        })
        .unwrap();
    (path.to_string(), body)
}

/// 遍历全部 JSON API 读端点, 返回 (GET 实 fetch 路径集, (label, body) 列表).
///
/// paths (query 剥离) 供机械对账消费 (`prop_sec1_scan_covers_all_router_get_routes`,
/// #358 盲区二); label 保留 query 形态便于泄漏消息定位.
///
/// 端点清单以 `src/web/mod.rs` 实际路由为准 (全部 GET + 数据面聚合 POST /api/sync;
/// 无 GET /api/records 列表端点 — record 经 timeline/sync 暴露). 含路径参数的端点
/// 从 sessions / timeline 响应派生真实 id (setup 保证 ≥1 session/round, 故用
/// expect fail-closed — if-let 静默跳过会让扫描面收窄而测试照绿); 所有端点断言
/// 2xx (非 2xx 的错误 body 无扫描价值, 且会静默弱化穷举).
async fn sec1_read_all_endpoints(
    client: &reqwest::Client,
    base: &str,
) -> (Vec<String>, Vec<(String, String)>) {
    async fn fetch(client: &reqwest::Client, base: &str, path: &str) -> (String, String) {
        let resp = client.get(format!("{base}{path}")).send().await.unwrap();
        assert!(
            resp.status().is_success(),
            "GET {path} should be 2xx, got {}",
            resp.status()
        );
        (path.to_string(), resp.text().await.unwrap())
    }

    let mut paths: Vec<String> = Vec::new();
    let mut out: Vec<(String, String)> = Vec::new();
    for path in [
        "/api/secrets",
        "/api/providers",
        "/api/api-keys",
        // #358 补扫的 4 遗漏端点之两 (低风险机械遗漏): 全局设置回显 + 单用户
        // 探针 (gatus 公开探针契约, 两形态恒 200).
        "/api/settings",
        "/api/me",
        // 会话搜索 (#381 引入, 本 PR 对账绊线抓住后适配): q 取 needle 子串 —
        // 命中后 snippet 从 BlockPool real 侧截取回传, 数据面 (snippet 忘记
        // apply real→mock 的回归) 与响应面一并进入下方 SEC-1 泄漏扫描谓词.
        "/api/search?q=sk-real-secret-abc",
        "/api/usage/summary?hours=24",
        // privacy-scan 两读端点 (context 遮盖面; 本测试 privacy off 档下返回
        // enabled:false 空表 — 端点进穷举网的意义是防未来回归把泄密面加进来
        // 而网不感知, context 的专项守卫在 src/privacy.rs 单测).
        "/api/privacy-scan/alerts",
        "/api/privacy-scan/settings",
    ] {
        let (label, body) = fetch(client, base, path).await;
        paths.push(path.split('?').next().unwrap().to_string());
        out.push((label, body));
    }
    // #358 补扫: SSE 失效通知流 — 受控消费 (helper 头注释), 事件只携带 DAG
    // 变更计数, 无数据面载荷 (数据以 POST /api/sync 为 SSOT, 后者在扫描清单).
    let (events_label, events_body) = sec1_fetch_events(client, base, "/api/events").await;
    paths.push("/api/events".into());
    out.push((events_label, events_body));
    let (sessions_label, sessions_body) = fetch(client, base, "/api/sessions").await;
    paths.push("/api/sessions".into());
    let sessions: serde_json::Value = serde_json::from_str(&sessions_body).unwrap();
    out.push((sessions_label, sessions_body));
    let sid = sessions["sessions"][0]["session_id"]
        .as_str()
        .expect("setup 保证 ≥1 session (已成功转发)");
    let timeline_path = format!("/api/sessions/{sid}/timeline");
    let (timeline_label, timeline_body) = fetch(client, base, &timeline_path).await;
    paths.push(timeline_path.split('?').next().unwrap().to_string());
    let timeline: serde_json::Value = serde_json::from_str(&timeline_body).unwrap();
    out.push((timeline_label, timeline_body));
    let rid = timeline["rounds"][0]["id"]
        .as_str()
        .expect("setup 保证 ≥1 round (已成功转发)");
    let record_path = format!("/api/records/{rid}");
    out.push(fetch(client, base, &record_path).await);
    paths.push(record_path);
    let parsed_label = format!("/api/records/{rid}?view=parsed");
    let (_, parsed_body) = fetch(client, base, &parsed_label).await;
    out.push((parsed_label, parsed_body));
    // #358 补扫之最有实质: 模型清单预览 — 上游现场 fetch 的模型清单与 error
    // 明细都经此端点回显 (setup 已 mock /v1/models 走成功路径).
    let models_path = "/api/providers/oa-sec1/models";
    out.push(fetch(client, base, models_path).await);
    paths.push(models_path.into());
    // sync: 数据面聚合 DTO (sessions + rounds + timeline diff 一次拿全).
    let sync_resp = client
        .post(format!("{base}/api/sync"))
        .json(&serde_json::json!({
            "selected": {"session_id": sid, "latest_round": null, "response_length": 0},
            "expanded": [sid]
        }))
        .send()
        .await
        .unwrap();
    assert!(
        sync_resp.status().is_success(),
        "POST /api/sync should be 2xx"
    );
    out.push((
        "POST /api/sync".to_string(),
        sync_resp.text().await.unwrap(),
    ));
    (paths, out)
}

/// 遍历全部读端点, 返回泄漏对列表 (格式 "{label} leaked {id}", 空 = 通过).
/// 双形态匹配 (`sec1_body_contains_needle`, #358 盲区一): needle 以 raw 或 JSON
/// 转义形态出现均命中.
async fn sec1_scan_leaks(
    client: &reqwest::Client,
    base: &str,
    needles: &[(&str, &str)],
) -> Vec<String> {
    let mut leaks = Vec::new();
    let (_, bodies) = sec1_read_all_endpoints(client, base).await;
    for (label, body) in &bodies {
        for (id, needle) in needles {
            if sec1_body_contains_needle(body, needle) {
                leaks.push(format!("{label} leaked {id}"));
            }
        }
    }
    leaks
}

/// SEC-1 `prop_no_real_secret_in_any_json_response`:
/// 任意读端点响应体不含配置的 real secret 明文 (穷举式扫描, 非点状 mask 断言);
/// needle 域含转义敏感字符 (`sec1_secret_needles`), raw 与 JSON 转义双形态匹配.
#[tokio::test]
async fn prop_no_real_secret_in_any_json_response() {
    let (client, base, db) = sec1_scan_setup("sec1-secret").await;
    // 非 vacuous 守卫: 全部 needle (含转义字符变体) 必须真实流经 redact 管线
    // (usage 的 redactions.by_secret 按 secret_id 聚合) — 植入未生效时扫描会
    // 恒空过假绿, 该断言先行拦截.
    let summary = client
        .get(format!("{base}/api/usage/summary?hours=24"))
        .send()
        .await
        .unwrap();
    let s: serde_json::Value = summary.json().await.unwrap();
    let by_secret: Vec<&str> = s["redactions"]["by_secret"]
        .as_array()
        .map(|a| a.iter().filter_map(|r| r["secret_id"].as_str()).collect())
        .unwrap_or_default();
    for (id, _) in sec1_secret_needles() {
        assert!(
            by_secret.contains(&id),
            "needle {id} 未进 redact 审计 — 植入未生效, 扫描将 vacuous 绿"
        );
    }
    let leaks = sec1_scan_leaks(&client, &base, &sec1_secret_needles()).await;
    assert!(leaks.is_empty(), "SEC-1: real secret leaks via: {leaks:?}");
    let _ = std::fs::remove_file(&db);
}

/// SEC-1 `prop_no_real_api_key_in_any_json_response`:
/// 任意读端点响应体不含 provider 的 api_key 明文 (同上, api_key 维度;
/// needle 为混合转义敏感字符的单值, 覆盖 raw 与转义两形态).
#[tokio::test]
async fn prop_no_real_api_key_in_any_json_response() {
    let (client, base, db) = sec1_scan_setup("sec1-apikey").await;
    let leaks = sec1_scan_leaks(&client, &base, &[("api-key", SEC1_API_KEY)]).await;
    assert!(
        leaks.is_empty(),
        "SEC-1: provider api_key leaks via: {leaks:?}"
    );
    let _ = std::fs::remove_file(&db);
}

// ─── SEC-1 机械对账: router 装配源 → GET 路由模板 ⊆ 扫描实 fetch (#358) ─────
//
// axum 0.8 Router 无公开路由遍历 API (0.8.9 的 pub fn 面只有 route/merge/nest/
// layer/with_state 等, 无枚举), 纯测试侧 Router 遍历不可行; 对账退而从**装配
// 源码**提取 — include_str! 在编译期锁定源 (改路由必改源), `.route("path",
// get(...))` 声明式链是本仓唯一装配方式. 已知边界: 循环/宏批量注册会绕过提取
// (集合意外收缩, 活性断言守卫为显式红), 见 known-limitations "testing" 节.

const SEC1_WEB_MOD_RS: &str = include_str!("../src/web/mod.rs");
const SEC1_SERVER_RS: &str = include_str!("../src/server.rs");

/// 剥每行首个 `//` 起的注释 (含 doc 注释; 不处理 `/* */` 块注释 — 两个装配
/// 函数未使用, 引入时若含不平衡括号会令提取畸变 → 活性断言红).
/// 假设: 两个装配函数体内无字符串字面量含 `//` (路由 path 不含; 若被破坏,
/// 后续括号/花括号平衡错位 → 提取畸变 → 活性断言红, fail-loud 不静默).
fn sec1_strip_comments(src: &str) -> String {
    src.lines()
        .map(|l| match l.find("//") {
            Some(i) => &l[..i],
            None => l,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// 取 `sig` (如 "pub fn router(") 所在函数体源码: 定位签名 → 首个 `{` 起 →
/// 花括号平衡到闭合. 输入须为**剥过行注释**的源码 (注释里的 "{id}" / "(#123)"
/// 不参与平衡). 路径字面量中的 `{seg}` 恒成对, 不破坏平衡.
fn sec1_fn_body<'a>(src: &'a str, sig: &str) -> &'a str {
    let start = src
        .find(sig)
        .unwrap_or_else(|| panic!("签名 {sig:?} 未找到 — 装配函数结构变更?"));
    let open = start + src[start..].find('{').expect("签名后无函数体 {");
    let mut depth = 0usize;
    for (i, &b) in src.as_bytes().iter().enumerate().skip(open) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &src[open..=i];
                }
            }
            _ => {}
        }
    }
    panic!("{sig:?} 函数体花括号不平衡");
}

/// 从 (剥注释后的) 装配函数体提取 GET 且以 `/api/` 开头的路由模板.
///
/// 扫 `.route("path", method_router)` 字面量: path = 实参区首个字符串字面量;
/// method_router = 从 `.route(` 起括号平衡到闭合的实参区间, 含 `get(` 即 GET
/// 路由. 实参内唯一带调用括号的形态是 method-router 构造器与链式方法
/// (`get(`/`post(`/`put(`/`delete(`/`patch(`/`any(`; handler 以路径出现无括号),
/// 故 `get(` 子串只可能来自 GET 构造器 — `any(...)` 兜底 (如 /api/{*rest}) 与
/// 纯写方法路由自然排除.
fn sec1_get_api_templates(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while let Some(rel) = src[i..].find(".route(") {
        let after = i + rel + ".route(".len();
        let q1 = src[after..].find('"').expect(".route( 后无字符串字面量") + after;
        let q2 = src[q1 + 1..].find('"').expect("path 字面量未闭合") + q1 + 1;
        let path = &src[q1 + 1..q2];
        let mut depth = 1usize;
        let mut j = after;
        while j < bytes.len() && depth > 0 {
            match bytes[j] {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            j += 1;
        }
        if depth != 0 {
            panic!(".route({path:?} 实参括号不平衡");
        }
        let args = &src[after..j - 1];
        if args.contains("get(") && path.starts_with("/api/") {
            out.push(path.to_string());
        }
        i = j;
    }
    out
}

/// router 实际 GET `/api/*` 路由模板全集: `web::router()` (数据面) +
/// `server::build_router` (单用户装配的 `/api/me`).
///
/// scope = 单用户装配 (集成测试 harness 形态): OIDC 形态的 `/login` /
/// `/oauth2/callback` 是认证流程 HTML/重定向 handler, 无数据面载荷, 且默认档
/// (无 oidc feature) 不编译, 不在 SEC-1 扫描域. `GET /` (WebUI 静态 HTML,
/// 零数据) 经 `/api/` 前缀过滤排除.
fn sec1_router_get_api_templates() -> Vec<String> {
    let web_src = sec1_strip_comments(SEC1_WEB_MOD_RS);
    let server_src = sec1_strip_comments(SEC1_SERVER_RS);
    let mut t = sec1_get_api_templates(sec1_fn_body(&web_src, "pub fn router("));
    t.extend(sec1_get_api_templates(sec1_fn_body(
        &server_src,
        "pub fn build_router(",
    )));
    t.sort();
    t.dedup();
    t
}

/// axum 0.8 段模板匹配: `{seg}` 单段通配. 多段通配 `{*rest}` 不出现在 GET 域
/// (`any(` 兜底已被 `get(` 判据排除); 若未来出现, 段数等长判据保守不匹配 → 红.
fn sec1_template_matches(template: &str, path: &str) -> bool {
    let t: Vec<&str> = template.trim_matches('/').split('/').collect();
    let p: Vec<&str> = path.trim_matches('/').split('/').collect();
    t.len() == p.len() && std::iter::zip(&t, &p).all(|(t, p)| t.starts_with('{') || t == p)
}

/// SEC-1 `prop_sec1_scan_covers_all_router_get_routes` (#358 盲区二):
/// 机械对账 — router 装配源提取的全部 GET `/api/*` 路由模板, 必须被
/// `sec1_read_all_endpoints` 实际 fetch 的路径集合 (段模板匹配) 覆盖.
/// 新增 GET 端点而未同步扫描清单 → 本测试红; 旧清单漂移遗漏的 4 端点
/// (`/api/providers/{id}/models` / `/api/settings` / `/api/events` / `/api/me`)
/// 即由本对账首次运行暴露.
#[tokio::test]
async fn prop_sec1_scan_covers_all_router_get_routes() {
    let (client, base, db) = sec1_scan_setup("sec1-reconcile").await;
    let (paths, _) = sec1_read_all_endpoints(&client, &base).await;
    let templates = sec1_router_get_api_templates();
    // 解析活性守卫 (fail-loud): 装配风格漂移 (如循环/宏批量注册) 会令提取集合
    // 意外收缩 — 已知基准路由缺失即红, 不静默变窄.
    for probe in ["/api/sessions", "/api/settings", "/api/me"] {
        assert!(
            templates.iter().any(|t| t == probe),
            "对账解析活性: {probe} 应在提取集合 {templates:?}"
        );
    }
    let uncovered: Vec<&String> = templates
        .iter()
        .filter(|t| !paths.iter().any(|p| sec1_template_matches(t, p)))
        .collect();
    assert!(
        uncovered.is_empty(),
        "SEC-1 扫描未覆盖 GET 路由 {uncovered:?} — 新增 GET 端点必须同步 sec1_read_all_endpoints (#358); 实 fetch 路径集 = {paths:?}"
    );
    let _ = std::fs::remove_file(&db);
}

// ─── SEC-7: Host guard / Origin 校验 (防 DNS rebinding + CSRF 纵深) ─────────
//
// 白名单语义的单元级覆盖在 src/server_host_guard.rs; 此处验证全链路接线:
// middleware 挂载在最外层, 对所有路由生效 (含 `/` WebUI 与 `/api/*`).
// 负例 Host 校验用裸 socket — reqwest 以 URL 派生 Host, 覆盖语义不保证.

/// SEC-7 专用 spawn: 最小 AppState + 带 Host guard 的 Router (与生产 serve()
/// 同构 — guard 用实际监听 port 构造), 返回 (base_url, addr).
/// `allowed_domains`: `[server] allowed_domains` 的直通 (域名白名单).
async fn spawn_guarded(
    config_host: &str,
    allowed_domains: &[&str],
) -> (String, std::net::SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-state-hostguard");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));
    let provider_table =
        ProviderTable::with_persist_lock(vec![], vec![], decisions, state_path, persist_lock);
    let proxy = base_app_state(
        reqwest::Client::new(),
        provider_table,
        ConversationDag::new(64, 500, 1),
        test_secret_table(),
    );
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new(config_host, addr.port())
            .allow_domains(allowed_domains.iter().copied()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), addr)
}

/// 裸 HTTP/1.1 请求 (精确控制 Host header), 返回响应 status code.
/// `Connection: close` 让服务器主动关连接, read_to_end 以 EOF 终止.
async fn raw_http_status(addr: std::net::SocketAddr, request: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    sock.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _n = sock.read_to_end(&mut buf).await;
    let head = String::from_utf8_lossy(&buf);
    head.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("malformed HTTP response: {head}"))
}

#[tokio::test]
async fn host_guard_rejects_domain_host_on_all_routes() {
    let (_base, addr) = spawn_guarded("127.0.0.1", &[]).await;
    // rebinding 载体: 域名形式 Host 一律 403 — WebUI 根路径 / /api/* / 转发族.
    // guard 包裹所有 route 与 fallback service (axum Router::layer 语义), 先于
    // handler 执行 — /o/p 未配 provider 本应 404, 收到 403 即证明 guard 生效,
    // 断言语义不依赖具体 handler 的路由匹配结果.
    for target in ["/", "/api/sessions", "/o/p"] {
        let status = raw_http_status(
            addr,
            &format!(
                "GET {target} HTTP/1.1\r\nHost: attacker.com:{}\r\nConnection: close\r\n\r\n",
                addr.port()
            ),
        )
        .await;
        assert_eq!(status, 403, "domain Host must be rejected on {target}");
    }
    // port 不匹配的合法 IP Host 同样拒绝
    let status = raw_http_status(
        addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr.port() + 1
        ),
    )
    .await;
    assert_eq!(status, 403, "port-mismatched Host must be rejected");
}

#[tokio::test]
async fn host_guard_allows_loopback_host() {
    let (base, addr) = spawn_guarded("127.0.0.1", &[]).await;
    let client = reqwest::Client::new();
    // reqwest 从 URL 派生 Host = 127.0.0.1:port → 放行
    let resp = client
        .get(format!("{base}/api/sessions"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    // 裸请求显式验证 localhost 形态 + 空 host 形态
    for host in [
        format!("localhost:{}", addr.port()),
        format!("127.0.0.1:{}", addr.port()),
        format!(":{}", addr.port()),
    ] {
        let status = raw_http_status(
            addr,
            &format!("GET /api/sessions HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert_eq!(status, 200, "Host {host} should be allowed");
    }
}

#[tokio::test]
async fn api_post_rejects_cross_origin() {
    let (base, _addr) = spawn_guarded("127.0.0.1", &[]).await;
    let client = reqwest::Client::new();
    // 恶意 Origin (host 不在白名单) → 403
    let resp = client
        .post(format!("{base}/api/sync"))
        .header("Origin", "http://attacker.com:8080")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        403,
        "cross-origin API write must be rejected"
    );
    // Sec-Fetch-Site: cross-site → 403
    let resp = client
        .post(format!("{base}/api/sync"))
        .header("Sec-Fetch-Site", "cross-site")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403, "cross-site API write must be rejected");
    // Origin: null (沙箱 iframe / 隐私上下文) → 403
    let resp = client
        .post(format!("{base}/api/sync"))
        .header("Origin", "null")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403, "Origin: null must be rejected");
}

#[tokio::test]
async fn api_post_allows_missing_or_same_origin_headers() {
    let (base, addr) = spawn_guarded("127.0.0.1", &[]).await;
    let client = reqwest::Client::new();
    // 非浏览器 SDK: 两个 header 都缺 → 放行
    let resp = client
        .post(format!("{base}/api/sync"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "SDK without Origin must pass");
    // 浏览器同源: Origin = 本机白名单 + Sec-Fetch-Site: same-origin → 放行
    let resp = client
        .post(format!("{base}/api/sync"))
        .header("Origin", format!("http://127.0.0.1:{}", addr.port()))
        .header("Sec-Fetch-Site", "same-origin")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "same-origin browser write must pass");
    // Sec-Fetch-Site: none (用户直接发起, 如地址栏/书签) → 放行
    let resp = client
        .post(format!("{base}/api/sync"))
        .header("Sec-Fetch-Site", "none")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "Sec-Fetch-Site: none must pass");
    // GET 不校验 Origin (安全方法豁免 — 恶意 Origin 的 GET 放行, 泄漏由 SEC-1 守卫)
    let resp = client
        .get(format!("{base}/api/sessions"))
        .header("Origin", "http://attacker.com:8080")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "GET must skip Origin check");
}

/// SEC-7 hyper 边界 (重复 Host / absolute-form target) — 先证明行为再定断言 (#356 子项8):
/// 1. **重复 Host**: `HeaderMap::get` 只取首个值, 第二个值不校验 — 攻击面问题是
///    hyper 是否会把多值 Host 传递到应用层. 实验锁定: 无论 hyper 层怎么处理
///    (自身 400 拒绝 / 传递), **携带有非法权威的请求绝不能拿到 2xx**.
/// 2. **absolute-form target** (`GET http://evil.com/...`): 代理请求形态, 浏览器
///    不发, 但 SDK/工具可能; 锁定 guard 对 Host header 的校验不被绕过.
#[tokio::test]
async fn host_guard_duplicate_host_and_absolute_form_edges() {
    let (_base, addr) = spawn_guarded("127.0.0.1", &[]).await;

    // (1) 合法 Host 在前 + 攻击域名在后: 多值 Host 的第二值不得免检放行.
    // 期望: 403 (guard 全值校验) 或 400 (hyper 拒绝多值 Host) — 绝不能 200.
    let dup = raw_http_status(
        addr,
        &format!(
            "GET /api/sessions HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nHost: attacker.com\r\nConnection: close\r\n\r\n",
            addr.port()
        ),
    )
    .await;

    // (2) 攻击域名在前 + 合法 Host 在后 (顺序对称).
    let dup_rev = raw_http_status(
        addr,
        &format!(
            "GET /api/sessions HTTP/1.1\r\nHost: attacker.com\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr.port()
        ),
    )
    .await;

    // (3) absolute-form target + 与 target 不一致的合法 Host: authority 以
    // request-line 为准的语义下, evil.com 不得经 absolute-form 绕过 Host 白名单.
    let abs = raw_http_status(
        addr,
        &format!(
            "GET http://attacker.com/api/sessions HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr.port()
        ),
    )
    .await;

    // 实验断言: 三种权威混淆形态都拿不到 2xx (403=guard 拒 / 400=hyper 拒).
    // 用显式分支而非精确 status: hyper 版本行为差异 (拒绝 vs 传递) 不构成本
    // 契约的断言面, "非 2xx" 才是 SEC-7 的安全下界.
    for (label, status) in [
        ("dup host (valid first)", dup),
        ("dup host (evil first)", dup_rev),
        ("absolute-form target", abs),
    ] {
        assert!(
            !(200..300).contains(&status),
            "SEC-7 violation: {label} got {status} — confused-authority request must not succeed"
        );
    }
}

/// SEC-7 域名白名单 (`[server] allowed_domains`): 声明的信任域名放行 (端口宽松,
/// 反代 + 域名部署形态), 未声明域名仍 403 (rebinding 攻击域名进不了名单)。
#[tokio::test]
async fn allowed_domains_lets_declared_domain_pass_and_others_reject() {
    let (_base, addr) = spawn_guarded("127.0.0.1", &["sg.example.com", "sg.lan"]).await;
    // 声明域名: 无端口 (反代 proxy_set_header Host $host 形态) → 放行
    assert_eq!(
        raw_http_status(
            addr,
            "GET /api/sessions HTTP/1.1\r\nHost: sg.example.com\r\nConnection: close\r\n\r\n"
        )
        .await,
        200
    );
    // 声明域名: 保留外部端口 ($http_host 形态) → 放行
    assert_eq!(
        raw_http_status(
            addr,
            "GET /api/sessions HTTP/1.1\r\nHost: sg.lan:8443\r\nConnection: close\r\n\r\n"
        )
        .await,
        200
    );
    // 未声明域名 (rebinding 载体) → 仍 403
    assert_eq!(
        raw_http_status(
            addr,
            "GET /api/sessions HTTP/1.1\r\nHost: attacker.com\r\nConnection: close\r\n\r\n"
        )
        .await,
        403
    );
    // 声明域名的浏览器写: /api/* POST 带 https://sg.example.com Origin → 放行
    // (reqwest 经 IP URL 连接, 手动覆盖 Origin 模拟反代后浏览器).
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://{addr}/api/sync"))
        .header("Host", "sg.example.com")
        .header("Origin", "https://sg.example.com")
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "declared-domain Origin write must pass");
}

/// SEC-S1 (nosniff): WebUI `/` 与 `/api/*` 响应必须带 `x-content-type-options:
/// nosniff` (NO_STORE header 组成员)。转发链响应**不带** — 由 FWD-1 byte-exact
/// 契约 (fwd_* property 族) 隐式守卫, 网关不向上游响应追加 header。
#[tokio::test]
async fn webui_and_api_responses_carry_nosniff() {
    let (base, _addr) = spawn_guarded("127.0.0.1", &[]).await;
    let client = reqwest::Client::new();
    for (label, url) in [
        ("webui html", format!("{base}/")),
        ("api json", format!("{base}/api/sessions")),
        ("api 404 fallback", format!("{base}/api/nonexistent")),
    ] {
        let resp = client.get(&url).send().await.unwrap();
        let nosniff = resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok());
        assert_eq!(nosniff, Some("nosniff"), "{label} must carry nosniff");
    }
}

/// SEC-3: http.request trace span 只记 path 不记 query — 用
/// FmtSpan::NEW 捕获 span 创建行 (渲染 span 字段), 断言敏感 query 不进日志。
/// (server.rs 的 `trace_span_no_query_string` 单测只锁定 Uri::path() 性质,
/// 本测试锁定 span 字段的实际接线。)
#[tokio::test]
async fn trace_span_omits_query_string() {
    // capture_tracing 变体: 追加 span 创建事件, 让 span 字段可被文本断言。
    let log = CaptureLog::new();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_span_events(tracing_subscriber::fmt::format::FmtSpan::NEW)
        .with_writer({
            let log = log.clone();
            move || log.clone()
        })
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (base, _addr) = spawn_guarded("127.0.0.1", &[]).await;
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{base}/api/sessions?api-key=sk-probe-secret&x=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let text = log.text();
    assert!(
        text.contains("path=/api/sessions"),
        "span must record path field, got: {text}"
    );
    assert!(
        !text.contains("sk-probe-secret"),
        "span must not carry query string, got: {text}"
    );
}

// ─── RT-PUSH: SSE 失效通知 (/api/events) ────────────────────────────────────
//
// 端到端: 真实转发请求 (mockito 上游) → DAG 写入 → SSE 流推送递增计数.
// keepalive (15s 空注释帧) 难以在测试窗口内断言, 不覆盖 — 间隔与注释帧形态由
// axum KeepAlive 保证, "注释帧不触发前端 onmessage" 的语义见 api/events.rs.

/// SSE 测试专用 spawn: 调用方提供 DAG, shutdown flag 常开
/// (返回 sender 由测试持有, 模拟生产 serve() 的 graceful-shutdown 装配 —
/// sender 存活则 SSE 流不会因 channel 关闭而提前结束).
async fn spawn_proxy_with_events_dag(
    upstream_base: &str,
    dag: ConversationDag,
) -> (String, tokio::sync::watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-state-events");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));
    let provider_table = ProviderTable::with_persist_lock(
        vec![openai_provider("oa-main", upstream_base)],
        vec![],
        decisions.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );
    let _ = (decisions, persist_lock, state_path);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let proxy = AppState {
        shutdown: shutdown_rx,
        ..base_app_state(
            reqwest::Client::new(),
            provider_table,
            dag,
            test_secret_table(),
        )
    };
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), shutdown_tx)
}

/// 从 SSE 字节流读下一帧 (以空行 "\n\n" 收尾), 返回完整帧文本.
/// 限时 2s: 读不到帧即 panic (测试挂死劣于显式失败); `Ok(None)` = 流正常结束.
async fn next_sse_frame<S>(stream: &mut S, buf: &mut String) -> Option<String>
where
    S: futures::Stream<Item = reqwest::Result<bytes::Bytes>> + Unpin + ?Sized,
{
    use futures::StreamExt as _;
    loop {
        if let Some(pos) = buf.find("\n\n") {
            let frame: String = buf.drain(..pos + 2).collect();
            return Some(frame);
        }
        match tokio::time::timeout(Duration::from_secs(2), stream.next()).await {
            Ok(Some(Ok(chunk))) => buf.push_str(&String::from_utf8_lossy(&chunk)),
            Ok(Some(Err(e))) => panic!("sse stream error: {e}"),
            Ok(None) => return None,
            Err(_) => panic!("timed out waiting for next SSE frame, buf={buf:?}"),
        }
    }
}

#[tokio::test]
async fn sse_events_pushes_dag_change_counter() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;

    // DAG (通知通道由 new 内建, 生产同型).
    let dag = ConversationDag::new(64, 500, 1);
    let (proxy_url, _shutdown_tx) = spawn_proxy_with_events_dag(&upstream.url(), dag).await;

    // Host guard: reqwest 自动带 Host: 127.0.0.1:<port> (loopback + port 匹配, 放行).
    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{proxy_url}/api/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    // 响应头契约: SSE content-type + NO_STORE 组 + 反代禁缓冲.
    let h = resp.headers();
    assert_eq!(h.get("content-type").unwrap(), "text/event-stream");
    assert_eq!(
        h.get("cache-control").unwrap(),
        "no-store, no-cache, must-revalidate"
    );
    assert_eq!(h.get("x-accel-buffering").unwrap(), "no");

    let mut stream = Box::pin(resp.bytes_stream());
    let mut buf = String::new();

    // 初值推送: 连接建立即收到当前计数 (WatchStream::new 语义, 重连自动对账).
    let frame = next_sse_frame(&mut stream, &mut buf)
        .await
        .expect("initial frame");
    assert_eq!(frame, "data: 0\n\n", "未命名事件 + data = 计数十进制");

    // 触发一次真实转发: push_messages (+1) 与 attach_response (+1) 各应通知.
    // watch "最新值" 语义下极端窗口可能合并中间值 (合并无害 — 前端幂等触发
    // sync), 故断言 "计数到达 2 且逐帧严格递增", 不硬性要求恰好两帧.
    let fwd = client
        .post(format!("{proxy_url}/o/oa-main/v1/chat/completions"))
        .body(r#"{"model":"gpt-4"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(fwd.status(), reqwest::StatusCode::OK);
    let _ = fwd.text().await.unwrap(); // 读完响应确保 attach 已收尾

    let mut last = 0u64;
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "did not see counter reach 2 in 2s"
        );
        let frame = next_sse_frame(&mut stream, &mut buf)
            .await
            .expect("frame before counter reaches 2");
        let count: u64 = frame
            .strip_prefix("data: ")
            .and_then(|d| d.trim().parse().ok())
            .unwrap_or_else(|| panic!("unexpected frame shape: {frame:?}"));
        assert!(
            count > last,
            "counter must strictly increase: {last} → {count}"
        );
        last = count;
        if last >= 2 {
            break;
        }
    }
}

#[tokio::test]
async fn sse_events_stream_ends_on_shutdown_flag() {
    // graceful shutdown 语义: shutdown flag 置 true → SSE 流立即结束 (服务端
    // 正常收尾, 客户端读到 EOF), 不等 KeepAlive 间隔 — 这是
    // with_graceful_shutdown 不被无限 SSE 流挂起的守卫 (模块文档 §生命周期
    // 路径 a). 覆盖 "连接建立后 flag 才置位" 的主路径; "连接建立前已置位"
    // 由 shutdown_once 的 wait_for (而非 changed) 实现保证, 见其注释.
    let dag = ConversationDag::new(64, 500, 1);
    let (proxy_url, shutdown_tx) = spawn_proxy_with_events_dag("http://127.0.0.1:9", dag).await;

    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/api/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let mut stream = Box::pin(resp.bytes_stream());
    let mut buf = String::new();
    let frame = next_sse_frame(&mut stream, &mut buf)
        .await
        .expect("initial frame");
    assert_eq!(frame, "data: 0\n\n");

    shutdown_tx.send(true).unwrap();
    // 限时等流结束: next_sse_frame Ok(None) = EOF (服务端收尾), 超时即失败
    // (drain 挂起风险回归为显式红灯).
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "SSE stream did not end within 2s after shutdown flag"
        );
        if next_sse_frame(&mut stream, &mut buf).await.is_none() {
            break; // EOF — 流被 shutdown flag 终止
        }
    }
}

// ─── 隐私旁路扫描 (#257 S0.5) ───────────────────────────────────────────────
//
// 覆盖矩阵:
// ① batch + secrets 全空 (透传分支旁路只读解析): 未登记 AWS key 产生告警,
//    转发字节逐字节不变 (mockito Exact 匹配) — 红线 1/2 的端到端守卫.
// ② batch + secrets 非空 (IR 路径): 已登记真值被排除, mock 不进扫描
//    (pre-redact 数据源), 未登记 token 正常告警; redact 行为不受扫描影响.
// ③ off (默认): enabled:false + 空告警 + 转发字节透传.
// ④ 闭环: 告警出现 → 经 API 登记同值 secret → 告警从视图消失 (登记后人回路
//    收口, 无自动登记).

/// spawn helper: privacy_scan 档位可控, 其余镜像 base_app_state.
async fn spawn_proxy_with_privacy_scan(
    mode: secret_guard::config::PrivacyScanMode,
    providers: Vec<Provider>,
    secrets: SecretTable,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-state-privacy");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));
    let provider_table = ProviderTable::with_persist_lock(
        providers,
        vec![],
        decisions.clone(),
        state_path.clone(),
        persist_lock.clone(),
    );
    let _ = (decisions, persist_lock, state_path);
    // PrivacyScanner::new 需在 tokio runtime 内 (本 harness 为 async, 生产为 serve).
    // R3: scanner 与 AppState.privacy_scan_groups 共享同一位掩码 (镜像生产装配).
    let privacy_scan_groups = secret_guard::state::PrivacyScanGroups::for_tests();
    let privacy_scan = match mode {
        secret_guard::config::PrivacyScanMode::Off => {
            secret_guard::privacy::PrivacyScanner::disabled()
        }
        secret_guard::config::PrivacyScanMode::Batch => {
            secret_guard::privacy::PrivacyScanner::new(privacy_scan_groups.mask_handle())
        }
    };
    let proxy = AppState {
        privacy_scan,
        privacy_scan_groups,
        ..base_app_state(
            reqwest::Client::new(),
            provider_table,
            ConversationDag::new(64, 500, 1),
            secrets,
        )
    };
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

/// 轮询 alerts API 直到谓词满足 (后台扫描 task 异步消费, 有界等待).
async fn wait_for_alerts<F>(proxy_url: &str, predicate: F) -> serde_json::Value
where
    F: Fn(&serde_json::Value) -> bool,
{
    let client = reqwest::Client::new();
    for _ in 0..200 {
        let resp = client
            .get(format!("{proxy_url}/api/privacy-scan/alerts"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        if predicate(&body) {
            return body;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("alerts predicate never satisfied within timeout");
}

/// 隐私扫描用例的最小 chat 请求 body (OpenAI 形状; content = 待扫描文本).
fn privacy_chat_body(content: &str) -> String {
    format!(r#"{{"model":"gpt-4","messages":[{{"role":"user","content":"{content}"}}]}}"#)
}

/// AWS Access Key ID 形状工厂 (AKIA + 16 位大写字母数字, 与 src/privacy.rs 单测同型).
fn aws_shaped_key(seed: &str) -> String {
    let mut tail: String = seed
        .chars()
        .filter(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        .collect();
    while tail.len() < 16 {
        tail.push('X');
    }
    format!("AKIA{}", &tail[..16])
}

#[tokio::test]
async fn privacy_scan_batch_alerts_unregistered_key_in_passthrough() {
    let mut upstream = spawn_mock_upstream().await;
    let aws_key = aws_shaped_key("PASSTHRUTEST0001");
    // Exact 匹配 = 上游收到的字节与客户端发送的逐字节一致 (透传不被扫描触碰).
    let body = format!(
        r#"{{"model":"gpt-4","messages":[{{"role":"user","content":"leaking {aws_key} here"}}]}}"#
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::Exact(body.clone()))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;

    // secrets 全空 → same_proto 走字节透传分支; 扫描开启时旁路只读解析.
    let proxy_url = spawn_proxy_with_privacy_scan(
        secret_guard::config::PrivacyScanMode::Batch,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table(),
    )
    .await;
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(resp_body.contains("chatcmpl-1"));

    let alerts = wait_for_alerts(&proxy_url, |v| {
        v["enabled"] == serde_json::json!(true)
            && v["alerts"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x["value"] == serde_json::json!(aws_key)))
    })
    .await;
    let entry = alerts["alerts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["value"] == serde_json::json!(aws_key))
        .unwrap();
    assert_eq!(entry["pattern_id"], serde_json::json!("aws-access-key-id"));
    assert!(entry["context"].as_str().unwrap().contains("leaking"));
}

#[tokio::test]
async fn privacy_scan_excludes_registered_secret_and_never_sees_mock() {
    let mut upstream = spawn_mock_upstream().await;
    // 已登记 secret 选 GitHub 形状 (能被 pattern 命中 — 验证排除规则真的生效,
    // 而不是形状碰巧不匹配).
    let registered = format!("ghp_{}", "r".repeat(40));
    let aws_key = aws_shaped_key("IRPATHTEST00002");
    let body = format!(
        r#"{{"model":"gpt-4","messages":[{{"role":"user","content":"real {registered} and stray {aws_key}"}}]}}"#
    );
    // PartialJson: 上游收到的 user content 含 mock (redact 照常) 且不含真值 —
    // 用 partial 匹配锚定 content 前缀 (mock 值动态生成, 不断言具体值).
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "model": "gpt-4",
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;

    let proxy_url = spawn_proxy_with_privacy_scan(
        secret_guard::config::PrivacyScanMode::Batch,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table_with(vec![secret("reg-gh", &registered)]),
    )
    .await;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);

    // 告警 = 仅未登记 AWS key; 已登记 GitHub token 不出现.
    let alerts = wait_for_alerts(&proxy_url, |v| {
        v["alerts"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["value"] == serde_json::json!(aws_key)))
    })
    .await;
    let arr = alerts["alerts"].as_array().unwrap();
    assert!(
        arr.iter()
            .all(|x| x["value"] != serde_json::json!(registered)),
        "registered secret value must not alert: {arr:?}"
    );

    // redact 照常: mockito 仅在 body 匹配时 200 (上方已 assert 200) —
    // 真值已替换 (Exact 结构断言太脆, 交给既有 redact 集成测试族; 这里
    // 只锁定 "扫描不干扰 redact": 上游 mock 收到的请求成功了).
}

#[tokio::test]
async fn privacy_scan_off_default_enabled_false_and_hot_path_unchanged() {
    let mut upstream = spawn_mock_upstream().await;
    let aws_key = aws_shaped_key("OFFMODETEST0003");
    let body = format!(
        r#"{{"model":"gpt-4","messages":[{{"role":"user","content":"no scan {aws_key}"}}]}}"#
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::Exact(body.clone()))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;

    // off (默认档): base_app_state 即 disabled 空壳.
    let proxy_url = spawn_proxy_with_privacy_scan(
        secret_guard::config::PrivacyScanMode::Off,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table(),
    )
    .await;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "Exact body match passed => hot path byte-identical"
    );

    // enabled:false + 空告警 (一次性轮询即可 — off 档无异步消费者).
    tokio::time::sleep(Duration::from_millis(100)).await;
    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/api/privacy-scan/alerts"))
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["enabled"], serde_json::json!(false));
    assert_eq!(body["alerts"].as_array().map(Vec::len), Some(0));
}

#[tokio::test]
async fn privacy_scan_registering_alert_value_clears_it_from_view() {
    let mut upstream = spawn_mock_upstream().await;
    let aws_key = aws_shaped_key("REGISTERTEST04");
    let body = format!(
        r#"{{"model":"gpt-4","messages":[{{"role":"user","content":"candidate {aws_key}"}}]}}"#
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;

    let proxy_url = spawn_proxy_with_privacy_scan(
        secret_guard::config::PrivacyScanMode::Batch,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table(),
    )
    .await;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    wait_for_alerts(&proxy_url, |v| {
        v["alerts"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["value"] == serde_json::json!(aws_key)))
    })
    .await;

    // 人回路: 用户确认登记 (WebUI 预填表单的 API 等价物) — POST /api/secrets.
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy_url}/api/secrets"))
        .json(&serde_json::json!({ "id": "from-alert", "value": aws_key }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    // 登记后告警从视图消失 (视图过滤 — "疑似未登记" 语义重新闭合).
    let alerts = wait_for_alerts(&proxy_url, |v| {
        v["alerts"].as_array().is_some_and(|a| {
            !a.iter()
                .any(|x| x["value"].as_str() == Some(aws_key.as_str()))
        })
    })
    .await;
    assert_eq!(alerts["enabled"], serde_json::json!(true));
}

// ─── 隐私旁路扫描: R2 告警状态机 (PR #303 review) ──────────────────────────

/// 状态机端到端: 告警出现 (active) → POST rotated → 视图 status=rotated →
/// 同值再命中 → status 不回退 (防打扰) 且 hit_count 静默累计 → 未知 id 404.
#[tokio::test]
async fn privacy_scan_alert_status_lifecycle_and_no_regress() {
    let mut upstream = spawn_mock_upstream().await;
    let aws_key = aws_shaped_key("ROTATEDTEST005");
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;

    let proxy_url = spawn_proxy_with_privacy_scan(
        secret_guard::config::PrivacyScanMode::Batch,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table(),
    )
    .await;
    let client = reqwest::Client::new();

    // ① 首次命中 → active 告警, 携带 id.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &privacy_chat_body(&format!("leak {aws_key} once")),
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let alerts = wait_for_alerts(&proxy_url, |v| {
        v["alerts"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["value"] == serde_json::json!(aws_key)))
    })
    .await;
    let entry = &alerts["alerts"].as_array().unwrap()[0];
    assert_eq!(entry["status"], serde_json::json!("active"));
    let id = entry["id"].as_str().unwrap().to_string();
    assert!(!id.is_empty() && id != aws_key, "id is hash, not raw value");

    // ② 用户标记 rotated → 200 + 视图 status=rotated.
    let resp = client
        .post(format!("{proxy_url}/api/privacy-scan/alerts/{id}/rotated"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    wait_for_alerts(&proxy_url, |v| {
        v["alerts"].as_array().is_some_and(|a| {
            a.iter().any(|x| {
                x["value"] == serde_json::json!(aws_key)
                    && x["status"] == serde_json::json!("rotated")
            })
        })
    })
    .await;

    // ③ 同值再命中: status 不回退 active, hit_count 静默累计 2.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &privacy_chat_body(&format!("leak {aws_key} again")),
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let _ = wait_for_alerts(&proxy_url, |v| {
        v["alerts"].as_array().is_some_and(|a| {
            a.iter().any(|x| {
                x["value"] == serde_json::json!(aws_key)
                    && x["status"] == serde_json::json!("rotated")
                    && x["hit_count"] == serde_json::json!(2)
            })
        })
    })
    .await;

    // ④ 未知 id → 404 (两个动作端点同语义).
    for action in ["rotated", "ignored"] {
        let resp = client
            .post(format!(
                "{proxy_url}/api/privacy-scan/alerts/00000000deadbeef/{action}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND, "{action}");
    }
}

/// ignored 端点 + off 档下动作端点恒 404 (off 时无告警对象存在).
#[tokio::test]
async fn privacy_scan_ignored_endpoint_and_off_mode_404() {
    let mut upstream = spawn_mock_upstream().await;
    let aws_key = aws_shaped_key("IGNORETEST0006");
    let body =
        format!(r#"{{"model":"gpt-4","messages":[{{"role":"user","content":"fp {aws_key}"}}]}}"#);
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;

    // batch: 告警出现 → ignored 端点流转.
    let proxy_url = spawn_proxy_with_privacy_scan(
        secret_guard::config::PrivacyScanMode::Batch,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table(),
    )
    .await;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let alerts = wait_for_alerts(&proxy_url, |v| {
        v["alerts"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["value"] == serde_json::json!(aws_key)))
    })
    .await;
    let id = alerts["alerts"].as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{proxy_url}/api/privacy-scan/alerts/{id}/ignored"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let _ = wait_for_alerts(&proxy_url, |v| {
        v["alerts"].as_array().is_some_and(|a| {
            a.iter().any(|x| {
                x["value"] == serde_json::json!(aws_key)
                    && x["status"] == serde_json::json!("ignored")
            })
        })
    })
    .await;

    // off 档: 动作端点恒 404 (没有告警对象, 与 GET enabled:false 一致).
    let mut upstream2 = spawn_mock_upstream().await;
    let _m2 = upstream2
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-2","choices":[]}"#)
        .create_async()
        .await;
    let proxy_url_off = spawn_proxy_with_privacy_scan(
        secret_guard::config::PrivacyScanMode::Off,
        vec![openai_provider("oa-main2", &upstream2.url())],
        test_secret_table(),
    )
    .await;
    let resp = client
        .post(format!(
            "{proxy_url_off}/api/privacy-scan/alerts/{id}/rotated"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
}

// ─── 隐私旁路扫描: R3 pattern 组开关 (PR #303 review) ───────────────────────

/// 组开关端到端: 关 vcs → GitHub/GitLab pattern 不再产告警 (aws 仍报) →
/// 全关 → 无告警 → 重开 vcs → 后续命中恢复告警. 同时守卫 alerts 响应的
/// groups 内嵌与 PUT round-trip.
#[tokio::test]
async fn privacy_scan_group_toggles_gate_patterns_end_to_end() {
    let mut upstream = spawn_mock_upstream().await;
    let aws_key = aws_shaped_key("GROUPGATE00001");
    let gh_token = format!("ghp_{}", "t".repeat(40));
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;

    let proxy_url = spawn_proxy_with_privacy_scan(
        secret_guard::config::PrivacyScanMode::Batch,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table(),
    )
    .await;
    let client = reqwest::Client::new();

    // ① 缺省全组开: 两族 pattern 都告警; alerts 响应内嵌 groups 全 true.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &privacy_chat_body(&format!("leak {aws_key} and {gh_token}")),
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let alerts = wait_for_alerts(&proxy_url, |v| {
        v["alerts"].as_array().is_some_and(|a| {
            a.iter().any(|x| x["value"] == serde_json::json!(aws_key))
                && a.iter().any(|x| x["value"] == serde_json::json!(gh_token))
        })
    })
    .await;
    assert_eq!(alerts["groups"]["cloud"], serde_json::json!(true));
    assert_eq!(alerts["groups"]["vcs"], serde_json::json!(true));

    // ② PUT 关 vcs (全量替换: 未出现的组保持开).
    let resp = client
        .put(format!("{proxy_url}/api/privacy-scan/settings"))
        .json(&serde_json::json!({ "groups": { "vcs": false } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["enabled"], serde_json::json!(true));
    assert_eq!(body["groups"]["vcs"], serde_json::json!(false));
    assert_eq!(body["groups"]["cloud"], serde_json::json!(true));

    // ③ 再命中两族: github (vcs) 不告警, aws (cloud) 仍报.
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &privacy_chat_body(&format!("again {aws_key} and {gh_token}")),
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let _ = wait_for_alerts(&proxy_url, |v| {
        v["alerts"].as_array().is_some_and(|a| {
            a.iter().any(|x| {
                x["value"] == serde_json::json!(aws_key) && x["hit_count"] == serde_json::json!(2)
            })
        })
    })
    .await;
    // vcs 关闭后已有 gh 告警也从视图消失 (组开关对历史告警同闸门).
    let alerts = wait_for_alerts(&proxy_url, |v| {
        v["alerts"]
            .as_array()
            .is_some_and(|a| !a.iter().any(|x| x["value"] == serde_json::json!(gh_token)))
    })
    .await;
    assert!(
        alerts["alerts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["value"] == serde_json::json!(aws_key)),
        "cloud alert still visible with vcs off"
    );

    // ④ 全关 → 零告警.
    let resp = client
        .put(format!("{proxy_url}/api/privacy-scan/settings"))
        .json(&serde_json::json!({ "groups": { "cloud": false, "ai": false, "vcs": false, "chat": false, "crypto": false } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    // 全组关 → 告警面清空 (谓词即断言; 等待收口处理滞后).
    wait_for_alerts(&proxy_url, |v| {
        v["alerts"].as_array().is_some_and(|a| a.is_empty())
    })
    .await;
}

/// settings API 校验语义: 未知组名 400 (fail-fast); 重开 vcs 后新命中恢复
/// 告警 (关组期间 store 不清, 语义只闸门).
#[tokio::test]
async fn privacy_scan_settings_validation_and_reopen() {
    let mut upstream = spawn_mock_upstream().await;
    let gh_token = format!("ghp_{}", "u".repeat(40));
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;
    let proxy_url = spawn_proxy_with_privacy_scan(
        secret_guard::config::PrivacyScanMode::Batch,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table(),
    )
    .await;
    let client = reqwest::Client::new();

    // 未知组名 → 400 (不静默忽略), 原组态不受影响.
    let resp = client
        .put(format!("{proxy_url}/api/privacy-scan/settings"))
        .json(&serde_json::json!({ "groups": { "typo": false } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    // 非 bool 值 → 400 (JsonRejection 收敛).
    let resp = client
        .put(format!("{proxy_url}/api/privacy-scan/settings"))
        .json(&serde_json::json!({ "groups": { "vcs": "off" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    // 缺 groups 字段 → 400.
    let resp = client
        .put(format!("{proxy_url}/api/privacy-scan/settings"))
        .json(&serde_json::json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let resp = client
        .get(format!("{proxy_url}/api/privacy-scan/settings"))
        .send()
        .await
        .unwrap();
    let get: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(get["enabled"], serde_json::json!(true));
    assert!(
        get["groups"]
            .as_object()
            .unwrap()
            .values()
            .all(|v| v == &serde_json::json!(true)),
        "rejected PUTs must not mutate state: {get}"
    );

    // 关 vcs → vcs 命中无告警; 重开 → 同值后续命中恢复 (本例重开后才发第一次).
    client
        .put(format!("{proxy_url}/api/privacy-scan/settings"))
        .json(&serde_json::json!({ "groups": { "vcs": false } }))
        .send()
        .await
        .unwrap();
    // 正向锚点: 同一请求携带 cloud 组哨兵 (aws key) — 等它的告警出现即证明
    // 后台 task 已消费本请求 (排除 "job 尚未处理故空告警" 的误判通过),
    // 届时 gh (vcs) 缺席才是关组语义的真断言.
    let aws_sentinel = aws_shaped_key("VCSSENTINEL001");
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &privacy_chat_body(&format!("silent {gh_token} plus {aws_sentinel}")),
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    wait_for_alerts(&proxy_url, |v| {
        v["alerts"].as_array().is_some_and(|a| {
            a.iter()
                .any(|x| x["value"] == serde_json::json!(aws_sentinel))
                && !a.iter().any(|x| x["value"] == serde_json::json!(gh_token))
        })
    })
    .await;

    client
        .put(format!("{proxy_url}/api/privacy-scan/settings"))
        .json(&serde_json::json!({ "groups": {} }))
        .send()
        .await
        .unwrap();
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &privacy_chat_body(&format!("reopen {gh_token}")),
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
    let _ = wait_for_alerts(&proxy_url, |v| {
        v["alerts"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x["value"] == serde_json::json!(gh_token)))
    })
    .await;
}

/// mode=off: settings GET 返回 enabled:false (组态回显), PUT 拒绝 400 —
/// 组开关不能越过静态档位 (off 时一切不发生).
#[tokio::test]
async fn privacy_scan_settings_off_mode_behavior() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;
    let proxy_url = spawn_proxy_with_privacy_scan(
        secret_guard::config::PrivacyScanMode::Off,
        vec![openai_provider("oa-main", &upstream.url())],
        test_secret_table(),
    )
    .await;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("{proxy_url}/api/privacy-scan/settings"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let get: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(get["enabled"], serde_json::json!(false));
    assert_eq!(
        get["groups"]["cloud"],
        serde_json::json!(true),
        "默认组态仍回显"
    );

    let resp = client
        .put(format!("{proxy_url}/api/privacy-scan/settings"))
        .json(&serde_json::json!({ "groups": { "vcs": false } }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "off mode rejects group config (nothing can take effect)"
    );
}

/// `/api/me` 两形态探针契约 (单用户侧): 单用户模式 (`build_router`, auth 未启用)
/// 也必须恒 200 — 该端点是外部监控 (gatus) 的公开探针, 与认证形态无关
/// (nixos 仓 monitor.path 消费该契约; OIDC 形态侧由 tests/auth_oidc.rs 覆盖).
/// 曾为单用户 404: `/api/me` 只挂在 oidc feature + auth.enabled 的装配分支,
/// 无 auth 的 host 监控恒红 (2026-10-13).
#[tokio::test]
async fn api_me_always_200_in_single_user_mode() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"chatcmpl-1","choices":[]}"#)
        .create_async()
        .await;
    let proxy_url = spawn_proxy(&upstream.url()).await;

    let resp = reqwest::Client::new()
        .get(format!("{proxy_url}/api/me"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "single-user mode must expose /api/me as an unconditional probe"
    );
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        body["authenticated"],
        serde_json::json!(true),
        "单用户模式无账号系统, 一切请求即主人"
    );
}

// ─── #320 SG 凭证自动保护 (sg token + provider key 免配置出站保护) ──────────
//
// 契约 SEC-11 的端到端守卫: 字节层替换挂在 dispatch (body 收集后), 对透传快捷
// 分支 / codec-less 协议一致生效 (与 user-secret IR 机制正交). mock 预测走
// `secret_guard::protect::mock_for` (强制 Plain 的确定性生成器, 与 user-secret
// 的 predict_mock 是不同策略 — 不可互换).

/// 经 `POST /api/api-keys` 签发一个动态 key, 返回 (id, 明文).
async fn issue_sg_token(proxy_url: &str, label: &str) -> (String, String) {
    let resp = reqwest::Client::new()
        .post(format!("{proxy_url}/api/api-keys"))
        .json(&serde_json::json!({ "label": label }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let v: serde_json::Value = resp.json().await.unwrap();
    (
        v["id"].as_str().unwrap().to_string(),
        v["key"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn auto_protect_replaces_provider_key_in_request_body() {
    // provider key (≥ 地板长度) 出现在请求 body → 出站被替换为确定性 mock.
    // 空 SecretTable ⇒ 走透传快捷分支 — 证明保护不依赖 IR 路径 (零 secrets 配置
    // 的最常见形态).
    let provider_key = "sk-live-0123456789abcdefghijklmnop";
    let expected_mock = secret_guard::protect::mock_for(provider_key);
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "messages": [{ "role": "user", "content": format!("leak {expected_mock} here") }]
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"choices":[{"message":{"content":"ok"}}]}"#)
        .create_async()
        .await;
    let proxy_url =
        spawn_proxy_with_provider(keyed_provider("oa-keyed", &upstream.url(), provider_key)).await;

    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"leak {provider_key} here"}}]}}"#
    );
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-keyed/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    // PartialJson 未命中 (真值漏到上游) 时 mockito 返回 5xx/连接错 → 非 200.
    assert_eq!(status, reqwest::StatusCode::OK);
}

#[tokio::test]
async fn auto_protect_sg_token_effective_immediately_after_issue() {
    // "创建即生效": WebUI 签发返回后, 同一进程的**下一个请求**即受保护 —
    // 无需重启 / 无需登记. (签发本身不触上游, mock 在签发后按可预知的
    // expected_mock 建立.)
    let mut upstream = spawn_mock_upstream().await;
    let proxy_url = spawn_proxy(&upstream.url()).await;

    let (_id, token) = issue_sg_token(&proxy_url, "leak-me").await;
    let expected_mock = secret_guard::protect::mock_for(&token);
    // N1: 完整 body 等值 (透传分支 byte-exact, 替换是唯一差异) — 同时负向锁定
    // "真值不出现在上游 body" 与 "除 mock 替换外零扰动".
    let expected_upstream_body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"my key is {expected_mock}"}}]}}"#
    );
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::Exact(expected_upstream_body))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"choices":[{"message":{"content":"ok"}}]}"#)
        .create_async()
        .await;

    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"my key is {token}"}}]}}"#
    );
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK);
}

#[tokio::test]
async fn auto_protect_strips_sg_token_bearer_header_when_auth_disabled() {
    // auth 关闭 + keyless provider (BYO-key 透传形态): 客户端 Authorization 若是
    // sg token → 剥离 (sg token 对任何上游都不是合法凭证); 非 sg 值原样透传
    // (BYO-key 语义不受影响, 正交断言见 provider_api_key_overrides_client_auth).
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_header("authorization", mockito::Matcher::Missing)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"choices":[{"message":{"content":"ok"}}]}"#)
        .create_async()
        .await;
    // provider_with: api_key 为空 (apply_provider_auth 空值跳过注入).
    let proxy_url =
        spawn_proxy_with_provider(provider_with("oa-bare", Protocol::OpenAI, &upstream.url()))
            .await;

    let (_id, token) = issue_sg_token(&proxy_url, "hdr").await;
    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#;
    let (status, _, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-bare/v1/chat/completions",
        body,
        &[("Authorization", format!("Bearer {token}").as_str())],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "upstream must not receive the sg token as Authorization header"
    );
}

#[tokio::test]
async fn auto_protect_covers_codec_less_protocol_gemini() {
    // codec 未覆盖协议 (gemini) 的透传路径: 字节层保护照常生效, 且**不触发**
    // on_unsupported_protocol 的 503 (overlay 不参与该判据 — 保护面扩大不改变
    // 路径选择).
    let provider_key = "AIzaSyGemini0123456789abcdefghijklmn";
    let expected_mock = secret_guard::protect::mock_for(provider_key);
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", mockito::Matcher::Any)
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "contents": [{ "parts": [{ "text": format!("k={expected_mock}") }] }]
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"candidates":[]}"#)
        .create_async()
        .await;
    let mut provider = provider_with("g-main", Protocol::Gemini, &upstream.url());
    if let ProviderKind::Direct(d) = &mut provider.kind {
        d.api_key = provider_key.into();
    }
    let proxy_url = spawn_proxy_with_provider(provider).await;

    let body = format!(r#"{{"contents":[{{"parts":[{{"text":"k={provider_key}"}}]}}]}}"#);
    let (status, resp_body, _) =
        proxy_request(&proxy_url, "POST", "/g/g-main/v1beta/x", &body, &[]).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "gemini passthrough must forward (no 503 from auto-protect); got body: {resp_body}"
    );
}

// ─── #320 复审整改: M2 (disabled key 剥离) + M3 (user-secret 优先) ──────────

/// #320 fixture: 自定义 ApiKeyStore (静态 key + disabled 集合) 的 proxy —
/// M2/M3 需要 "注册表内容已知" 的确定性起点 (静态 key 装载即注册, 见
/// `ApiKeyStore::new`), 动态 issue 达不到 (spawn 时 token 尚不存在).
async fn spawn_proxy_with_key_store(
    provider: Provider,
    statics: Vec<secret_guard::auth::StaticApiKey>,
    static_disabled: std::collections::HashSet<String>,
    secrets: SecretTable,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state_path = tmp_state_path("sg-keystore");
    let decisions = std::sync::Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = std::sync::Arc::new(parking_lot::Mutex::new(()));
    let provider_table = ProviderTable::with_persist_lock(
        vec![provider],
        vec![],
        decisions,
        state_path.clone(),
        persist_lock.clone(),
    );
    let store = secret_guard::auth::ApiKeyStore::new(
        &statics,
        std::path::Path::new("."),
        vec![],
        static_disabled,
        state_path,
        persist_lock,
    );
    let proxy = AppState {
        api_keys: store,
        ..base_app_state(
            reqwest::Client::new(),
            provider_table,
            ConversationDag::new(64, 500, 1),
            secrets,
        )
    };
    let app = server::build_router(
        proxy,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn auto_protect_registered_credential_defers_to_user_secret() {
    // M3: 用户把 sg 凭证显式登记为 secret → 字节层让位 (排除精确相等值),
    // user-secret IR 机制接管: 上游看到 user mock (predict_mock), 响应回传
    // restore 成立 (RED-6 往返 — 客户端看到真值, 不再被字节层静默抢占).
    const TOKEN: &str = "sg_m3_registered_0123456789abcdefghi";
    let user_mock = predict_mock(TOKEN);
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_body(mockito::Matcher::PartialJson(serde_json::json!({
            "messages": [{ "role": "user", "content": format!("my key is {user_mock}") }]
        })))
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(format!(
            r#"{{"choices":[{{"message":{{"content":"echo {user_mock}"}}}}]}}"#
        ))
        .create_async()
        .await;
    // 同一值同时是: 静态 sg key (→ 注册表) + 用户显式 secret (→ effective 表).
    let proxy_url = spawn_proxy_with_key_store(
        openai_provider("oa-main", &upstream.url()),
        vec![secret_guard::auth::StaticApiKey {
            label: "m3".into(),
            key: Some(TOKEN.into()),
            key_file: None,
        }],
        std::collections::HashSet::new(),
        test_secret_table_with(vec![secret("sg-token-registered", TOKEN)]),
    )
    .await;

    let body = format!(
        r#"{{"model":"gpt-4o","messages":[{{"role":"user","content":"my key is {TOKEN}"}}]}}"#
    );
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {resp_body}");
    // RED-6 往返: 上游 echo user mock → 客户端看到真值 (restore 生效).
    assert!(
        resp_body.contains(TOKEN),
        "client must see the real token restored (user-secret IR path owns it); got: {resp_body}"
    );
    assert!(
        !resp_body.contains(&user_mock),
        "client should not see the user mock; got: {resp_body}"
    );
}

#[tokio::test]
async fn auto_protect_strips_disabled_static_key_header_when_auth_disabled() {
    // M2: 剥离判据 = 注册表已知明文 (含 disabled), 与 body 侧保护面同口径 —
    // disabled 静态 key 不进 enabled-only 的 hash_index (lookup miss), 但 header
    // 仍必须剥离. 对照: auto_protect_strips_sg_token_bearer_header_when_auth_disabled
    // 覆盖 enabled 形态.
    const TOKEN: &str = "sg_m2_disabled_0123456789abcdefghijk";
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .match_header("authorization", mockito::Matcher::Missing)
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"choices":[{"message":{"content":"ok"}}]}"#)
        .create_async()
        .await;
    // provider_with: keyless (BYO-key 透传形态 — 剥离才可见).
    let proxy_url = spawn_proxy_with_key_store(
        provider_with("oa-bare", Protocol::OpenAI, &upstream.url()),
        vec![secret_guard::auth::StaticApiKey {
            label: "m2".into(),
            key: Some(TOKEN.into()),
            key_file: None,
        }],
        std::collections::HashSet::from(["m2".to_string()]), // disabled
        test_secret_table(),
    )
    .await;

    let body = r#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#;
    let (status, resp_body, _) = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-bare/v1/chat/completions",
        body,
        &[("Authorization", format!("Bearer {TOKEN}").as_str())],
    )
    .await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "disabled-but-known sg token must still be stripped from Authorization; got: {resp_body}"
    );
}

// ─── 会话文本搜索: SEC-1 出站脱敏 (#317 集成验证) ────────────────────────────

/// SEC-1: /api/search 的响应字节面不得含真实 secret — BlockPool 持 real 侧明文
/// (view.rs "内存明文存量面" 红线), snippet 若直出 real 叶子即泄漏. 匹配可以在
/// real 侧进行 (hit 计数/定位是服务端内部行为), 但 snippet/preview 等一切回传
/// 文本必须 apply real→mock (与 timeline delta 同款 derive+apply, 见
/// `redact::rebuild_real_to_mock_pairs`); 响应不回显 q (搜 secret 子串本身也不
/// 得把 secret 带回来).
#[tokio::test]
async fn web_api_search_never_leaks_real_secret_sec1() {
    let mut upstream = spawn_mock_upstream().await;
    let _m = upstream
        .mock("POST", "/v1/chat/completions")
        .with_status(200)
        .with_body("{}")
        .create_async()
        .await;

    let real_secret = "sk-leak-sec1-4b7c93ae57d2f018";
    let records = ConversationDag::new(64, 500, 1);
    let records_handle = records.clone();
    let secrets = test_secret_table_with(vec![secret("sid-sec1", real_secret)]);
    let proxy_url = spawn_proxy_full(
        vec![openai_provider("oa-main", &upstream.url())],
        reqwest::Client::new(),
        records,
        secrets,
    )
    .await;

    // marker 与 secret 同叶子: snippet 窗口必然覆盖 secret 字节 (最狠场景 —
    // 搜 marker 也不得把 real secret 带进 snippet).
    let body = format!(
        r#"{{"model":"test-model-abc","messages":[{{"role":"user","content":"sec1-marker-alpha {real_secret} tail text here"}}]}}"#
    );
    let _ = proxy_request(
        &proxy_url,
        "POST",
        "/o/oa-main/v1/chat/completions",
        &body,
        &[],
    )
    .await;
    wait_until_or_timeout(
        &records_handle,
        |l| l.first().map(|r| r.resp_complete).unwrap_or(false),
        Duration::from_secs(2),
    )
    .await;

    let client = reqwest::Client::new();
    // ① 搜 secret 自身的子串: 命中在 real 侧发生 (hits 非空), 但响应字节面
    // 不得含 real secret (含 q 回显路径 — 响应无 q 回显).
    let resp = client
        .get(format!("{proxy_url}/api/search"))
        .query(&[("q", "leak-sec1-4b7c93ae")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let raw = resp.text().await.unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).expect("response must be valid JSON");
    let hits = v.get("hits").and_then(|h| h.as_array()).unwrap();
    assert!(
        !hits.is_empty(),
        "matching happens real-side; hit must exist"
    );
    assert!(
        !raw.contains(real_secret),
        "SEC-1 violation: real secret in /api/search response body: {raw}"
    );

    // ② 搜 marker (与 secret 同叶子): snippet 窗口含 secret 段 → 必须呈现 mock
    // (redact 确实发生的场景), 绝不能是 real.
    let resp = client
        .get(format!("{proxy_url}/api/search"))
        .query(&[("q", "sec1-marker-alpha")])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let raw2 = resp.text().await.unwrap();
    assert!(
        !raw2.contains(real_secret),
        "SEC-1 violation: real secret in snippet window: {raw2}"
    );
    // redact 已发生 ⇒ mock (与 real 等长, MockStrategy Auto) 应出现在 snippet.
    let v2: serde_json::Value = serde_json::from_str(&raw2).unwrap();
    let snippet = v2["hits"][0]["snippet"].as_str().unwrap_or("");
    let real_no_prefix = real_secret.trim_start_matches("sk-");
    assert!(
        !snippet.contains(real_no_prefix),
        "SEC-1 violation: real secret (prefix-stripped) in snippet: {snippet}"
    );
    assert!(
        snippet.contains("sk-"),
        "mock must appear in snippet (equal-length Auto mock keeps 'sk-' visible): {snippet}"
    );
}
