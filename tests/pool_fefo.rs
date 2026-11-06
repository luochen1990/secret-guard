//! Pool 池调度 v2 (FEFO 策略) 集成测试 — 契约 POOL-7 端到端.
//!
//! 覆盖 `policy = "fefo"` 下 dispatch 路由对遥测排序的消费:
//! - 瓶颈窗最早重置的成员成为出口 (易腐库存先出);
//! - 遥测 blocked (任一窗口 remaining ≤ 0) 成员垫底, 列表头不再是出口.
//!
//! 遥测灌入: 直接构造 `PoolStates::with_telemetry` + `apply_poll` (pub 观察
//! 面) — worker 轮询路径 (monitor HTTP) 的信封解析由 `pool_telemetry` 单测
//! 锁定, 这里只验证 "已有遥测 ⇒ 路由按 FEFO 消费" 的集成链路.
//! harness 镜像 `tests/pool_failover.rs` (测试构造 SSOT).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use secret_guard::pool_telemetry::{PoolTelemetry, WindowTel};
use secret_guard::{
    dag::ConversationDag,
    pool::PoolStates,
    provider::{
        DirectProvider, Endpoint, ExhaustConfig, PoolPolicy, PoolProvider, Protocol, Provider,
        ProviderKind, ProviderTable,
    },
    secrets::SecretTable,
    server,
    state::AppState,
};
use tokio::net::TcpListener;

// ─── harness (镜像 tests/pool_failover.rs) ───────────────────────────────────

fn tmp_state_path(label: &str) -> std::path::PathBuf {
    let id = uuid::Uuid::new_v4().to_string();
    let path = std::path::PathBuf::from(format!("/tmp/opencode/tmp/pool-fefo-{label}-{id}.toml"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    path
}

fn test_api_key_store() -> secret_guard::auth::ApiKeyStore {
    secret_guard::auth::ApiKeyStore::new(
        &[],
        std::path::Path::new("."),
        vec![],
        std::collections::HashSet::new(),
        tmp_state_path("api-keys"),
        Arc::new(parking_lot::Mutex::new(())),
    )
}

fn base_app_state(
    upstream: reqwest::Client,
    providers: ProviderTable,
    dag: ConversationDag,
    secrets: SecretTable,
    pools: PoolStates,
) -> AppState {
    let redact = secret_guard::config::RedactConfig::default();
    AppState {
        pools,
        upstream,
        providers,
        dag,
        secrets,
        api_keys: test_api_key_store(),
        auth_enabled: false,
        global_mock_prefix: Arc::from(""),
        on_probe_exhausted: redact.on_probe_exhausted,
        on_unsupported_protocol: redact.on_unsupported_protocol,
        on_fallback_restore: redact.on_fallback_restore,
        redacted_headers: secret_guard::state::normalize_redacted_headers(&redact.redacted_headers),
        upstream_timeouts: secret_guard::config::UpstreamTimeouts::default(),
        model_lists: Arc::new(secret_guard::proxy::ModelListCache::new()),
        usage: Arc::new(secret_guard::usage::UsageStore::in_memory()),
        pricing: Arc::new(secret_guard::usage::PricingCache::for_tests()),
        audit_capture: secret_guard::state::AuditCapture::for_tests(
            secret_guard::config::AuditCaptureMode::Full,
        ),
        privacy_scan: secret_guard::privacy::PrivacyScanner::disabled(),
        privacy_scan_groups: secret_guard::state::PrivacyScanGroups::for_tests(),
        shutdown: tokio::sync::watch::channel(false).1,
    }
}

/// spawn proxy, pool 侧注入预灌遥测 (FEFO 排序键)。
async fn spawn_proxy_with_telemetry(providers: Vec<Provider>, telemetry: PoolTelemetry) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let decisions = Arc::new(parking_lot::RwLock::new(
        secret_guard::config::Decisions::default(),
    ));
    let persist_lock = Arc::new(parking_lot::Mutex::new(()));
    let provider_table = ProviderTable::with_persist_lock(
        providers,
        vec![],
        decisions,
        tmp_state_path("sg-state"),
        persist_lock,
    );
    let pools = PoolStates::new().with_telemetry(telemetry);
    let state = base_app_state(
        reqwest::Client::new(),
        provider_table,
        ConversationDag::new(64, 500, 1),
        SecretTable::new(
            vec![],
            vec![],
            Default::default(),
            tmp_state_path("secrets"),
        ),
        pools,
    );
    let app = server::build_router(
        state,
        secret_guard::server_host_guard::HostGuard::new("127.0.0.1", addr.port()),
    );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

// ─── 构造 helpers ────────────────────────────────────────────────────────────

fn direct_provider(id: &str, base_url: &str) -> Provider {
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
            api_key: "sk-test".into(),
            api_key_file: None,
        }),
    }
}

fn fefo_pool(id: &str, members: &[&str]) -> Provider {
    Provider {
        id: id.into(),
        enabled: true,
        name: Some(id.into()),
        kind: ProviderKind::Pool(PoolProvider {
            members: members.iter().map(|s| s.to_string()).collect(),
            exhaust: ExhaustConfig::default(),
            cooldown_secs: 60,
            policy: PoolPolicy::Fefo,
            telemetry: Default::default(),
            keep_alive: Default::default(),
        }),
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64
}

/// 5h 窗遥测条目 (智谱主形态; remaining 0 = blocked 形态).
fn window(reset_ms: i64, remaining: f64) -> WindowTel {
    WindowTel {
        len_ms: 18_000_000,
        unit: 3,
        next_reset_ms: reset_ms,
        used: 100.0 - remaining,
        limit: 100.0,
        remaining,
    }
}

/// 发一个最小 chat 请求经 pool 入口 (o = OpenAI ingress), 返回响应 status.
async fn fire(proxy_url: &str) -> reqwest::StatusCode {
    reqwest::Client::new()
        .post(format!("{proxy_url}/o/tpool/v1/chat/completions"))
        .header("authorization", "Bearer any")
        .json(&serde_json::json!({
            "model": "glm-4.5",
            "messages": [{"role": "user", "content": "hi"}],
        }))
        .send()
        .await
        .unwrap()
        .status()
}

// ─── mockito 计数 mock (1.x 的 Mock 无 hits() 查询 — 闭包自计数, 镜像
//     tests/pool_failover.rs 同型 helpers) ────────────────────────────────────

type Hits = Arc<AtomicUsize>;

fn new_hits() -> Hits {
    Arc::new(AtomicUsize::new(0))
}

fn hits(c: &Hits) -> usize {
    c.load(Ordering::SeqCst)
}

/// 挂一个带计数的 200 JSON chat 响应 mock (any path — 判别靠计数不靠 path).
async fn counted_chat_ok(server: &mut mockito::ServerGuard, counter: &Hits) -> mockito::Mock {
    let c = counter.clone();
    server
        .mock("POST", mockito::Matcher::Any)
        .match_request(move |_| {
            c.fetch_add(1, Ordering::SeqCst);
            true
        })
        .with_status(200)
        .with_header("content-type", "application/json")
        .with_body(r#"{"id":"x","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}"#)
        .create_async()
        .await
}

// ─── 测试 ────────────────────────────────────────────────────────────────────

/// fefo: 瓶颈窗最早重置的成员成为出口 (列表序被遥测重排覆盖).
#[tokio::test]
async fn fefo_policy_routes_to_earliest_reset_member() {
    let (mut s1, mut s2) = (
        mockito::Server::new_async().await,
        mockito::Server::new_async().await,
    );
    let (h1, h2) = (new_hits(), new_hits());
    let _mock1 = counted_chat_ok(&mut s1, &h1).await;
    let _mock2 = counted_chat_ok(&mut s2, &h2).await;

    // 遥测: 列表头 m1 窗 +2h 重置, m2 窗 +30m (更早 = 更易腐) → fefo 应选 m2.
    let tel = PoolTelemetry::new();
    let base = now_ms();
    tel.apply_poll("m1", Ok(vec![window(base + 7_200_000, 50.0)]));
    tel.apply_poll("m2", Ok(vec![window(base + 1_800_000, 50.0)]));

    let providers = vec![
        direct_provider("m1", &s1.url()),
        direct_provider("m2", &s2.url()),
        fefo_pool("tpool", &["m1", "m2"]),
    ];
    let proxy_url = spawn_proxy_with_telemetry(providers, tel).await;

    let status = fire(&proxy_url).await;
    assert_eq!(status, 200);
    assert_eq!(hits(&h2), 1, "earliest-reset member is the egress");
    assert_eq!(hits(&h1), 0, "later-reset head member skipped by fefo");
}

/// fefo + 遥测 blocked (列表头成员窗口耗尽): 出口切到 eligible 成员
/// (blocked 垫底但保留候选 — 不产生 503).
#[tokio::test]
async fn fefo_policy_skips_telemetry_blocked_member() {
    let (mut s1, mut s2) = (
        mockito::Server::new_async().await,
        mockito::Server::new_async().await,
    );
    let (h1, h2) = (new_hits(), new_hits());
    let _mock1 = counted_chat_ok(&mut s1, &h1).await;
    let _mock2 = counted_chat_ok(&mut s2, &h2).await;

    // m1 (列表头) 遥测 blocked: 5h 窗 remaining = 0; m2 eligible.
    let tel = PoolTelemetry::new();
    let base = now_ms();
    tel.apply_poll("m1", Ok(vec![window(base + 3_600_000, 0.0)]));
    tel.apply_poll("m2", Ok(vec![window(base + 7_200_000, 50.0)]));

    let providers = vec![
        direct_provider("m1", &s1.url()),
        direct_provider("m2", &s2.url()),
        fefo_pool("tpool", &["m1", "m2"]),
    ];
    let proxy_url = spawn_proxy_with_telemetry(providers, tel).await;

    let status = fire(&proxy_url).await;
    assert_eq!(status, 200, "blocked member kept as candidate, not 503");
    assert_eq!(hits(&h2), 1, "eligible member is the egress");
    assert_eq!(hits(&h1), 0, "telemetry-blocked head skipped");
}

/// 对照组: sequential (默认) 下同一遥测不改变列表序 — 零行为变化 (POOL-7
/// 现状兼容面).
#[tokio::test]
async fn sequential_policy_ignores_telemetry_order() {
    let (mut s1, mut s2) = (
        mockito::Server::new_async().await,
        mockito::Server::new_async().await,
    );
    let (h1, h2) = (new_hits(), new_hits());
    let _mock1 = counted_chat_ok(&mut s1, &h1).await;
    let _mock2 = counted_chat_ok(&mut s2, &h2).await;

    // 同 fefo 场景一的遥测 (m2 更早重置), 但 policy = sequential.
    let tel = PoolTelemetry::new();
    let base = now_ms();
    tel.apply_poll("m1", Ok(vec![window(base + 7_200_000, 50.0)]));
    tel.apply_poll("m2", Ok(vec![window(base + 1_800_000, 50.0)]));

    let mut pool = fefo_pool("tpool", &["m1", "m2"]);
    if let ProviderKind::Pool(p) = &mut pool.kind {
        p.policy = PoolPolicy::Sequential;
    }
    let providers = vec![
        direct_provider("m1", &s1.url()),
        direct_provider("m2", &s2.url()),
        pool,
    ];
    let proxy_url = spawn_proxy_with_telemetry(providers, tel).await;

    let status = fire(&proxy_url).await;
    assert_eq!(status, 200);
    assert_eq!(hits(&h1), 1, "sequential keeps list-order head");
    assert_eq!(hits(&h2), 0);
}
