# 依赖观察 (duplicate 清单 + 升级等待队列)

> 职责边界: 本文件是 **依赖多版本共存现状快照 + 归因 + 升级等待点** 的唯一事实来源.
> 消费入口: 根 `AGENTS.md` cargo-deny 段 (multiple-versions 策略) 与 "后续工作" 段的指针 hook.
> 领取新 duplicate 告警 / 评估依赖升级时读本文件.
>
> 维护约定: 登记类 — 每个家族 / 每个升级等待点一个单行 bullet, 按依赖名字母序插入;
> 实时清单以 `cargo tree -d` 与 Cargo.lock 为准 (快照注明口径与日期), 本文件只维护
> 归因与消解时点 (环境查不到的部分).

## 总立场

- 依赖升级滞后是**稳态**, 非风险: Cargo.lock 锁定保证可复现构建; 触发条件满足时再升.
- 默认触发条件 = CVE / 解 duplicate / 需要 feature, 各子项仅标注例外.
- 2026-09 已完成: CVE 批量 update (rustls 0.23.45, RUSTSEC-2026-0285) / rand 0.10 / criterion 0.8.
- 2026-10 已完成: CVE update (rustls 0.23.46, RUSTSEC-2026-0346..0349 四连 — ci-deploy P1 audit 门禁触发; 0346 Debug 泄露 secrets / 0347 ECH 外泄 / 0348 Brotli 解压 DoS / 0349 ServerHello 降级).
- 2026-11 已完成: CVE update (RUSTSEC-2026-0387 crypto-bigint 0.5.5→0.7.10, ci-deploy P1 audit 门禁触发; 载体 = openidconnect 4.0.1→4.1.0, p256/p384 0.13→0.14 换新 RustCrypto traits 栈 — 新增 11 个 traits 换代 duplicate 家族, 归因见下).

## 当前重复清单 (2026-11-08 实测, feature `oidc` 双档后口径分层)

- linux 构建图 (`cargo tree -d`, 含 dev edges): **默认档 (无 `oidc`) 7 个家族** —
  cpufeatures / getrandom / rand / rand_chacha / rand_core / syn / tower-http
  (openidconnect 闭包移出后, base64 / itertools / thiserror 簇随之消失);
  **全量档 (`--features oidc`) 21 个家族** — 上述 7 个再加 11 个 RustCrypto traits
  换代族 (block-buffer / const-oid / crypto-common / der / digest / hmac /
  pem-rfc7468 / pkcs8 / sha2 / signature / spki, 2026-11-08 openidconnect 升级引入)
  + itertools / thiserror + thiserror-impl (base64 0.21 钉随升级解开, 家族消失).
  评估 duplicate 时先确认档位 — 发布二进制 (默认档) 只看前 7 个.
- Cargo.lock 全平台口径: **28 个家族** — 全量档 21 个再加 bitflags / hashbrown /
  indexmap / r-efi / schemars / windows-sys + base64 (0.22+0.23, lock-only 残留)
  (optional 依赖仍留在 lockfile, 档位不改变此口径).

## 构建图快照 (feature `oidc` 双档, #276)

OIDC 登录链 optional 化后的双档口径 (2026-11-08 实测, 快照仅供感知量级, 实时以
`cargo tree` 为准; 两行命令均可逐字复现, 口径含根包行):

| 口径 | 默认档 (无 `oidc`) | 全量档 (`--features oidc`) |
|---|---|---|
| linux 构建图 (`cargo tree -e normal,build --prefix none --no-dedupe \| sort -u`, 含根包行) | 184 | 268 |
| 全平台构建图 (`cargo tree --target all -e normal,build --prefix none --no-dedupe \| sort -u`, 含根包行) | 222 | 308 |

- openidconnect / tower-sessions / axum-login 及其独占闭包 (全平台口径差值 ~86
  crates) 不在默认档图内.
- 档位分配: release 归档与 `cargo install` 走默认档; NixOS module 默认 package 与
  dev 验证主链 (`just check`) 走全量档.
- 附带发现: 默认档曾编译失败 — 我方 DTO 的 `Arc<str>` 序列化一直**隐式依赖**
  tower-sessions 等旧必选依赖传递开启的 serde `rc` feature; optional 化后在
  Cargo.toml 显式声明 `serde = { features = ["derive", "rc"] }` (依赖自身用到的
  feature 而非指望传递统一, 是正确姿势).

## 归因

> 口径: 本节归因以**全量档**构建图为基准 (默认档是其子集 — openidconnect /
> tower-sessions 相关链条在默认档不存在, 对应 duplicate 随之消失).

- **RustCrypto traits 换代族** (block-buffer / const-oid / crypto-common / der / digest / hmac / pem-rfc7468 / pkcs8 / sha2 / signature / spki, 2026-11-08 引入): openidconnect 4.1.0 的 p256/p384 0.13→0.14 换新 traits 栈 (digest 0.11 / signature 3 / pkcs8 0.11 / hybrid-array), 老栈持有者 = 我方主依赖 sha2 ^0.10 (`src/auth/apikey.rs`, 无 feature gate 默认档也在图) + rsa 0.9 链 + openidconnect 自身直接依赖 (sha2 ^0.10.6 / hmac ^0.12). 消解时点 = 我方 sha2 pin bump + rsa 0.10 稳定 + openidconnect / oauth2 上游整体切换 (届时 RUSTSEC-2023-0071 ignore 同步复核).
- **rand 簇** (rand / rand_core / rand_chacha / getrandom / cpufeatures): 我方 rand 0.8→0.10 (2026-09) 后的固有 spread — openidconnect / oauth2 钉 0.8, proptest / mockito (dev) 用 0.9, 我方 0.10; rand 0.10 的 default feature 链 (default → `std_rng` / `thread_rng` → chacha20) 把 chacha20 + cpufeatures 0.3 带进构建图 (ThreadRng 以 chacha20 为核心, 无法在保留 thread_rng 的前提下裁掉), cpufeatures 0.2 来自 sha2 0.10 时代 crypto 链. 消解时点 = rand 0.8 侧持有者 (openidconnect / oauth2 / tower-sessions-core / rsa→num-bigint-dig 链) 集体升级.
- **itertools**: criterion 0.8 (dev) 用 0.13 vs openidconnect 4.1.0 用 0.14 (2026-11-08 升级换钉, 旧 0.10 钉解开), dev-only, 发布二进制无感.
- **lock-only 家族**: indexmap 1.9 + schemars 0.9 + hashbrown 0.12 孤立老版本簇是 serde_with 的 legacy optional feature (serde_with 本身在 linux 构建图内, 经 openidconnect 引入; 簇成员不进构建图); base64 0.23 / bitflags 1 / hashbrown 0.16 / r-efi / windows-sys 为禁用 optional feature 或非 linux target (wasm / windows / UEFI) 专属暂态 — 消解时点取决于上游移除对应 optional feature, openidconnect / reqwest 自身升级只是载体, 均无独立升级条目. 构建图内家族的解法已记录于升级等待队列: tower-http (reqwest 0.13 条目, 但 oauth2 钉 reqwest 0.12, 实际被上游阻塞); getrandom / syn / thiserror 为生态暂态, 无独立条目.

## 升级等待队列 (按依赖名字母序)

- **parking_lot 0.12.5** (当前最新): 长期可评估迁移到 `std::sync::Mutex/RwLock` (Rust 1.62+ 后 std 锁性能已接近 parking_lot, 可减少一个依赖). 触发条件 = 解 duplicate / 减少依赖数.
- **reqwest 0.12 → 0.13**: **被 oauth2 上游阻塞** — oauth2 5.0.0 (2025-01, 仍是最新) 的 reqwest 集成 (openidconnect 的 `reqwest` feature 所启用) 钉 `^0.12`; 单独升我方会形成双 HTTP 栈 (OIDC 走 0.12 / 转发走 0.13, hyper 连接池与 TLS 各两套), 解 tower-http duplicate 的收益不抵双栈成本. 升级时点 = oauth2 上游支持 0.13. 届时注意 0.13 breaking 较多 (`rustls-tls` feature 改名 `rustls`, rustls roots 改用 `rustls-platform-verifier`, 需验证行为), 并复核 Linux TCP_USER_TIMEOUT 平台默认值 (FWD-4 活性判官; 0.12.28 为 30s, 现依赖平台默认而非显式钉住 — GitHub PR #1 / #268).
- **RustCrypto traits 新栈换代** (block-buffer / const-oid / crypto-common / der / digest / hmac / pem-rfc7468 / pkcs8 / sha2 / signature / spki, 归因见上): **被 rsa 0.9 + openidconnect 直接依赖双重阻塞** (p256 0.14 已在新栈); 我方唯一自主可控一环 = bump 自己的 sha2 0.10 pin, 但单独 bump 只把 duplicate 换持有者不解族. 升级时点 = rsa 0.10 稳定 + openidconnect / oauth2 上游切换 + 我方 pin bump (与下条 sha2 同事件).
- **sha2 0.10 → 0.11**: openidconnect 4.1.0 (2026-11-08 已升) 直接依赖仍是 `sha2 ^0.10.6`, 且经 oauth2 5.0.0 再依赖 `sha2 ^0.10` (p256 0.14 内部已用 0.11, duplicate 反而随升级显形); 我方主依赖也钉 0.10 (`src/auth/apikey.rs`) + dev-dep (tests/auth_oidc.rs 手签), **上游升级前我方 pin 不动** (bump 只换持有者), 上游切换后我方 pin 随手 bump 即解.
- **tower-sessions 0.14 → 0.15**: **需与 axum-login 同步升级** (axum-login 0.18 当前硬依赖 tower-sessions 0.14, 单独升会 duplicate).
