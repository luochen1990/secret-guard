//! Pool 池调度 v2: 成员配额遥测 + 瓶颈窗口 FEFO + 续窗 keep-alive.
//!
//! # 职责边界
//!
//! 本模块实现 Pool Provider 的 v2 调度增强 (设计 SSOT = nixos 仓
//! `docs/llm-plan-scheduling.md` Phase 2 规格草图), 只向下依赖 provider
//! 类型与基础层 (reqwest / serde_json / chrono / tokio), 不依赖 proxy/web:
//!
//! 1. **monitor 信封解析** ([`parse_monitor_envelope`]): 上游配额监控 API
//!    响应 → 每窗口遥测 ([`WindowTel`]). 纯函数, ROB-*: 信封形态判不出
//!    返回 None (调用方走 "无遥测" 降级), 条目级字段缺失/类型不符跳过该条.
//! 2. **[`PoolTelemetry`]**: 进程级成员遥测存储 (member id 全局键 — 成员 id
//!    即 provider id, 全局唯一; 同一成员被多个 pool 引用时天然共享同一份
//!    遥测). 内存态不持久化 (与 `PoolStates` 同哲学: 真相在上游, 重启重拉).
//!    承载: 窗口遥测 + 新鲜度 + 轮询退避 + **本地锚点** (POOL-8 降级) +
//!    keep-alive kick 调度态.
//! 3. **瓶颈窗口 FEFO** (`PoolTelemetry::reorder_fefo`): policy=fefo 的
//!    pool 在 `PoolStates::active_members` 产出的候选 (列表序) 上重排 —
//!    eligible 成员按 "仍有余额的最长周期窗口" 的重置时刻升序 (易腐库存
//!    先出), 一条规则覆盖 lite FEFO / 周限储备 / 临周重置收割三形态;
//!    **闹钟语义恒优先** (重排只作用于无闹钟候选的相对次序).
//! 4. **续窗 keep-alive** (`decide_kick` / worker): 使用锚定 (tumbling)
//!    窗口下, 非活跃出口的成员窗口重置后无流量重开即冻结 (补货节奏停摆
//!    且永不补偿); worker 在 flush+ε 后判定并 kick (峰时规避可配).
//!
//! # monitor API 口径 (实证事实, 勿 "修复")
//!
//! - 鉴权: Authorization 头**直接传成员裸 api key, 不加 Bearer 前缀**
//!   (与 chat completions 端点的 `Bearer <key>` 不同 — 两端点鉴权口径不同
//!   是上游事实, 实证 SSOT = nixos 仓 zhipu-plan-keeper / zhipu-quota 插件).
//! - 信封: `{code, msg, data, success}`, `success == true` 是权威成功标志;
//!   `data.limits[]` 条目 `{type, unit, number, nextResetTime, percentage,
//!   usage, remaining}`; 只取 `TOKENS_LIMIT` / `CREDIT_LIMIT` 两类 (忽略
//!   MCP 月度类); `unit` 毫秒表: 3=小时, 6=周 (1=天为防御项), 窗口时长 =
//!   `number × unit 粒度`.
//! - "从未使用的账号" 响应形态未实证 (可能空 limits 或 nextResetTime 过期/
//!   缺失) — 解析防御: 判不出 → 无遥测降级; success + 空 limits → 冻结
//!   证据 (keep-alive 消费, FEFO 分桶 FrozenUsable).
//!
//! # 降级链 (遥测不可用时)
//!
//! 遥测过期/从未成功 → 成员 FEFO 键退化为**本地锚点估计** = 窗口锚定时刻 +
//! 窗口时长 (锚点来源: 遥测成功时 = 瓶颈窗 nextReset − len; 1308/1310 耗尽
//! 事件的 next_flush_time 精确闹钟 = 下一窗口锚点; 成员被解析为出口时冷启动
//! 锚定). 锚点也无 (无窗口时长知识) → NoData 桶, 维持 sequential 列表序
//! 兜底. 闹钟 (next_flush_time) 恒精确优先 — 它是状态机的一等公民.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::Serialize;
use serde_json::Value;

use chrono::{Datelike, Timelike};

use crate::provider::{
    PeakAvoidanceConfig, PoolKeepAliveConfig, PoolPicker, PoolPolicy, Protocol, ProviderKind,
    ProviderTable,
};

/// 遥测新鲜度界: 最近一次成功解析距今超过此值的成员按 "无遥测" 降级
/// (锚点估计接管). 取固定值而非 3×interval — `PoolStates::active_members`
/// (排序消费点) 不持有 interval 配置, 固定界让排序语义与配置解耦; 默认
/// interval 180s 下 600s ≈ 3 个周期 + 余量.
pub(crate) const TELEMETRY_STALE_AFTER: Duration = Duration::from_secs(600);

/// worker 空转周期: 无轮询/kick 到期时的最大休眠 (也是 WebUI 动态新建 pool
/// 被 supervisor 发现的上界).
const WORKER_IDLE: Duration = Duration::from_secs(30);

/// kick 请求失败后的重试间隔 ("失败随下一轮重试", 固定 60s — 有界且不与
/// 遥测周期耦合).
const KICK_RETRY: Duration = Duration::from_secs(60);

/// 连续失败退避上限: interval × 2^4 = 16×.
const POLL_BACKOFF_CAP_STREAK: u32 = 4;

// ─── monitor 信封解析 (纯函数) ───────────────────────────────────────────────

/// `unit` 粒度枚举 → 毫秒 (实证: 3=小时 / 6=周; 1=天为防御项; 其余跳过 —
/// 出现未登记 unit 时该窗口条目静默缺失, 待实证后再登记, 先例同 zhipu-quota).
fn unit_ms(unit: u64) -> Option<u64> {
    match unit {
        1 => Some(86_400_000),
        3 => Some(3_600_000),
        6 => Some(604_800_000),
        _ => None,
    }
}

/// 窗口粒度的人类标签 (展示层; 窗口真身由 len_ms 表达).
fn unit_label(unit: u64) -> &'static str {
    match unit {
        1 => "day",
        3 => "hour",
        6 => "week",
        _ => "window",
    }
}

/// 单窗口遥测 (纯数据, monitor `data.limits[]` 一条目的解析产物).
#[derive(Debug, Clone, PartialEq)]
pub struct WindowTel {
    /// 窗口时长 (毫秒) = number × unit 粒度.
    pub len_ms: u64,
    /// 窗口粒度 unit 原始值 (展示标签派生源).
    pub unit: u64,
    /// 重置时刻 (unix epoch 毫秒).
    pub next_reset_ms: i64,
    pub used: f64,
    /// 容量 = usage + remaining (monitor 无显式 limit 字段).
    pub limit: f64,
    pub remaining: f64,
}

/// 单条 limit 条目 → 窗口遥测. 条目级防御: 任一必需字段 (`unit` / `number`
/// / `nextResetTime` / `remaining`) 缺失或类型不符 → None (跳过该条, 不波及
/// 整个信封); `usage` 缺省 0.
fn parse_window_entry(lim: &Value) -> Option<WindowTel> {
    let unit = lim.get("unit")?.as_u64()?;
    let unit_ms = unit_ms(unit)?;
    let number = lim.get("number")?.as_f64()?;
    let next_reset_ms = lim.get("nextResetTime")?.as_f64()? as i64;
    let remaining = lim.get("remaining")?.as_f64()?;
    let used = lim.get("usage").and_then(Value::as_f64).unwrap_or(0.0);
    let len_ms = (number * unit_ms as f64).max(0.0) as u64;
    // 负 remaining 是上游表达 "已超额" 的合法形态 — 原样保留 (eligible 判定
    // remaining > 0 自然排除), 仅 clamp 展示侧.
    Some(WindowTel {
        len_ms,
        unit,
        next_reset_ms,
        used,
        limit: used + remaining,
        remaining,
    })
}

/// 解析 monitor 信封 → 窗口遥测列表.
///
/// - `None` = 判不出 (非 JSON / 非 success 信封 / `data.limits` 缺失或非
///   数组) — 调用方按轮询失败处理 (退避 + 降级), **不**当作冻结证据
///   (网络抖动不应触发 kick 误判);
/// - `Some(vec![])` = success 但零窗口条目 — "从未使用的账号" 冻结证据
///   形态 (keep-alive 消费; FEFO 分桶 FrozenUsable).
///
/// 假设声明: 只认 `success == true` 为权威成功 (code==200 不充分); MCP
/// 月度类条目 (type 不在白名单) 忽略.
pub fn parse_monitor_envelope(body: &[u8]) -> Option<Vec<WindowTel>> {
    let v: Value = serde_json::from_slice(body).ok()?;
    if !v.get("success")?.as_bool()? {
        return None;
    }
    let limits = v.pointer("/data/limits")?.as_array()?;
    Some(
        limits
            .iter()
            .filter(|lim| {
                let typ = lim.get("type").and_then(Value::as_str).unwrap_or("");
                typ == "TOKENS_LIMIT" || typ == "CREDIT_LIMIT"
            })
            .filter_map(parse_window_entry)
            .collect(),
    )
}

// ─── 时间换算 ────────────────────────────────────────────────────────────────

fn unix_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn from_unix_ms(ms: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(ms.max(0) as u64)
}

/// 新鲜度判定: |now − last_success| < [`TELEMETRY_STALE_AFTER`] (对称差 —
/// `SystemTimeError::duration` 携带绝对差值; 真实调用序恒 last ≤ now, 对称化
/// 让判定与取序无关, 顺带防御时钟回拨).
fn fresh_enough(last: SystemTime, now: SystemTime) -> bool {
    now.duration_since(last).unwrap_or_else(|e| e.duration()) < TELEMETRY_STALE_AFTER
}

// ─── 成员遥测存储 ────────────────────────────────────────────────────────────

/// 成员级遥测状态 (内存态, `PoolTelemetry` 的 value).
#[derive(Debug, Clone, Default)]
struct MemberTel {
    /// 最近一次成功解析的窗口集 (空 = 冻结证据; 从未成功 = 全 Default).
    windows: Vec<WindowTel>,
    last_success: Option<SystemTime>,
    fail_streak: u32,
    /// 下一轮轮询时刻 (worker 维护; None = 尚未排程, 首轮立即).
    next_poll: Option<SystemTime>,
    // ── 本地锚点 (POOL-8 降级): anchor + anchor_len → 估计重置时刻 ──
    /// 当前窗口锚定估计 (窗口首次请求时刻).
    anchor: Option<SystemTime>,
    /// 锚点对应的窗口时长 (遥测学习; None = 无窗口时长知识, 锚点无法推键).
    anchor_len_ms: Option<u64>,
    /// 最近一次被解析为出口的时刻 (dispatch 挂接; keep-alive 的 "自然流量
    /// 已重开窗" 判据 + 锚点冷启动).
    last_used: Option<SystemTime>,
    // ── keep-alive kick 调度 ──
    kick_at: Option<SystemTime>,
    /// 调度所依据的重置时刻 (fire 时判 "重置后是否已有自然流量/窗口已重开").
    kick_from_reset: Option<SystemTime>,
}

impl MemberTel {
    /// 瓶颈窗口 = 仍有余额的最长周期窗口 (eligible 成员的 FEFO 排序键来源;
    /// 语义: 补货率 bottleneck 在最长窗, 临近其重置且有余 = 最易腐库存).
    fn bottleneck(&self) -> Option<&WindowTel> {
        self.windows
            .iter()
            .filter(|w| w.remaining > 0.0)
            .max_by_key(|w| w.len_ms)
    }

    /// 锚点估计的重置时刻 (有效条件: 估计仍在未来 — 已过 = 窗口已滚动且
    /// 无观察点, 键不可信).
    fn anchor_estimate(&self, now: SystemTime) -> Option<i64> {
        let len = self.anchor_len_ms? as i64;
        let estimate = unix_ms(self.anchor?) + len;
        (estimate > unix_ms(now)).then_some(estimate)
    }
}

/// FEFO 分桶 (Ord 即桶序: Keyed < FrozenUsable < NoData < Blocked).
///
/// - Keyed(ms): 有排序键 (遥测精确键 ∪ 锚点估计键, 升序 = 越早重置越优先);
/// - FrozenUsable: 遥测新鲜但零窗口 (冻结 — 全额可用但无重置节奏, 桶序
///   次于一切有键成员);
/// - NoData: 无遥测且无有效锚点 (sequential 列表序兜底);
/// - Blocked: 遥测可见但任一窗口 remaining ≤ 0 (垫底 — 已知不可用, 仍留
///   在候选里作最后手段, 防陈旧遥测误 503).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Bucket {
    Keyed(i64),
    FrozenUsable,
    NoData,
    Blocked,
}

fn bucket_of(m: &MemberTel, now: SystemTime) -> Bucket {
    let fresh = m.last_success.is_some_and(|t| fresh_enough(t, now));
    if fresh {
        if m.windows.is_empty() {
            return Bucket::FrozenUsable;
        }
        if m.windows.iter().any(|w| w.remaining <= 0.0) {
            return Bucket::Blocked;
        }
        return Bucket::Keyed(m.bottleneck().map(|w| w.next_reset_ms).unwrap_or(i64::MAX));
    }
    // 遥测不可用 → 锚点估计降级 (POOL-8); 无估计 → NoData.
    m.anchor_estimate(now).map_or(Bucket::NoData, Bucket::Keyed)
}

/// 进程级成员遥测存储, 聚合在 `PoolStates.telemetry` (读多写少, RwLock).
/// Clone 共享同一份底层状态 (先例同 `PoolStates` 的 Arc 语义).
#[derive(Debug, Default, Clone)]
pub struct PoolTelemetry {
    inner: Arc<RwLock<HashMap<String, MemberTel>>>,
}

impl PoolTelemetry {
    pub fn new() -> Self {
        Self::default()
    }

    fn with<R>(&self, member: &str, f: impl FnOnce(&mut MemberTel) -> R) -> R {
        let mut guard = self.inner.write();
        f(guard.entry(member.to_string()).or_default())
    }

    /// dispatch 挂接 (经 `PoolStates::note_member_used`): 成员被解析为出口.
    /// 维护 last_used (keep-alive "自然流量已重开窗" 判据) + 锚点冷启动/滚动
    /// 重锚 (当前窗口已过锚点有效期 → 本次出口视为新窗口首次请求).
    pub fn note_used(&self, member: &str) {
        let now = SystemTime::now();
        self.with(member, |m| {
            let expired = match (m.anchor, m.anchor_len_ms) {
                (Some(a), Some(len)) => unix_ms(a) + len as i64 <= unix_ms(now),
                _ => true,
            };
            if m.anchor.is_none() || expired {
                m.anchor = Some(now);
            }
            m.last_used = Some(now);
        });
    }

    /// 耗尽事件的精确恢复时刻 (1308/1310 next_flush_time 解析产物): flush 即
    /// 下一窗口的锚定时刻. 兜底闹钟 (now+cooldown) 也走此处 — 闹钟到期即
    /// "假定窗口已重置" 的最佳近似 (documented approximation).
    pub fn on_precise_flush(&self, member: &str, flush_at: SystemTime) {
        self.with(member, |m| m.anchor = Some(flush_at));
    }

    /// 一轮轮询落地. `Ok(windows)` → 刷新窗口/成功时刻/锚点 (锚点 = 瓶颈窗
    /// nextReset − len, 遥测是最精确的锚点源) 并清零退避; `Err` → 退避计数
    /// +1 (窗口集保留 — WebUI 展示 "最后一次成功快照", 新鲜度由
    /// last_success 判定, 排序侧自动降级). 返回更新后的 fail_streak (供
    /// 调用方做对数节流).
    pub fn apply_poll(&self, member: &str, result: Result<Vec<WindowTel>, ()>) -> u32 {
        let now = SystemTime::now();
        self.with(member, |m| match result {
            Ok(windows) => {
                m.fail_streak = 0;
                m.last_success = Some(now);
                if let Some(b) = windows
                    .iter()
                    .filter(|w| w.remaining > 0.0)
                    .max_by_key(|w| w.len_ms)
                {
                    m.anchor = Some(from_unix_ms(b.next_reset_ms - b.len_ms as i64));
                    m.anchor_len_ms = Some(b.len_ms);
                }
                m.windows = windows;
                m.fail_streak
            }
            Err(()) => {
                m.fail_streak += 1;
                m.fail_streak
            }
        })
    }

    /// 下一轮轮询延迟: 基准 interval, 连续失败指数退避 (2^min(streak, 4) 上限
    /// 16×) — monitor 不可达时不打爆.
    pub fn poll_delay(&self, member: &str, base: Duration) -> Duration {
        let streak = self
            .inner
            .read()
            .get(member)
            .map(|m| m.fail_streak)
            .unwrap_or(0);
        base * 2u32.saturating_pow(streak.min(POLL_BACKOFF_CAP_STREAK))
    }

    /// 标记下一轮轮询时刻.
    pub fn set_next_poll(&self, member: &str, at: SystemTime) {
        self.with(member, |m| m.next_poll = Some(at));
    }

    /// 成员是否到轮询期 (next_poll None = 立即).
    fn poll_due(&self, member: &str, now: SystemTime) -> bool {
        self.inner
            .read()
            .get(member)
            .and_then(|m| m.next_poll)
            .is_none_or(|t| t <= now)
    }

    /// 瓶颈窗口 FEFO 重排 (POOL-7 核心): 输入 = `active_members` 产出的候选
    /// (列表序, 闹钟语义已过滤), 输出 = 按桶序稳定重排 (同桶/同键保持列表
    /// 序 — 稳定排序的平手规则). 纯读操作, 无副作用.
    pub(crate) fn reorder_fefo(&self, candidates: Vec<usize>, members: &[String]) -> Vec<usize> {
        let now = SystemTime::now();
        let guard = self.inner.read();
        let mut keyed: Vec<(Bucket, usize)> = candidates
            .iter()
            .map(|&idx| {
                let bucket = members
                    .get(idx)
                    .and_then(|id| guard.get(id))
                    .map_or(Bucket::NoData, |m| bucket_of(m, now));
                (bucket, idx)
            })
            .collect();
        keyed.sort_by_key(|(b, _)| *b);
        keyed.into_iter().map(|(_, idx)| idx).collect()
    }

    /// keep-alive kick 调度 (min 语义: 已排更早的 kick 保留; from_reset 随
    /// at 联动). 遥测源与闹钟源并存时先到者胜.
    pub(crate) fn schedule_kick(&self, member: &str, at: SystemTime, from_reset: SystemTime) {
        self.with(member, |m| {
            if m.kick_at.is_none_or(|k| at < k) {
                m.kick_at = Some(at);
                m.kick_from_reset = Some(from_reset);
            }
        });
    }

    /// 取出到期 kick (取走语义 — 处理失败由调用方显式重排).
    pub(crate) fn take_due_kicks(&self, now: SystemTime) -> Vec<(String, SystemTime)> {
        let mut guard = self.inner.write();
        let mut out = Vec::new();
        for (id, m) in guard.iter_mut() {
            if m.kick_at.is_some_and(|t| t <= now) {
                if let Some(from) = m.kick_from_reset {
                    out.push((id.clone(), from));
                }
                m.kick_at = None;
                m.kick_from_reset = None;
            }
        }
        out
    }

    /// 清除成员 kick (窗口已运行/自然流量已重开 — 无需 kick).
    pub(crate) fn clear_kick(&self, member: &str) {
        self.with(member, |m| {
            m.kick_at = None;
            m.kick_from_reset = None;
        });
    }

    /// 成员调度快照 (decide_kick 消费).
    fn member_snapshot(&self, member: &str) -> MemberTel {
        self.inner.read().get(member).cloned().unwrap_or_default()
    }

    /// 本 pool 相关成员的最早唤醒时刻 (轮询 ∪ kick), 无则 None.
    pub(crate) fn next_wake(&self, members: &[String]) -> Option<SystemTime> {
        let guard = self.inner.read();
        members
            .iter()
            .filter_map(|id| guard.get(id))
            .flat_map(|m| [m.next_poll, m.kick_at].into_iter().flatten())
            .min()
    }

    /// 观察面快照 (WebUI pool_status 每成员窗口表数据源, SEC-1: 纯数值,
    /// 无敏感值).
    pub(crate) fn member_view(&self, member: &str) -> MemberTelemetryStatus {
        let now = SystemTime::now();
        let now_ms = unix_ms(now);
        let m = self.member_snapshot(member);
        let fresh = m.last_success.is_some_and(|t| fresh_enough(t, now));
        let (status, state) = match (fresh, m.windows.is_empty()) {
            (false, _) => ("none_or_stale", "no_telemetry"),
            (true, true) => ("ok", "frozen"),
            (true, false) if m.windows.iter().any(|w| w.remaining <= 0.0) => ("ok", "blocked"),
            (true, false) => ("ok", "eligible"),
        };
        let bottleneck_len = m.bottleneck().map(|w| w.len_ms);
        MemberTelemetryStatus {
            status,
            state,
            frozen: fresh && !m.windows.iter().any(|w| w.next_reset_ms > now_ms),
            last_success_ms: m.last_success.map(unix_ms),
            windows: m
                .windows
                .iter()
                .map(|w| {
                    let pct = if w.limit > 0.0 {
                        ((w.used / w.limit) * 100.0).round().clamp(0.0, 100.0) as u8
                    } else {
                        0
                    };
                    WindowStatus {
                        kind: unit_label(w.unit),
                        len_secs: w.len_ms / 1000,
                        used: w.used,
                        limit: w.limit,
                        remaining: w.remaining,
                        used_pct: pct,
                        next_reset_ms: w.next_reset_ms,
                        next_reset_in_secs: w.next_reset_ms.saturating_sub(now_ms) / 1000,
                        bottleneck: Some(w.len_ms) == bottleneck_len,
                    }
                })
                .collect(),
        }
    }
}

// ─── WebUI 观察面 DTO (SEC-1: 纯数值) ───────────────────────────────────────

/// 每成员遥测观察视图 (`PoolStates::member_status` 的附加字段).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MemberTelemetryStatus {
    /// 新鲜度: "ok" = 最近成功在新鲜度界内; "none_or_stale" = 从未成功/过期
    /// (windows 是最后一次成功快照, 仅供观察).
    pub status: &'static str,
    /// 调度语义态: "eligible" | "blocked" | "frozen" | "no_telemetry".
    pub state: &'static str,
    /// 冻结 = 新鲜且无任何未来重置时刻的窗口 (节奏停摆证据).
    pub frozen: bool,
    pub last_success_ms: Option<i64>,
    pub windows: Vec<WindowStatus>,
}

/// 单窗口观察视图.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct WindowStatus {
    /// 窗口粒度标签 ("hour" | "day" | "week" | "window").
    pub kind: &'static str,
    pub len_secs: u64,
    pub used: f64,
    pub limit: f64,
    pub remaining: f64,
    /// 已用百分比 (0-100 取整; limit ≤ 0 时 0).
    pub used_pct: u8,
    pub next_reset_ms: i64,
    /// 距重置秒数 (过期窗口为 0).
    pub next_reset_in_secs: i64,
    /// 瓶颈窗口标记 (FEFO 排序键来源窗口).
    pub bottleneck: bool,
}

// ─── 续窗决策 (纯函数) ───────────────────────────────────────────────────────

/// PeakDay → chrono::Weekday 数值 (Mon=0..Sun=6).
fn weekday_num(d: &crate::provider::PeakDay) -> u32 {
    use crate::provider::PeakDay::*;
    match d {
        Mon => 0,
        Tue => 1,
        Wed => 2,
        Thu => 3,
        Fri => 4,
        Sat => 5,
        Sun => 6,
    }
}

/// 峰时判定 (本地时区): days 集合内的星期 × [start_hour, end_hour).
/// disabled / 空 days → 恒 false.
pub(crate) fn in_peak(dt: &chrono::DateTime<chrono::Local>, cfg: &PeakAvoidanceConfig) -> bool {
    if !cfg.enabled || cfg.days.is_empty() {
        return false;
    }
    let wd = dt.weekday().num_days_from_monday();
    if !cfg.days.iter().any(|d| weekday_num(d) == wd) {
        return false;
    }
    let h = u8::try_from(dt.hour()).unwrap_or(0);
    h >= cfg.start_hour && h < cfg.end_hour
}

/// 下一个峰外时刻: 从 `from` 逐小时前进直到峰外 (上界 7×24h — 全峰病态
/// 配置退化为 +168h, 由 worker 下一轮再评估, 不死循环).
pub(crate) fn next_non_peak(
    from: chrono::DateTime<chrono::Local>,
    cfg: &PeakAvoidanceConfig,
) -> chrono::DateTime<chrono::Local> {
    let mut t = from;
    for _ in 0..=(7 * 24) {
        t += chrono::Duration::hours(1);
        if !in_peak(&t, cfg) {
            return t;
        }
    }
    t
}

/// kick 判定结果.
#[derive(Debug, PartialEq)]
pub(crate) enum KickDecision {
    /// 发送续窗请求.
    Fire,
    /// 跳过: 新鲜遥测显示存在未来重置窗口 (窗口在跑 — 自然流量或先前 kick
    /// 已重开).
    SkipWindowRunning,
    /// 跳过: 重置后已有自然流量 (last_used ≥ from_reset) 或成员是当前头部
    /// 候选 (流量即将重开窗).
    SkipTraffic,
    /// 推迟: 峰时规避, 携带重排时刻.
    DeferPeak(SystemTime),
}

/// 续窗判定 (fire 前的最后一道检查, 纯函数):
/// 窗口已运行 > 自然流量已重开 > 峰时推迟 > Fire. 假设声明: `from_reset`
/// 是调度时依据的重置时刻 (遥测 nextResetTime 或闹钟 until); 判不出窗口
/// 状态 (无遥测) 时偏向 kick (误 kick 无害 — 1-token flash 请求; 漏 kick
/// 损失补货节奏, 先例同 zhipu-plan-keeper 的判定偏 kick).
fn decide_kick(
    m: &MemberTel,
    now: SystemTime,
    from_reset: SystemTime,
    is_head: bool,
    ka: &PoolKeepAliveConfig,
) -> KickDecision {
    let now_ms = unix_ms(now);
    let fresh = m.last_success.is_some_and(|t| fresh_enough(t, now));
    if fresh && m.windows.iter().any(|w| w.next_reset_ms > now_ms) {
        return KickDecision::SkipWindowRunning;
    }
    if is_head || m.last_used.is_some_and(|t| t >= from_reset) {
        return KickDecision::SkipTraffic;
    }
    let local: chrono::DateTime<chrono::Local> = now.into();
    if in_peak(&local, &ka.peak_avoidance) {
        let exit = next_non_peak(local, &ka.peak_avoidance);
        return KickDecision::DeferPeak(exit.into());
    }
    KickDecision::Fire
}

// ─── 后台 worker (轮询 + 续窗) ───────────────────────────────────────────────

/// serve() 装配点: 为任一 v2 特性 (telemetry/keep_alive) 启用的 pool 保障
/// 一个 worker task. supervisor 每 30s 重扫 effective 快照 — WebUI 动态
/// 新建/开启特性的 pool 在一个扫描周期内获得 worker; worker 一旦 spawn
/// 不退出 (pool 消失/特性关闭时休眠等待), task 数量以出现过的 pool 数为上界.
pub fn spawn_pool_workers(
    providers: ProviderTable,
    pools: crate::pool::PoolStates,
    http: reqwest::Client,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut spawned: std::collections::HashSet<String> = Default::default();
        loop {
            for ev in providers.effective_snapshot() {
                if let crate::provider::EffectiveProviderKind::Pool {
                    telemetry,
                    keep_alive,
                    ..
                } = ev.kind
                    && (telemetry.enabled || keep_alive.enabled)
                    && spawned.insert(ev.id.clone())
                {
                    tokio::spawn(pool_worker(
                        ev.id.clone(),
                        providers.clone(),
                        pools.clone(),
                        http.clone(),
                        shutdown.clone(),
                    ));
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(WORKER_IDLE) => {}
                _ = shutdown.changed() => return,
            }
        }
    });
}

/// 单 pool worker: deadline 驱动的轮询 + 续窗循环. 每轮 live 读取 pool 配置
/// (WebUI 编辑成员/开关即时生效; pool 消失 → 休眠等待恢复).
async fn pool_worker(
    pool_id: String,
    providers: ProviderTable,
    pools: crate::pool::PoolStates,
    http: reqwest::Client,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    tracing::info!(pool = %pool_id, "pool v2 worker started (telemetry/keep-alive)");
    loop {
        let cfg = providers
            .get_effective(&pool_id)
            .and_then(|p| (p.enabled && matches!(p.kind, ProviderKind::Pool(_))).then_some(p.kind));
        let cfg = match cfg {
            Some(ProviderKind::Pool(pc)) if pc.telemetry.enabled || pc.keep_alive.enabled => pc,
            _ => {
                // pool 消失/停用/两特性关闭: 休眠等待 (supervisor 不回收).
                if idle_wait(&mut shutdown).await.is_err() {
                    return;
                }
                continue;
            }
        };
        let now = SystemTime::now();
        if cfg.telemetry.enabled {
            poll_due_members(&pool_id, &cfg, &providers, &pools, &http).await;
        }
        if cfg.keep_alive.enabled {
            schedule_kicks(&pool_id, &cfg, &pools, now);
            fire_due_kicks(&pool_id, &cfg, &providers, &pools, &http).await;
        }
        let next = pools
            .telemetry
            .next_wake(&cfg.members)
            .map_or(now + WORKER_IDLE, |t| t.min(now + WORKER_IDLE));
        let dur = next.duration_since(now).unwrap_or(Duration::ZERO);
        tokio::select! {
            _ = tokio::time::sleep(dur) => {}
            _ = shutdown.changed() => {
                tracing::info!(pool = %pool_id, "pool v2 worker stopped");
                return;
            }
        }
    }
}

async fn idle_wait(shutdown: &mut tokio::sync::watch::Receiver<bool>) -> Result<(), ()> {
    tokio::select! {
        _ = tokio::time::sleep(WORKER_IDLE) => Ok(()),
        _ = shutdown.changed() => Err(()),
    }
}

/// 到期成员逐个轮询 (顺序 await = 错峰 — 不并发打 monitor).
async fn poll_due_members(
    pool_id: &str,
    cfg: &crate::provider::PoolProvider,
    providers: &ProviderTable,
    pools: &crate::pool::PoolStates,
    http: &reqwest::Client,
) {
    let now = SystemTime::now();
    for member in &cfg.members {
        if !pools.telemetry.poll_due(member, now) {
            continue;
        }
        // 成员自身的 key 轮询 (sg 已持全部成员 key); 无效成员 (missing/
        // disabled/非 Direct) 记一次失败 — 与轮询失败同型退避, 不区分.
        let key = providers.get_effective(member).and_then(|p| match p.kind {
            ProviderKind::Direct(d) => Some(d.effective_api_key(&p.id)),
            _ => None,
        });
        let result = match key {
            Some(k) if !k.is_empty() => {
                match http
                    .get(&cfg.telemetry.endpoint)
                    // monitor 端点鉴权口径: 裸 key 直传, 无 Bearer 前缀 (文件头).
                    .header("authorization", k)
                    .timeout(Duration::from_secs(15))
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                        Ok(body) => parse_monitor_envelope(&body).ok_or(()),
                        Err(_) => Err(()),
                    },
                    Ok(_) => Err(()),
                    Err(_) => Err(()),
                }
            }
            _ => Err(()),
        };
        let streak = pools.telemetry.apply_poll(member, result);
        // 对数节流: 首败 + 每 10 次打一条 WARN (monitor 长期不可达不刷屏).
        if streak == 1 || streak.is_multiple_of(10) {
            tracing::warn!(
                pool = %pool_id,
                member = %member,
                fail_streak = streak,
                "pool telemetry poll failed (backing off)"
            );
        }
        let delay = pools
            .telemetry
            .poll_delay(member, Duration::from_secs(cfg.telemetry.interval_secs));
        pools
            .telemetry
            .set_next_poll(member, SystemTime::now() + delay);
    }
}

/// kick 调度源合并: ① 遥测 (从窗口快照派生 — 每轮重算, min 语义幂等);
/// ② 耗尽闹钟 (next_flush_time 精确, 恒有效). 冻结证据 (新鲜且零未来窗口)
/// → 立即检查.
///
/// 锁纪律: `schedule_kick` 内部经 `with` 取 `inner.write()` — **严禁在
/// `inner.read()` guard 域内调用** (parking_lot 同线程 read→write 重入 =
/// 确定性死锁, 2026-11-07 生产事故: 任一 fresh 成员即触发, read guard
/// 永久持有 → 转发路径同步锁全阻塞 → runtime 僵死). 读域只收集决策材料
/// (成员 + min 未来 reset_ms), 显式 drop guard 后再逐个落锁调度. 两阶段
/// 间的并发窗口 (他 pool worker 的 apply_poll 写入新遥测) 是设计容忍:
/// kick 调度 min 语义幂等 + 每轮重算, 误判面收敛到 1-token 请求.
fn schedule_kicks(
    pool_id: &str,
    cfg: &crate::provider::PoolProvider,
    pools: &crate::pool::PoolStates,
    now: SystemTime,
) {
    let now_ms = unix_ms(now);
    let delay = Duration::from_secs(cfg.keep_alive.delay_secs);
    for (member, resume) in pools.active_alarms(pool_id, &cfg.members) {
        pools
            .telemetry
            .schedule_kick(&member, resume + delay, resume);
    }
    let tel = &pools.telemetry;
    // 读域只收集 (成员, min 未来 reset_ms; None = 冻结), 不触碰写路径.
    let pending: Vec<(String, Option<i64>)> = {
        let guard = tel.inner.read();
        cfg.members
            .iter()
            .filter_map(|member| {
                let m = guard.get(member)?;
                let fresh = m.last_success.is_some_and(|t| fresh_enough(t, now));
                fresh.then(|| {
                    let reset = m
                        .windows
                        .iter()
                        .filter(|w| w.next_reset_ms > now_ms)
                        .map(|w| w.next_reset_ms)
                        .min();
                    (member.clone(), reset)
                })
            })
            .collect()
    }; // read guard 在此释放
    for (member, reset_ms) in pending {
        match reset_ms {
            Some(reset_ms) => {
                let from = from_unix_ms(reset_ms);
                tel.schedule_kick(&member, from + delay, from);
            }
            // 冻结 (零窗口或全部重置时刻已过): 立即判定 (decide_kick 再查峰时/
            // head/自然流量, 误判面收敛到 1-token 请求).
            None => tel.schedule_kick(&member, now, now),
        }
    }
}

/// 到期 kick 判定 + 发送.
async fn fire_due_kicks(
    pool_id: &str,
    cfg: &crate::provider::PoolProvider,
    providers: &ProviderTable,
    pools: &crate::pool::PoolStates,
    http: &reqwest::Client,
) {
    let now = SystemTime::now();
    for (member, from_reset) in pools.telemetry.take_due_kicks(now) {
        if !cfg.members.contains(&member) {
            continue; // 配置已变, 调度作废
        }
        // head 判定: 当前候选序的第一个成员 (≈ 当前活跃出口; 配置可用性过滤
        // 由 resolve_route 做, 此处取状态机视角的近似).
        let is_head = pools
            .active_members(
                pool_id,
                &cfg.members,
                std::time::Instant::now(),
                PoolPolicy::Fefo,
            )
            .ok()
            .and_then(|c| c.first().copied())
            .is_some_and(|head_idx| cfg.members.get(head_idx) == Some(&member));
        let snap = pools.telemetry.member_snapshot(&member);
        match decide_kick(&snap, now, from_reset, is_head, &cfg.keep_alive) {
            KickDecision::Fire => {
                let direct = providers.get_effective(&member).and_then(|p| match p.kind {
                    ProviderKind::Direct(d) => Some(d),
                    _ => None,
                });
                // match 而非 is_some_and+await: async 调用不可进同步闭包.
                let sent = match direct.as_ref() {
                    Some(d) => fire_kick(http, &cfg.keep_alive, d, &member).await,
                    None => false,
                };
                if sent {
                    tracing::info!(pool = %pool_id, member = %member, "pool keep-alive kick sent (window re-opened)");
                    // 窗口已重开: 锚点推进到 kick 时刻.
                    pools.telemetry.note_used(&member);
                } else {
                    tracing::warn!(pool = %pool_id, member = %member, "pool keep-alive kick failed; will retry");
                    pools
                        .telemetry
                        .schedule_kick(&member, now + KICK_RETRY, from_reset);
                }
            }
            KickDecision::SkipWindowRunning | KickDecision::SkipTraffic => {
                pools.telemetry.clear_kick(&member);
            }
            KickDecision::DeferPeak(t) => {
                tracing::info!(pool = %pool_id, member = %member, "pool keep-alive kick deferred (peak avoidance)");
                pools.telemetry.schedule_kick(&member, t, from_reset);
            }
        }
    }
}

/// 发送最小续窗请求 (chat completions, OpenAI 形态): 成员自身的 OpenAI 协议
/// 端点 (无则首端点) + Bearer key + 1-token 请求. 2xx 即成功 (body 不消费).
/// 假设声明: 续窗面向 OpenAI chat 形态端点 (智谱套餐池场景); 其他协议族
/// 成员 kick 失败走重试, 不影响转发面.
async fn fire_kick(
    http: &reqwest::Client,
    ka: &PoolKeepAliveConfig,
    direct: &crate::provider::DirectProvider,
    member_id: &str,
) -> bool {
    let Some(ep) = direct
        .endpoints
        .iter()
        .find(|e| e.protocol == Protocol::OpenAI)
        .or_else(|| direct.endpoints.first())
    else {
        return false;
    };
    let url = format!(
        "{}{}/chat/completions",
        ep.base_url,
        ep.effective_common_uri()
    );
    let body = serde_json::json!({
        "model": ka.model,
        "messages": [{"role": "user", "content": "1"}],
        "max_tokens": ka.max_tokens,
        "stream": false,
    });
    match http
        .post(&url)
        .bearer_auth(direct.effective_api_key(member_id))
        .timeout(Duration::from_secs(30))
        .json(&body)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => true,
        Ok(resp) => {
            tracing::warn!(member = %member_id, status = %resp.status().as_u16(), "keep-alive kick non-2xx");
            false
        }
        Err(e) => {
            tracing::warn!(member = %member_id, error = %e, "keep-alive kick request failed");
            false
        }
    }
}

// ─── tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    use crate::provider::PeakDay;

    fn now_ms() -> i64 {
        unix_ms(SystemTime::now())
    }

    /// 5h 窗遥测条目 (unit=3 hour × number=5, 智谱主形态).
    fn hour_window(next_reset_ms: i64, remaining: f64) -> WindowTel {
        WindowTel {
            len_ms: 5 * 3_600_000,
            unit: 3,
            next_reset_ms,
            used: 100.0 - remaining,
            limit: 100.0,
            remaining,
        }
    }

    /// 直接落一份成员遥测态 (绕开 apply_poll 的真实时钟锚点派生, 构造可控).
    fn put(tel: &PoolTelemetry, member: &str, m: MemberTel) {
        tel.with(member, |x| *x = m);
    }

    /// 新鲜遥测成员 (last_success = now — 在 TELEMETRY_STALE_AFTER 内).
    fn fresh(windows: Vec<WindowTel>) -> MemberTel {
        MemberTel {
            windows,
            last_success: Some(SystemTime::now()),
            ..MemberTel::default()
        }
    }

    fn ids<'a>(order: &'a [usize], members: &'a [String]) -> Vec<&'a str> {
        order.iter().map(|&i| members[i].as_str()).collect()
    }

    fn member_ids(ids: &[&str]) -> Vec<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    // ─── monitor 信封解析 (golden + 防御) ────────────────────────────────

    /// 智谱 monitor 生产信封形态的 golden (zhipu-plan-keeper 实证): TOKENS_LIMIT
    /// 5h 窗 + CREDIT_LIMIT 周窗 + 被忽略的 MCP 月度条目; limit = usage+remaining.
    #[test]
    fn monitor_envelope_golden_shapes() {
        let reset_5h = now_ms() + 3_600_000;
        let reset_wk = now_ms() + 86_400_000;
        let body = format!(
            r#"{{
                "code": 200, "msg": "success", "success": true,
                "data": {{
                    "limits": [
                        {{"type": "TOKENS_LIMIT", "unit": 3, "number": 5,
                          "nextResetTime": {reset_5h}, "percentage": 45.5,
                          "usage": 45.5, "remaining": 54.5}},
                        {{"type": "CREDIT_LIMIT", "unit": 6, "number": 1,
                          "nextResetTime": {reset_wk}, "percentage": 10.0,
                          "usage": 1.0, "remaining": 9.0}},
                        {{"type": "MCP_LIMIT", "unit": 1, "number": 1,
                          "nextResetTime": {reset_5h}, "percentage": 0,
                          "usage": 0, "remaining": 100}}
                    ]
                }}
            }}"#
        );
        let wins = parse_monitor_envelope(body.as_bytes()).expect("golden envelope parses");
        assert_eq!(wins.len(), 2, "MCP monthly entry ignored");
        assert_eq!(wins[0].len_ms, 18_000_000, "5h = 5 × 3600000ms");
        assert_eq!(wins[0].next_reset_ms, reset_5h);
        assert_eq!(wins[0].limit, 100.0, "limit = usage + remaining");
        assert_eq!(wins[1].len_ms, 604_800_000, "week = 1 × 604800000ms");

        // success + 空 limits = 冻结证据 (Some(vec![]), 非轮询失败).
        let frozen = br#"{"success": true, "data": {"limits": []}}"#;
        assert_eq!(parse_monitor_envelope(frozen), Some(vec![]));

        // 判不出 → None (轮询失败语义): 非 JSON / success=false / 信封缺 data.limits.
        assert_eq!(parse_monitor_envelope(b"not json at all"), None);
        assert_eq!(
            parse_monitor_envelope(br#"{"success": false, "data": {"limits": []}}"#),
            None
        );
        assert_eq!(
            parse_monitor_envelope(br#"{"success": true, "data": {}}"#),
            None
        );
        assert_eq!(parse_monitor_envelope(b""), None);

        // 条目级防御: unit 未登记 / 缺 nextResetTime / 类型不符 → 跳过该条不波及信封.
        let partial = format!(
            r#"{{"success": true, "data": {{"limits": [
                {{"type": "TOKENS_LIMIT", "unit": 9, "number": 5,
                  "nextResetTime": 1, "usage": 0, "remaining": 1}},
                {{"type": "TOKENS_LIMIT", "unit": 3, "number": 5,
                  "usage": 0, "remaining": 1}},
                {{"type": "TOKENS_LIMIT", "unit": 3, "number": "x",
                  "nextResetTime": 1, "usage": 0, "remaining": 1}},
                {{"type": "CREDIT_LIMIT", "unit": 6, "number": 1,
                  "nextResetTime": {}, "usage": 0, "remaining": 7}}
            ]}}}}"#,
            now_ms() + 1000
        );
        let wins = parse_monitor_envelope(partial.as_bytes()).unwrap();
        assert_eq!(wins.len(), 1, "malformed entries skipped, valid one kept");
        assert_eq!(wins[0].remaining, 7.0);
    }

    /// ROB-*: 任意字节 body 解析永不 panic (catch_unwind 双跑一致性).
    #[test]
    fn monitor_parse_arbitrary_bytes_never_panics() {
        let cases: Vec<Vec<u8>> = vec![
            b"{}".to_vec(),
            b"null".to_vec(),
            b"\xff\xfe\x00".to_vec(),
            br#"{"success": true, "data": {"limits": [null, 5, "x", []]}}"#.to_vec(),
            br#"{"data": {"limits": 5}}"#.to_vec(),
            br#"{"success": "yes"}"#.to_vec(),
            vec![0u8; 4096],
        ];
        for body in cases {
            let r1 = std::panic::catch_unwind(|| parse_monitor_envelope(&body));
            let r2 = parse_monitor_envelope(&body);
            assert!(
                r1.is_ok(),
                "parse_monitor_envelope panicked on body len={}",
                body.len()
            );
            assert_eq!(r1.unwrap(), r2, "deterministic");
        }
    }

    // ─── FEFO 分桶排序矩阵 (POOL-7) ──────────────────────────────────────

    /// 主排序律: eligible 成员按瓶颈窗 (最长周期窗) 重置时刻升序.
    #[test]
    fn fefo_rank_by_longest_window_reset_asc() {
        let tel = PoolTelemetry::new();
        let base = now_ms();
        // a: 5h 窗 +2h 重置; b: 5h 窗 +1h; c: 5h 窗 +3h → 期望 b, a, c.
        // 周/时窗混合: d 的瓶颈窗 (周, +90m) 早于 a 的 5h 窗 (+2h) → d 排 a 前.
        put(&tel, "a", fresh(vec![hour_window(base + 7_200_000, 10.0)]));
        put(&tel, "b", fresh(vec![hour_window(base + 3_600_000, 10.0)]));
        put(&tel, "c", fresh(vec![hour_window(base + 10_800_000, 10.0)]));
        put(
            &tel,
            "d",
            fresh(vec![
                hour_window(base + 7_200_000, 10.0),
                WindowTel {
                    len_ms: 604_800_000,
                    unit: 6,
                    next_reset_ms: base + 5_400_000,
                    used: 0.0,
                    limit: 10.0,
                    remaining: 10.0,
                },
            ]),
        );
        let members = member_ids(&["a", "b", "c", "d"]);
        let out = tel.reorder_fefo(vec![0, 1, 2, 3], &members);
        assert_eq!(ids(&out, &members), vec!["b", "d", "a", "c"]);
    }

    /// 平手 (同桶同键) = 列表序 (稳定排序).
    #[test]
    fn fefo_tie_list_order() {
        let tel = PoolTelemetry::new();
        let base = now_ms();
        let reset = base + 3_600_000;
        put(&tel, "a", fresh(vec![hour_window(reset, 10.0)]));
        put(&tel, "b", fresh(vec![hour_window(reset, 10.0)]));
        let members = member_ids(&["a", "b"]);
        let out = tel.reorder_fefo(vec![0, 1], &members);
        assert_eq!(ids(&out, &members), vec!["a", "b"], "tie keeps list order");
    }

    /// 遥测缺失 (从未成功) → NoData 桶保持列表序兜底 (sequential 语义).
    #[test]
    fn fefo_missing_telemetry_falls_back_sequential() {
        let tel = PoolTelemetry::new();
        let base = now_ms();
        // keyed 成员在列表尾: 重排后仍应排 NoData 成员前 (桶序 Keyed < NoData).
        put(&tel, "b", fresh(vec![hour_window(base + 3_600_000, 10.0)]));
        let members = member_ids(&["a", "b"]);
        let out = tel.reorder_fefo(vec![0, 1], &members);
        assert_eq!(
            ids(&out, &members),
            vec!["b", "a"],
            "keyed first; no-data falls to list order tail"
        );
        // 全 NoData: 列表序原样.
        let tel2 = PoolTelemetry::new();
        let out2 = tel2.reorder_fefo(vec![0, 1], &members);
        assert_eq!(ids(&out2, &members), vec!["a", "b"]);
    }

    /// 遥测 blocked (任一窗口 remaining ≤ 0) 垫底但保留候选 (防陈旧遥测误 503).
    #[test]
    fn fefo_blocked_members_sort_last() {
        let tel = PoolTelemetry::new();
        let base = now_ms();
        put(&tel, "a", fresh(vec![hour_window(base + 3_600_000, 0.0)]));
        put(&tel, "b", fresh(vec![hour_window(base + 7_200_000, 10.0)]));
        // c 无遥测 (NoData) — 仍在 blocked 前.
        put(&tel, "d", fresh(vec![hour_window(base + 9_000_000, 5.0)]));
        let members = member_ids(&["a", "b", "c", "d"]);
        let out = tel.reorder_fefo(vec![0, 1, 2, 3], &members);
        assert_eq!(ids(&out, &members), vec!["b", "d", "c", "a"]);
        // 负 remaining (上游 "已超额" 形态) 同样 blocked.
        put(&tel, "b", fresh(vec![hour_window(base + 7_200_000, -1.0)]));
        let out2 = tel.reorder_fefo(vec![0, 1, 2, 3], &members);
        assert_eq!(ids(&out2, &members), vec!["d", "c", "a", "b"]);
    }

    /// frozen (新鲜且零窗口) 桶序介于 keyed 与 NoData 之间.
    #[test]
    fn fefo_frozen_member_between_keyed_and_nodata() {
        let tel = PoolTelemetry::new();
        let base = now_ms();
        put(&tel, "a", fresh(vec![hour_window(base + 3_600_000, 10.0)]));
        put(&tel, "b", fresh(vec![]));
        // c: 陈旧遥测 + 无锚点 → NoData.
        put(
            &tel,
            "c",
            MemberTel {
                windows: vec![hour_window(base + 3_600_000, 10.0)],
                last_success: Some(
                    SystemTime::now() - TELEMETRY_STALE_AFTER - Duration::from_secs(1),
                ),
                ..MemberTel::default()
            },
        );
        let members = member_ids(&["a", "b", "c"]);
        let out = tel.reorder_fefo(vec![0, 1, 2], &members);
        assert_eq!(ids(&out, &members), vec!["a", "b", "c"]);
    }

    /// 陈旧遥测 + 有效锚点 → Keyed(锚点估计); 锚点过期 → NoData (POOL-8).
    #[test]
    fn fefo_stale_telemetry_degrades_to_anchor_estimate() {
        let tel = PoolTelemetry::new();
        let stale = SystemTime::now() - TELEMETRY_STALE_AFTER - Duration::from_secs(1);
        // a: 锚点 now-1h + 5h 窗 → 估计重置 now+4h (未来, 有效键).
        put(
            &tel,
            "a",
            MemberTel {
                windows: vec![],
                last_success: Some(stale),
                anchor: Some(SystemTime::now() - Duration::from_secs(3600)),
                anchor_len_ms: Some(18_000_000),
                ..MemberTel::default()
            },
        );
        // b: 锚点 now-6h + 5h 窗 → 估计已过期 → NoData.
        put(
            &tel,
            "b",
            MemberTel {
                windows: vec![],
                last_success: Some(stale),
                anchor: Some(SystemTime::now() - Duration::from_secs(6 * 3600)),
                anchor_len_ms: Some(18_000_000),
                ..MemberTel::default()
            },
        );
        let members = member_ids(&["b", "a"]);
        let out = tel.reorder_fefo(vec![0, 1], &members);
        assert_eq!(ids(&out, &members), vec!["a", "b"]);
    }

    // ─── 锚点派生 (POOL-8: 遥测 / 精确闹钟 / 使用三点) ───────────────────

    #[test]
    fn anchor_estimate_from_telemetry_and_flush_and_use() {
        let tel = PoolTelemetry::new();
        let base = now_ms();
        // ① 遥测成功: anchor = 瓶颈窗 nextReset − len; anchor_len 学习.
        let reset = base + 7_200_000; // +2h
        tel.apply_poll("a", Ok(vec![hour_window(reset, 10.0)]));
        let m = tel.member_snapshot("a");
        let expect_anchor = from_unix_ms(reset - 18_000_000);
        let got = unix_ms(m.anchor.unwrap());
        assert!(
            (got - unix_ms(expect_anchor)).abs() < 5_000,
            "telemetry anchor = nextReset - len"
        );
        assert_eq!(m.anchor_len_ms, Some(18_000_000));

        // ② 精确闹钟 (1308 next_flush_time): anchor = flush 墙钟 (权威覆盖),
        //    anchor_len 保留 (窗口知识不丢).
        let flush_at = UNIX_EPOCH + Duration::from_millis((base + 3_600_000) as u64);
        tel.on_precise_flush("a", flush_at);
        let m = tel.member_snapshot("a");
        assert_eq!(unix_ms(m.anchor.unwrap()), base + 3_600_000);
        assert_eq!(m.anchor_len_ms, Some(18_000_000), "len knowledge kept");

        // ③ note_used: 无锚点 → 冷启动锚定; 未过期锚点 → 保留; 过期 → 重锚.
        tel.note_used("cold");
        let cold = tel.member_snapshot("cold");
        assert!(
            cold.anchor.is_some_and(|t| unix_ms(t) - base < 5_000),
            "cold start anchors at now"
        );
        put(
            &tel,
            "held",
            MemberTel {
                anchor: Some(SystemTime::now() - Duration::from_secs(3600)),
                anchor_len_ms: Some(18_000_000),
                ..MemberTel::default()
            },
        );
        tel.note_used("held");
        let held = tel.member_snapshot("held");
        assert!(
            held.anchor
                .is_some_and(|t| (unix_ms(t) - (base - 3_600_000)).abs() < 5_000),
            "unexpired anchor kept"
        );
        put(
            &tel,
            "rolled",
            MemberTel {
                anchor: Some(SystemTime::now() - Duration::from_secs(6 * 3600)),
                anchor_len_ms: Some(18_000_000),
                ..MemberTel::default()
            },
        );
        tel.note_used("rolled");
        let rolled = tel.member_snapshot("rolled");
        assert!(
            rolled.anchor.is_some_and(|t| unix_ms(t) - base < 5_000),
            "expired anchor re-anchored at now"
        );
        assert!(rolled.last_used.is_some());
    }

    // ─── 峰时规避边界 (本地时区, [start, end) 小时窗) ────────────────────

    fn local_dt(y: i32, mo: u32, d: u32, h: u32, mi: u32) -> chrono::DateTime<chrono::Local> {
        chrono::Local
            .with_ymd_and_hms(y, mo, d, h, mi, 0)
            .single()
            .unwrap()
    }

    fn peak_cfg(days: Vec<PeakDay>) -> PeakAvoidanceConfig {
        PeakAvoidanceConfig {
            enabled: true,
            days,
            start_hour: 14,
            end_hour: 18,
        }
    }

    /// 2026-01-05 是周一 (01-06 周二 … 01-10 周六): 固定日期锁定边界.
    #[test]
    fn keepalive_peak_boundaries_and_next_non_peak() {
        let weekdays = vec![
            PeakDay::Mon,
            PeakDay::Tue,
            PeakDay::Wed,
            PeakDay::Thu,
            PeakDay::Fri,
        ];
        let cfg = peak_cfg(weekdays.clone());
        // 任务规格边界: 13:59 峰外 / 14:00 峰内 (含) / 17:59 峰内 / 18:00 峰外 (不含).
        assert!(!in_peak(&local_dt(2026, 1, 5, 13, 59), &cfg));
        assert!(in_peak(&local_dt(2026, 1, 5, 14, 0), &cfg));
        assert!(in_peak(&local_dt(2026, 1, 5, 17, 59), &cfg));
        assert!(!in_peak(&local_dt(2026, 1, 5, 18, 0), &cfg));
        // 周末同小时不峰 (days 只含工作日).
        assert!(!in_peak(&local_dt(2026, 1, 10, 15, 0), &cfg), "sat");
        assert!(!in_peak(&local_dt(2026, 1, 11, 15, 0), &cfg), "sun");
        // 关闭 / 空 days → 恒 false (即使峰窗内).
        let mut off = peak_cfg(weekdays);
        off.enabled = false;
        assert!(!in_peak(&local_dt(2026, 1, 5, 15, 0), &off));
        assert!(!in_peak(&local_dt(2026, 1, 5, 15, 0), &peak_cfg(vec![])));

        // next_non_peak: 峰内 mon 17:30 → 逐小时前进到 18:30 (峰外).
        let exit = next_non_peak(local_dt(2026, 1, 5, 17, 30), &cfg);
        assert_eq!(exit, local_dt(2026, 1, 5, 18, 30));
        // 全峰病态配置 (0-24 × 全周): 退化为 +169h 上界, 不死循环.
        let mut all = peak_cfg(vec![
            PeakDay::Mon,
            PeakDay::Tue,
            PeakDay::Wed,
            PeakDay::Thu,
            PeakDay::Fri,
            PeakDay::Sat,
            PeakDay::Sun,
        ]);
        all.start_hour = 0;
        all.end_hour = 24;
        let from = local_dt(2026, 1, 5, 12, 0);
        let degenerate = next_non_peak(from, &all);
        assert!(degenerate > from + chrono::Duration::hours(168));
    }

    // ─── kick 决策序 (窗口运行 > 自然流量/head > 峰时 > Fire) ────────────

    fn ka_cfg(peak: PeakAvoidanceConfig) -> PoolKeepAliveConfig {
        PoolKeepAliveConfig {
            enabled: true,
            peak_avoidance: peak,
            ..PoolKeepAliveConfig::default()
        }
    }

    fn always_peak() -> PeakAvoidanceConfig {
        let mut p = PeakAvoidanceConfig {
            days: vec![
                PeakDay::Mon,
                PeakDay::Tue,
                PeakDay::Wed,
                PeakDay::Thu,
                PeakDay::Fri,
                PeakDay::Sat,
                PeakDay::Sun,
            ],
            start_hour: 0,
            end_hour: 24,
            ..PeakAvoidanceConfig::default()
        };
        p.enabled = true;
        p
    }

    #[test]
    fn keepalive_decision_matrix() {
        let now = SystemTime::now();
        let from_reset = now - Duration::from_secs(10);
        let never_peak = ka_cfg(PeakAvoidanceConfig::default());

        // ① 窗口已运行 (新鲜遥测有未来重置窗口) → SkipWindowRunning (最高优先).
        let running = fresh(vec![hour_window(now_ms() + 3_600_000, 10.0)]);
        assert_eq!(
            decide_kick(&running, now, from_reset, false, &never_peak),
            KickDecision::SkipWindowRunning
        );

        // ② 自然流量已重开 (last_used ≥ from_reset) → SkipTraffic.
        let used_after_reset = MemberTel {
            last_used: Some(from_reset + Duration::from_secs(1)),
            ..Default::default()
        };
        assert_eq!(
            decide_kick(&used_after_reset, now, from_reset, false, &never_peak),
            KickDecision::SkipTraffic
        );

        // ③ 成员是当前头部候选 → SkipTraffic (流量即将重开窗).
        assert_eq!(
            decide_kick(&MemberTel::default(), now, from_reset, true, &never_peak),
            KickDecision::SkipTraffic
        );

        // ④ 峰时 → DeferPeak (全峰 cfg 使真实墙钟恒峰内).
        let deferred = decide_kick(
            &MemberTel::default(),
            now,
            from_reset,
            false,
            &ka_cfg(always_peak()),
        );
        match deferred {
            KickDecision::DeferPeak(t) => assert!(t > now, "deferred to future"),
            other => panic!("expected DeferPeak, got {other:?}"),
        }

        // ⑤ 无遥测 + 无自然流量 + 峰外 → Fire (判不出偏 kick).
        assert_eq!(
            decide_kick(&MemberTel::default(), now, from_reset, false, &never_peak),
            KickDecision::Fire
        );

        // ⑥ 冻结形态 (新鲜且零未来窗口) 不触发 SkipWindowRunning → 顺次判 Fire.
        let frozen_tel = fresh(vec![hour_window(now_ms() - 3_600_000, 10.0)]);
        assert_eq!(
            decide_kick(&frozen_tel, now, from_reset, false, &never_peak),
            KickDecision::Fire
        );
    }

    // ─── kick 调度 (read→write 重入死锁回归, 2026-11-07 生产事故) ────────

    /// 死锁回归: `schedule_kicks` 曾在 `tel.inner.read()` guard 域内调
    /// `schedule_kick` (内部 `with` → `inner.write()`) — parking_lot RwLock
    /// 同线程持读锁期间请求写锁 = 确定性死锁 (write 等读计数归零, 而读计数
    /// 含自己). 触发条件: 任一成员遥测 fresh 即必死 (生产时间线: 首轮 poll
    /// 全失败侥幸逃过, 退避后第二轮 poll 成功即死锁, 进程僵死).
    /// 判定: 独立线程调用 + `recv_timeout` — 超时未返回 = 死锁 = 失败;
    /// 修复后毫秒级返回, 且 kick 语义不丢 (Some(reset) 未来排程 / None 冻结
    /// 立即排程 / 无遥测不排程, 三态逐一断言).
    #[test]
    fn schedule_kicks_no_read_write_reentrant_deadlock() {
        let tel = PoolTelemetry::new();
        let base = now_ms();
        // a: fresh + 未来窗口 → Some(reset_ms) 分支 (kick 排在 reset + delay).
        put(&tel, "a", fresh(vec![hour_window(base + 3_600_000, 10.0)]));
        // b: fresh + 重置时刻已过 (冻结形态) → None 分支 (kick 排在 now).
        put(&tel, "b", fresh(vec![hour_window(base - 3_600_000, 10.0)]));
        // c: 无遥测条目 → 跳过, 不排 kick.
        let pools = crate::pool::PoolStates::new().with_telemetry(tel.clone());
        let cfg = crate::provider::PoolProvider {
            members: member_ids(&["a", "b", "c"]),
            exhaust: Default::default(),
            cooldown_secs: 60,
            policy: Default::default(),
            telemetry: Default::default(),
            keep_alive: ka_cfg(PeakAvoidanceConfig::default()),
        };
        let t0 = SystemTime::now();
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            schedule_kicks("pl", &cfg, &pools, t0);
            let _ = tx.send(());
        });
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(()) => {}
            Err(_) => panic!("schedule_kicks 5s 未返回 — read guard 域内 write 重入死锁"),
        }
        worker.join().unwrap();
        // kick 语义未丢: a 的 kick 排在未来 (reset ≈ t0+1h + delay 30s),
        // c 无遥测不排, b (冻结) kick_at = t0 立即到期且 from_reset = 调度时刻.
        assert!(
            tel.member_snapshot("a")
                .kick_at
                .is_some_and(|t| t > t0 + Duration::from_secs(3600)),
            "a 的 kick 排在 reset + delay 之后"
        );
        // Some 分支的 from_reset = from_unix_ms(reset_ms) (非调度时刻) — 精确断言,
        // 防回归时误传 now (缺口要到 decide_kick 的 SkipTraffic 判定才显形).
        assert_eq!(
            tel.member_snapshot("a").kick_from_reset,
            Some(from_unix_ms(base + 3_600_000))
        );
        assert_eq!(
            tel.member_snapshot("c").kick_at,
            None,
            "无遥测成员不排 kick"
        );
        let t1 = SystemTime::now();
        let due = tel.take_due_kicks(t1);
        assert_eq!(due.len(), 1, "只有冻结成员 b 立即到期");
        assert_eq!(due[0].0, "b");
        assert!(
            due[0].1 >= t0 && due[0].1 <= t1,
            "b 的 from_reset = 调度时刻 (None 分支时间参数)"
        );
    }

    // ─── 轮询退避 (interval × 2^min(streak,4)) ────────────────────────────

    #[test]
    fn poll_backoff_on_consecutive_failures() {
        let tel = PoolTelemetry::new();
        let base = Duration::from_secs(180);
        assert_eq!(tel.poll_delay("m", base), base, "streak 0 = base");
        for _ in 0..3 {
            tel.apply_poll("m", Err(()));
        }
        assert_eq!(tel.poll_delay("m", base), base * 8, "streak 3 = 8×");
        for _ in 0..7 {
            tel.apply_poll("m", Err(()));
        }
        assert_eq!(
            tel.poll_delay("m", base),
            base * 16,
            "streak 10 capped at 16×"
        );
        // 成功一次 → 清零退避 + 窗口落地.
        tel.apply_poll("m", Ok(vec![hour_window(now_ms() + 1000, 1.0)]));
        assert_eq!(tel.poll_delay("m", base), base);
        assert_eq!(tel.member_snapshot("m").windows.len(), 1);
    }

    // ─── 观察面快照 (WebUI 窗口表数据源) ──────────────────────────────────

    #[test]
    fn member_view_states_and_bottleneck_flag() {
        let tel = PoolTelemetry::new();
        // 无遥测.
        let v = tel.member_view("none");
        assert_eq!((v.status, v.state), ("none_or_stale", "no_telemetry"));
        assert!(v.windows.is_empty());

        // eligible: 周窗 (瓶颈, 标记) + 5h 窗.
        let base = now_ms();
        put(
            &tel,
            "ok",
            fresh(vec![
                hour_window(base + 3_600_000, 10.0),
                WindowTel {
                    len_ms: 604_800_000,
                    unit: 6,
                    next_reset_ms: base + 10_800_000,
                    used: 2.0,
                    limit: 10.0,
                    remaining: 8.0,
                },
            ]),
        );
        let v = tel.member_view("ok");
        assert_eq!((v.status, v.state), ("ok", "eligible"));
        assert_eq!(v.windows.len(), 2);
        let week = v.windows.iter().find(|w| w.kind == "week").unwrap();
        assert!(week.bottleneck, "longest window is bottleneck");
        assert_eq!(week.used_pct, 20, "used% = 2/10");
        let five = v.windows.iter().find(|w| w.kind == "hour").unwrap();
        assert!(!five.bottleneck);

        // blocked: 任一窗口耗尽.
        put(&tel, "blk", fresh(vec![hour_window(base + 3_600_000, 0.0)]));
        assert_eq!(tel.member_view("blk").state, "blocked");

        // frozen: 新鲜且零窗口.
        put(&tel, "frz", fresh(vec![]));
        let v = tel.member_view("frz");
        assert_eq!((v.status, v.state), ("ok", "frozen"));
        assert!(v.frozen);
    }
}
