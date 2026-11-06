//! 生成域: seed → 候选 mock 字符串 (deterministic_seed / gen_candidate / 形状
//! 感知的 gen_one_auto_body) + C5 机制 (自适应阈值 c5_threshold_len / shape-aware
//! 豁免检查 c5_violated / 内部重试链).
//! C5 设计论据与概率数字的 SSOT 见 `crate::mock` 模块头部文档 (mod.rs), 此处
//! 不重复.

use super::shape::{EMAIL_LOCAL_SEPS, FIRST_NAMES, LAST_NAMES, SecretShape, USERNAME_SEPS};
use super::spec::GenSpec;
use super::{InitialValue, MockStrategy};

/// C5 最小阈值 (短 secret 强保护地板). 设计论据见模块头部 "C5" 段落.
const C5_MIN_THRESHOLD: usize = 4;

/// C5 阈值: mock 不应含 real_secret 的 ≥ `c5_threshold_len(real)` 字符连续子串.
///
/// `k(L) = max(4, ⌈L/3⌉)`, L 为 char 数. 设计论据 (信息比率 / 业界 scanner 阈值 /
/// 内部重试链) 见模块头部 "C5" 段落 (SSOT).
pub fn c5_threshold_len(real: &str) -> usize {
    C5_MIN_THRESHOLD.max(real.chars().count().div_ceil(3))
}

/// `haystack` 是否包含 `needle` 的任一 ≥ `k` 字符连续子串 (char-level, 正确处理 multibyte
/// UTF-8). `windows(k)` 在 needle < `k` 字符时返回空迭代器, 天然 gate 掉短串场景.
pub(super) fn contains_kchar_substring(haystack: &str, needle: &str, k: usize) -> bool {
    needle
        .chars()
        .collect::<Vec<char>>()
        .windows(k)
        .any(|w| haystack.contains(&w.iter().collect::<String>()))
}

/// C5 断言 helper: mock 不含 real 的 ≥k(L) 字符连续子串 (char-level windows, 正确处理
/// multibyte UTF-8). 供 mock 子模块 / redact.rs 的 proptest / 单元测试共用, 统一口径.
#[cfg(test)]
pub(crate) fn assert_no_c5_substring(mock: &str, real: &str) {
    let k = c5_threshold_len(real);
    let chars: Vec<char> = real.chars().collect();
    for w in chars.windows(k) {
        let sub: String = w.iter().collect();
        assert!(
            !mock.contains(&sub),
            "mock {mock:?} contains real ≥{k}-char substring {sub:?} (real={real:?})"
        );
    }
}

// ─── 候选生成器 ────────────────────────────────────────────────────────────

/// 计算确定性 seed (C3 前缀缓存友好性的根基).
///
/// 同一 `(real, strategy)` 总产生同一 seed → 同一候选序列 (counter=0,1,2,...).
/// redact 调用此函数获得 seed, 保证同一 secret 在会话全程 mock 稳定.
pub fn deterministic_seed(real: &str, strategy: &MockStrategy) -> u64 {
    crate::util::hash64(&(real, strategy))
}

/// mock 候选的 C5 检查 (shape-aware, RED-5 "公开格式子串豁免"):
/// PublicPrefixed 剥离公开前缀段 / Pem 剥离边界行 / Email 剥离 `@domain` 公开
/// 邮箱域段后, 对**随机部分**做 ≥k 窗口检查 (real 整体作 needle — 随机部分撞上
/// real 任意窗口仍算违反, 重试链兜底). Plain / Jwt 无豁免段, 全串检查 (Jwt 的点
/// 分隔符是单字符, 低于任何 k ≥ 4 阈值, 天然不构成豁免需求); Phone / Username
/// 同理全串检查 — phone 的骨架分隔符是单字符 literal (< k), username 的名字池
/// 是常量表 (非 real 派生). 已知边界 (best-effort): phone 的**连续分隔符链**
/// (病态 real 如长 `-` 串) 使 literal 段自身 ≥k 且不可变, C5 重试链无解时按
/// 既有 safety-bound 语义返回最后候选.
fn c5_violated(candidate: &str, real: &str, shape: &SecretShape, k: usize) -> bool {
    match shape {
        SecretShape::Plain
        | SecretShape::Jwt { .. }
        | SecretShape::Phone { .. }
        | SecretShape::Username => contains_kchar_substring(candidate, real, k),
        SecretShape::PublicPrefixed { public_prefix } => {
            let stripped = candidate
                .strip_prefix(public_prefix.as_str())
                .unwrap_or(candidate);
            contains_kchar_substring(stripped, real, k)
        }
        SecretShape::Email { domain } => {
            // 剥离 @domain 公开段 (白名单成员, 信息量为零; strip 失败 — 手动畸形
            // domain 不匹配候选尾部 — 时全串检查, fail-safe).
            let stripped = candidate
                .strip_suffix(domain.as_str())
                .and_then(|s| s.strip_suffix('@'))
                .unwrap_or(candidate);
            contains_kchar_substring(stripped, real, k)
        }
        SecretShape::Pem {
            header_line,
            footer_line,
            ..
        } => {
            let mut s = candidate;
            if let Some(rest) = s
                .strip_prefix(header_line)
                .and_then(|r| r.strip_prefix('\n'))
            {
                s = rest;
            }
            if let Some(rest) = s
                .strip_suffix(footer_line)
                .and_then(|r| r.strip_suffix('\n'))
            {
                s = rest;
            }
            contains_kchar_substring(s, real, k)
        }
    }
}

/// 在给定 `seed + counter` 下生成单个候选 mock.
///
/// 调用方 (redact) 按 probing 协议消费:
/// - counter=0: 首选候选.
/// - counter>0: 前序候选与 IR / allocated 冲突时的后备.
///
/// **Auto 模式**要求 `strategy.gen_spec` 为 `Some` (由 [`MockStrategy::resolve_against`] 填充).
/// **Fixed 模式**: counter=0 返回 `value`, counter>0 返回 `{value}_{counter}`.
///
/// # C5 内部重试链 (Auto 模式)
///
/// Auto 分支内部按 `retry = 0..=[C5_INTERNAL_RETRIES]` 完全确定性地循环重 hash body,
/// 找到第一个满足 C5 (mock 不含 real_secret 的 ≥ [`c5_threshold_len`] 字符子串) 的候选返回.
/// 重试链不破坏 C3 (无副作用, 不消耗外部 counter): 同一 `(real, strategy, seed, counter)`
/// 仍严格产出同一 mock.
///
/// 重试链上限 `C5_INTERNAL_RETRIES` = 10000 是 **safety bound (仅防死循环)**, 非概率目标.
/// 详见模块头部 "C5" 段落 (SSOT).
pub fn gen_candidate(real: &str, strategy: &MockStrategy, seed: u64, counter: u32) -> String {
    match &strategy.initial {
        InitialValue::Fixed { value } => {
            if counter == 0 {
                value.clone()
            } else {
                format!("{value}_{counter}")
            }
        }
        InitialValue::Auto => {
            let gen_spec = strategy
                .gen_spec
                .as_ref()
                .expect("Auto mode requires gen spec; call MockStrategy::resolve_against first");
            let pool: Vec<char> = gen_spec.charset.enabled_chars();
            // validate 应已拒绝空 charset; 这里 defense-in-depth.
            if pool.is_empty() {
                return gen_spec.prefix.clone();
            }
            let k = c5_threshold_len(real);
            // 重试链: 第 retry 次用 hash(seed,counter,retry) 重 hash body.
            // 找到第一个不含 real ≥k 字符子串的候选 (shape-aware 豁免公开结构段,
            // 见 `c5_violated`). 全失败则返回最后一次 (best-effort).
            // 上限是 safety bound (1e-50000 量级失败率, 实质等价于确定性, 见模块头部).
            for retry in 0..=C5_INTERNAL_RETRIES {
                let candidate = gen_one_auto_body(gen_spec, &pool, seed, counter, retry);
                if !c5_violated(&candidate, real, &gen_spec.shape, k) {
                    return candidate;
                }
            }
            // 重试链耗尽 (1e-50000 量级, 实际永不触发), 退化返回最后一次候选.
            // 上层 redact 的 C2/C4 probing 仍能通过外部 counter 推进找到合格候选.
            gen_one_auto_body(gen_spec, &pool, seed, counter, C5_INTERNAL_RETRIES)
        }
    }
}

/// C5 内部重试链上限 (safety bound, 仅防死循环, 非概率目标).
/// 取较大值让 C5 在 Auto 模式下实质等价于确定性契约 (见模块头部 "C5").
const C5_INTERNAL_RETRIES: u32 = 10_000;

/// name-like 随机段生成 (email local 与 username 共用): 名字池常量表
/// ([`FIRST_NAMES`]/[`LAST_NAMES`]) 组合 + digit pad 到恰好 `target` 长.
/// 完全确定性于 `(target, seps, seed, counter, retry, pool)`, 无副作用 (C3).
///
/// 模式选择: two-part (`first + sep + last + pad`) / first-only (`first + pad`)
/// / 全随机兜底 (target < 2, 无任何 first 放得下 — 名字池物理不可用, 从 `pool`
/// 取随机字符). two-part 在大 target (≥ 8) 下概率优先 (拟真: 长 username 通常
/// 是姓名组合), 小 target 均匀二选一; 所选 first 配不出 last 时退化 first-only.
///
/// 随机流纪律 (与 `gen_one_auto_body` 一致): pad digit 与兜底字符取自
/// `{seed}{counter}{retry}{i}` hash 流 (i 从 0 起), **名字/sep 挑选不消耗流
/// 索引** (结构段不消耗流索引). pad 恒为 digit (`hash % 10` → '0'..='9', 拟真
/// "john92" 而非 "johnXz" — 与 `name_like_space` 的 10^pad 口径一致).
///
/// # 前提 (调用方保证)
///
/// `pool` 非空 (`gen_one_auto_body` 入口已防御空 pool); infer 路径的 charset 恒
/// ⊇ {lowercase, digits, sep 字符} (`infer_default_for` 强制) — 名字池字符
/// (全小写 ASCII) 与 digit pad 都 ⊆ charset (RED-1; 名字池不从 charset 采样,
/// 合规性由该强制保证, 手动配置同理需覆盖此面).
fn gen_name_like(
    target: usize,
    seps: &[char],
    seed: u64,
    counter: u32,
    retry: u32,
    pool: &[char],
) -> String {
    // fitting 子集 (长度放得下, 顺序取 const 表序).
    let firsts: Vec<&str> = FIRST_NAMES
        .iter()
        .copied()
        .filter(|f| f.chars().count() <= target)
        .collect();
    if firsts.is_empty() {
        // 全随机兜底 (target < 2): 从 charset pool 取 (pool 非空由调用方保证).
        return (0..target)
            .map(|i| {
                let h = crate::util::hash64(&format!("{seed}{counter}{retry}{i}"));
                pool[(h % pool.len() as u64) as usize]
            })
            .collect();
    }
    // 模式选择: two-part 可行时按 hash 二选一 (大 target 偏向 two-part).
    let mode_h = crate::util::hash64(&format!("{seed}{counter}{retry}mode"));
    let want_two_part = if target >= 8 {
        mode_h % 4 != 0
    } else {
        mode_h % 2 == 0
    };
    // 名字挑选: hash 独立 tag (不消耗 pad 的流索引). 嵌套 fn (非闭包) — 显式
    // lifetime 让 `items` 的 'static 元素引用传播到输出.
    fn pick<'a>(seed: u64, counter: u32, retry: u32, tag: &str, items: &[&'a str]) -> &'a str {
        let h = crate::util::hash64(&format!("{seed}{counter}{retry}{tag}"));
        items[(h % items.len() as u64) as usize]
    }
    // pad digit: hash % 10 → '0'..='9' (恒 digit, 不依赖 pool).
    let digit_at = |i: usize| -> char {
        let h = crate::util::hash64(&format!("{seed}{counter}{retry}{i}"));
        (b'0' + (h % 10) as u8) as char
    };
    let first = pick(seed, counter, retry, "first", &firsts);
    if want_two_part && !seps.is_empty() {
        let lasts: Vec<&str> = LAST_NAMES
            .iter()
            .copied()
            .filter(|l| first.chars().count() + 1 + l.chars().count() <= target)
            .collect();
        if !lasts.is_empty() {
            let last = pick(seed, counter, retry, "last", &lasts);
            let sep_h = crate::util::hash64(&format!("{seed}{counter}{retry}sep"));
            let sep = seps[(sep_h % seps.len() as u64) as usize];
            let pad_len = target - first.chars().count() - 1 - last.chars().count();
            let mut out = String::with_capacity(target);
            out.push_str(first);
            out.push(sep);
            out.push_str(last);
            out.extend((0..pad_len).map(digit_at));
            return out;
        }
    }
    // first-only.
    let pad_len = target - first.chars().count();
    let mut out = String::with_capacity(target);
    out.push_str(first);
    out.extend((0..pad_len).map(digit_at));
    out
}

/// Auto 模式的单次 body 生成 (给定 `retry` 偏移量). 完全确定性, 无副作用.
///
/// shape-aware: 随机字符流由同一个 hash 序列驱动 (`{seed}{counter}{retry}{i}`,
/// i 全局递增 — 结构段不消耗流索引, 保证各形状共享同一确定性生成语义), 再按
/// shape 的结构放置 (点分隔符 / PEM 边界行与换行 / 公开前缀 / email 的
/// `@domain` / phone 的骨架 literal / username 的 name-like 名字池组合).
fn gen_one_auto_body(
    gen_spec: &GenSpec,
    pool: &[char],
    seed: u64,
    counter: u32,
    retry: u32,
) -> String {
    // 随机字符流: 取流中第 offset..offset+len 个字符 (hash 索引连续, 段间无缝).
    let random_chars = |offset: usize, len: usize| -> String {
        (offset..offset + len)
            .map(|i| {
                let h = crate::util::hash64(&format!("{seed}{counter}{retry}{i}"));
                pool[(h % pool.len() as u64) as usize]
            })
            .collect()
    };
    // hash 选区间长度 (单点直取; 生成流 "len" tag 单源 — Plain body 与
    // Username target 共用同一选择逻辑).
    let pick_len = |lo: usize, hi: usize| -> usize {
        if lo == hi {
            return lo;
        }
        let h = crate::util::hash64(&format!("{seed}{counter}{retry}len"));
        lo + (h % (hi - lo + 1) as u64) as usize
    };

    match &gen_spec.shape {
        SecretShape::Plain | SecretShape::PublicPrefixed { .. } => {
            // 平坦两形态同构: 固定前缀 (flat_fixed_prefix 单源) + 随机 body
            // (body 长度按 length_range - 前缀长).
            let fixed_prefix = gen_spec.flat_fixed_prefix();
            let (body_min, body_max) = gen_spec.body_length_range();
            let body_len = pick_len(body_min, body_max);
            let mut buf = String::with_capacity(fixed_prefix.chars().count() + body_len);
            buf.push_str(fixed_prefix);
            buf.push_str(&random_chars(0, body_len));
            buf
        }
        SecretShape::Jwt { seg_lens } => seg_lens
            .iter()
            .scan(0usize, |offset, &len| {
                let seg = random_chars(*offset, len);
                *offset += len;
                Some(seg)
            })
            .collect::<Vec<_>>()
            .join("."),
        SecretShape::Pem {
            header_line,
            footer_line,
            body_line_lens,
        } => {
            let mut buf = String::with_capacity(gen_spec.length_range.0);
            buf.push_str(header_line);
            buf.push('\n');
            let mut offset = 0usize;
            for (i, &line_len) in body_line_lens.iter().enumerate() {
                if i > 0 {
                    buf.push('\n');
                }
                buf.push_str(&random_chars(offset, line_len));
                offset += line_len;
            }
            buf.push('\n');
            buf.push_str(footer_line);
            buf
        }
        SecretShape::Email { domain } => {
            // local = name-like 生成, 输出 local + '@' + domain (domain 公开段
            // 白名单复用; local_len 与 body_length_range 单源).
            let (local_len, _) = gen_spec.body_length_range();
            let local = gen_name_like(local_len, EMAIL_LOCAL_SEPS, seed, counter, retry, pool);
            format!("{local}@{domain}")
        }
        SecretShape::Phone { skeleton } => {
            // '#' → 随机 digit (流 offset 只在 '#' 位递增), 其余字符 literal
            // 复用 real 的分隔符骨架.
            let mut buf = String::with_capacity(skeleton.chars().count());
            let mut offset = 0usize;
            for c in skeleton.chars() {
                if c == '#' {
                    buf.push_str(&random_chars(offset, 1));
                    offset += 1;
                } else {
                    buf.push(c);
                }
            }
            buf
        }
        SecretShape::Username => {
            // 区间非单点 (手动配置) 时 hash 选 target 长度 (pick_len, 同 Plain
            // body 长度选择); infer 出恒单点.
            let (min, max) = gen_spec.body_length_range();
            let target = pick_len(min, max);
            gen_name_like(target, USERNAME_SEPS, seed, counter, retry, pool)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::testutil::{TEST_JWT, TEST_PEM, resolved};
    use crate::mock::{Charset, EMAIL_DOMAINS, SecretCategory};
    use proptest::prelude::*;

    #[test]
    fn email_mock_is_structured_and_equal_length() {
        // 白名单域 (复用) + 非白名单域 (确定性挑白名单成员); email 检测不 gate
        // category — 存量 Other 归类同样受益 (第二个样本).
        for (real, cat) in [
            ("zhang.wei@gmail.com", SecretCategory::Email),
            ("jennifer.liu@corp.example.internal", SecretCategory::Other),
        ] {
            let s = resolved(real, cat);
            let mock = gen_candidate(real, &s, 7, 0);
            // 等长不变量.
            assert_eq!(mock.chars().count(), real.chars().count(), "real={real}");
            // 恰一个 '@', domain ∈ EMAIL_DOMAINS, local 非空.
            let parts: Vec<&str> = mock.split('@').collect();
            assert_eq!(parts.len(), 2, "exactly one '@': {mock}");
            assert!(!parts[0].is_empty(), "non-empty local: {mock}");
            assert!(
                EMAIL_DOMAINS.contains(&parts[1]),
                "domain {:?} must be whitelisted (mock={mock})",
                parts[1]
            );
            // shape-aware C5: domain 公开段豁免后 local 随机段无 real ≥k 子串.
            let shape = s.gen_spec.clone().unwrap().shape;
            assert!(!c5_violated(&mock, real, &shape, c5_threshold_len(real)));
            assert_ne!(mock, real);
        }
    }

    #[test]
    fn email_mock_c5_exemption_covers_domain_only() {
        // real local=3 → infer 的空间 gate 会退化 Plain; 此处手动配置 Email shape
        // 专测 C5 豁免机制本身 (空间 gate 与 C5 豁免正交 — 同
        // pem_mock_c5_exemption_covers_boundary_lines_only 的构造法).
        let real = "foo@gmail.com";
        let s = MockStrategy {
            gen_spec: Some(GenSpec {
                prefix: String::new(),
                charset: Charset {
                    lowercase: true,
                    digits: true,
                    other: vec!['.'],
                    ..Default::default()
                },
                // real 总长 13 (local 3 + '@' + "gmail.com" 9).
                length_range: (13, 13),
                shape: SecretShape::Email {
                    domain: "gmail.com".into(),
                },
            }),
            ..Default::default()
        };
        let shape = s.gen_spec.as_ref().unwrap().shape.clone();
        let mock = gen_candidate(real, &s, 7, 0);
        // domain 段复用 "gmail.com" 不触发 C5; local 非空且等长.
        assert!(mock.ends_with("@gmail.com"), "mock={mock}");
        assert_eq!(mock.chars().count(), real.chars().count());
        let k = c5_threshold_len(real);
        assert!(!c5_violated(&mock, real, &shape, k));
        // local 段不含 real 的 ≥k 子串 (豁免只覆盖 domain, local 照常检查).
        let local = mock.strip_suffix("@gmail.com").unwrap();
        assert!(!contains_kchar_substring(local, real, k));
        // 反例: local 夹带 real 的 ≥k 子串 ("gmail" 是 real 的 5-char 子串,
        // k = max(4, ⌈13/3⌉) = 5) → 判定违反 (豁免不能掩护 local).
        let evil = "xgmail@gmail.com";
        assert!(c5_violated(evil, real, &shape, k));
    }

    #[test]
    fn phone_mock_preserves_skeleton_and_equal_length() {
        let real = "+86 138-0013-8000";
        let s = resolved(real, SecretCategory::Phone);
        let shape = s.gen_spec.clone().unwrap().shape;
        // 骨架 = real 的逐字符映射 (digit → '#', 分隔符 literal).
        assert!(matches!(&shape, SecretShape::Phone { skeleton }
            if skeleton == "+## ###-####-####"));
        let mock = gen_candidate(real, &s, 7, 0);
        // 等长 + literal 位置与 real 完全一致, digit 位保持 digit.
        assert_eq!(mock.chars().count(), real.chars().count());
        for (i, (m, r)) in mock.chars().zip(real.chars()).enumerate() {
            if r.is_ascii_digit() {
                assert!(m.is_ascii_digit(), "digit pos {i} must stay digit: {mock}");
            } else {
                assert_eq!(m, r, "literal pos {i} must be preserved: {mock}");
            }
        }
        assert_ne!(mock, real);
        // infer 路径 charset 恒 digits-only (RED-1: 随机位 ⊆ charset).
        let spec = s.gen_spec.as_ref().unwrap();
        let pool = spec.charset.enabled_chars();
        assert!(pool.iter().all(|c| c.is_ascii_digit()), "pool={pool:?}");
        assert!(!c5_violated(&mock, real, &shape, c5_threshold_len(real)));
    }

    #[test]
    fn username_mock_is_name_like_and_equal_length() {
        // ≥ 7: name-like 候选空间达标 (2-char 名 × 10^5 项 ≥ 2^20).
        for real in ["chenjing8", "wei12345", "li66666"] {
            let s = resolved(real, SecretCategory::Username);
            let shape = s.gen_spec.clone().unwrap().shape;
            assert!(matches!(shape, SecretShape::Username), "real={real}");
            let mock = gen_candidate(real, &s, 7, 0);
            assert_eq!(mock.chars().count(), real.chars().count());
            // name-like: 以名字池成员开头 (first-only 与 two-part 都以 first 起头;
            // target ≥ 7 时名字池恒可用, 不走全随机兜底分支).
            assert!(
                FIRST_NAMES.iter().any(|f| mock.starts_with(f)),
                "mock {mock:?} is not name-like (no FIRST_NAMES prefix)"
            );
            // 全串字符域 = 名字池 (小写) ∪ seps ∪ digit pad (RED-1 的 infer 强制面).
            assert!(mock.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-')
            }));
            assert!(!c5_violated(&mock, real, &shape, c5_threshold_len(real)));
        }
    }

    #[test]
    fn pem_mock_is_structured_and_equal_length() {
        let s = resolved(TEST_PEM, SecretCategory::PrivateKey);
        let mock = gen_candidate(TEST_PEM, &s, 7, 0);
        // 等长不变量.
        assert_eq!(mock.chars().count(), TEST_PEM.chars().count());
        let mock_lines: Vec<&str> = mock.split('\n').collect();
        let real_lines: Vec<&str> = TEST_PEM.split('\n').collect();
        assert_eq!(mock_lines.len(), real_lines.len());
        // 公开边界行原样复用 (仿真: LLM 看到的是合法形状的 key).
        assert_eq!(mock_lines[0], real_lines[0]);
        assert_eq!(*mock_lines.last().unwrap(), *real_lines.last().unwrap());
        // body 行: b64 字符 + 行长与 real 对应行一致.
        for (m, r) in mock_lines[1..mock_lines.len() - 1]
            .iter()
            .zip(&real_lines[1..real_lines.len() - 1])
        {
            assert_eq!(m.chars().count(), r.chars().count());
            assert!(
                m.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            );
        }
        // mock != real (随机 body 事实上不同).
        assert_ne!(mock, TEST_PEM);
        // shape-aware C5: 公开段豁免后随机部分无 real ≥k 子串.
        let shape = s.gen_spec.unwrap().shape;
        assert!(!c5_violated(
            &mock,
            TEST_PEM,
            &shape,
            c5_threshold_len(TEST_PEM)
        ));
    }

    #[test]
    fn pem_mock_c5_exemption_covers_boundary_lines_only() {
        // 豁免只覆盖公开边界行: 把 real 的长 b64 body 行放进候选 → 仍判定违反.
        let s = resolved(TEST_PEM, SecretCategory::PrivateKey);
        let shape = s.gen_spec.clone().unwrap().shape;
        let k = c5_threshold_len(TEST_PEM);
        let real_lines: Vec<&str> = TEST_PEM.split('\n').collect();
        let body_line = real_lines[1]; // 64 chars b64, 是 real 的 ≥k 子串
        let evil = format!("-----BEGIN X-----\n{body_line}\n-----END X-----");
        assert!(c5_violated(&evil, TEST_PEM, &shape, k));
    }

    #[test]
    fn jwt_mock_is_three_segment_and_equal_length() {
        let s = resolved(TEST_JWT, SecretCategory::Token);
        let mock = gen_candidate(TEST_JWT, &s, 7, 0);
        assert_eq!(mock.chars().count(), TEST_JWT.chars().count());
        let m_segs: Vec<&str> = mock.split('.').collect();
        let r_segs: Vec<&str> = TEST_JWT.split('.').collect();
        assert_eq!(m_segs.len(), 3);
        for (m, r) in m_segs.iter().zip(&r_segs) {
            assert_eq!(m.chars().count(), r.chars().count());
            assert!(
                m.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            );
        }
        assert_ne!(mock, TEST_JWT);
    }

    #[test]
    fn public_prefixed_mock_keeps_prefix_and_equal_length() {
        let real = "AKIAIOSFODNN7EXAMPLE";
        let s = resolved(real, SecretCategory::ApiKey);
        let mock = gen_candidate(real, &s, 7, 0);
        assert_eq!(mock.chars().count(), real.chars().count());
        assert!(mock.starts_with("AKIA"));
        assert_ne!(mock, real);
        // shape-aware C5: 豁免 AKIA 段后随机 body 无 real ≥k 子串.
        let shape = s.gen_spec.unwrap().shape;
        assert!(!c5_violated(&mock, real, &shape, c5_threshold_len(real)));
    }

    #[test]
    fn username_mock_manual_range_length_within_bounds() {
        // 手动配置 (区间非单点): 生成 target ∈ 区间 (同 Plain 的 body 长度选择
        // 逻辑), 等长不变量在区间语义下保持 (mock 长 ∈ [min, max]).
        let s = MockStrategy {
            gen_spec: Some(GenSpec {
                prefix: String::new(),
                charset: Charset {
                    lowercase: true,
                    digits: true,
                    other: vec!['_', '.', '-'],
                    ..Default::default()
                },
                length_range: (7, 12),
                shape: SecretShape::Username,
            }),
            ..Default::default()
        };
        for seed in 0..50u64 {
            let mock = gen_candidate("some-user", &s, seed, 0);
            let len = mock.chars().count();
            assert!(
                (7..=12).contains(&len),
                "mock len {len} not in [7,12]: {mock}"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        /// 等长不变量 (全 category × 全形状): infer 出的 gen spec 生成的 mock
        /// 总字符数 == real 总字符数 — 结构化形状与 Plain 同守 wire 字节量无扰动.
        #[test]
        fn prop_category_shape_mock_equal_length(
            category in 0usize..9,
            body in "[a-zA-Z0-9+/=_-]{1,64}",
            name in "[a-z]{2,12}",
            phone in "[0-9]{1,16}",
            kind in 0usize..7,
            email_wl in any::<bool>(),
        ) {
            let cat = SecretCategory::ALL[category].0;
            // kind 定向构造七类形态: 0 PEM / 1 JWT / 2 公开前缀 / 3 普通串 /
            // 4 email / 5 phone / 6 username. 短样本 (name/phone 过短) 空间不足
            // 时退化 Plain — 等长断言仍成立 (gate 语义由
            // shape_infer_space_fallbacks_to_plain 专项钉住). email 域双路:
            // 白名单域 (复用) / 非白名单 corp 域 (infer_email 域交换 — fitting
            // 挑选白名单域, local_len = total - 1 - domain_len 等长算术路径,
            // 生成器覆盖度纪律 #0.3: 交换分支不能只有单发样本).
            let email_domain = if email_wl { "gmail.com" } else { "corp.example.io" };
            let real = match kind {
                0 => format!("-----BEGIN X-----\n{body}\n-----END X-----"),
                1 => format!("{body}.{body}.{body}"),
                2 => format!("sk-{body}"),
                4 => format!("{name}.{name}@{email_domain}"),
                5 => format!("+86 {phone}"),
                6 => name.clone(),
                _ => body.clone(),
            };
            // 跳过 validate_value 会拒绝的过短样本 (< 3 bytes) — infer 本身不校验,
            // 但保持与生产入口一致的前置 (validate_and_resolve 先 validate_value).
            if real.len() < 3 { return Ok(()); }
            let s = resolved(&real, cat);
            let mock = gen_candidate(&real, &s, 42, 0);
            prop_assert_eq!(mock.chars().count(), real.chars().count());
            // shape-aware C5 恒成立 (重试链兑现, 公开段豁免).
            let shape = s.gen_spec.unwrap().shape;
            prop_assert!(!c5_violated(&mock, &real, &shape, c5_threshold_len(&real)));
        }

        /// 守卫 RED-1 (shape-aware charset 合规, #356 子项5): 结构化形状
        /// (jwt / pem / public_prefixed / email / phone / username) 下 mock 的
        /// 字符域 = **随机段字符全部来自 gen_spec.charset** (用户显式配置面 —
        /// infer 的 charset 被覆盖) ∪ **结构段字符来自 shape 携带的固定结构**
        /// (jwt 点分隔 / PEM 边界行与换行 / 公开前缀 / email 的 '@'+domain /
        /// phone 的骨架 literal). 既有 `prop_mock_matches_gen_spec_charset` 经
        /// `valid_auto_gen_spec` 硬编码 shape: Plain (`resolved_auto_strategy` 的
        /// doc 注释声明有意收窄 —
        /// RED-5 公开段豁免与 charset 断言口径冲突), 非 Plain 形状的 charset
        /// 合规性此前零覆盖; 等长 + C5 已由 `prop_category_shape_mock_equal_length`
        /// 互补覆盖, 本 property 补 charset 半面.
        ///
        /// 构造: real 定向构造七类形状 (同上) → resolve (infer 携带 shape 结构与
        /// length_range, 保证分段单点一致) → **显式覆盖 charset** (模拟用户
        /// "选形状 + 自选字符集" 的真实配置面; email/username 强制并入名字池
        /// 必需字符, phone 固定 digits-only — 合法配置面, 见函数体) → gen_candidate.
        #[test]
        fn prop_shape_mock_charset_compliance(
            kind in 0usize..7,
            body in "[a-zA-Z0-9+/=_-]{8,64}",
            name in "[a-z]{7,12}",
            phone in "[0-9]{5,16}",
            digits in any::<bool>(),
            lower in any::<bool>(),
            upper in any::<bool>(),
            under in any::<bool>(),
            hyph in any::<bool>(),
            other in "[@#$%€]{0,3}",
            seed in any::<u64>(),
            counter in 0u32..4,
            email_wl in any::<bool>(),
        ) {
            let cat = match kind {
                0 => SecretCategory::PrivateKey,
                1 => SecretCategory::Token,
                2 => SecretCategory::ApiKey,
                4 => SecretCategory::Email,
                5 => SecretCategory::Phone,
                6 => SecretCategory::Username,
                _ => SecretCategory::Other,
            };
            // name ≥ 7 / phone ≥ 5 (总 digit ≥ 7) 保证 email/phone/username 三形态
            // 的 shape 推断稳定命中 (空间达标), 专测形状分支的 charset 合规.
            // email 域双路 (白名单复用 / corp 非白名单 → 域交换, 同
            // prop_category_shape_mock_equal_length 的覆盖度考量).
            let email_domain = if email_wl { "gmail.com" } else { "corp.example.io" };
            let real = match kind {
                0 => format!("-----BEGIN X-----\n{body}\n-----END X-----"),
                1 => format!("{body}.{body}.{body}"),
                2 => format!("sk-{body}"),
                4 => format!("{name}.{name}@{email_domain}"),
                5 => format!("+86 {phone}"),
                6 => name.clone(),
                _ => body.clone(),
            };
            let mut s = MockStrategy::default();
            s.resolve_against(&real, cat, "");
            let spec = s.gen_spec.as_mut().expect("Auto after resolve has gen spec");
            // 显式覆盖 charset (空 charset 防御: 全关 + other 空时回落 digits,
            // 同 valid_auto_gen_spec 的处理). 三新形状强制并入形状必需字符 —
            // 同 infer_default_for 的强制 (RED-1 前提: 名字池/digit pad ⊆ charset
            // 是生成器的合规前提, 此处模拟合法手动配置面); phone 固定 digits-only
            // (validate 强制纯 digits).
            let other_chars: Vec<char> = other.chars().collect();
            let force_other = |cs: &mut Charset, seps: &[char]| {
                for &c in seps {
                    if !cs.other.contains(&c) {
                        cs.other.push(c);
                    }
                }
            };
            spec.charset = match kind {
                4 => {
                    // email local: 名字池 (小写) + '.' sep + digit pad.
                    let mut cs = Charset {
                        lowercase: true,
                        digits: true,
                        ..Default::default()
                    };
                    force_other(&mut cs, EMAIL_LOCAL_SEPS);
                    cs
                }
                5 => Charset {
                    digits: true,
                    ..Default::default()
                },
                6 => {
                    // username: 名字池 + seps + digit pad.
                    let mut cs = Charset {
                        lowercase: true,
                        digits: true,
                        ..Default::default()
                    };
                    force_other(&mut cs, USERNAME_SEPS);
                    cs
                }
                _ => Charset {
                    digits: digits || !(lower || upper || under || hyph || !other_chars.is_empty()),
                    lowercase: lower,
                    uppercase: upper,
                    underscore: under,
                    hyphen: hyph,
                    other: other_chars,
                },
            };
            let pool: std::collections::HashSet<char> =
                spec.charset.enabled_chars().into_iter().collect();
            // 结构字符: flat_fixed_prefix (Plain=gen prefix / PublicPrefixed=公开前缀)
            // + shape 分隔符/边界行/公开段.
            let mut allowed: std::collections::HashSet<char> =
                spec.flat_fixed_prefix().chars().collect();
            match &spec.shape {
                SecretShape::Plain => {}
                SecretShape::PublicPrefixed { .. } => {}
                SecretShape::Jwt { .. } => {
                    allowed.insert('.');
                }
                SecretShape::Pem {
                    header_line,
                    footer_line,
                    ..
                } => {
                    allowed.extend(header_line.chars());
                    allowed.extend(footer_line.chars());
                    allowed.insert('\n');
                }
                SecretShape::Email { domain } => {
                    allowed.insert('@');
                    allowed.extend(domain.chars());
                }
                SecretShape::Phone { skeleton } => {
                    allowed.extend(skeleton.chars().filter(|&c| c != '#'));
                }
                SecretShape::Username => {}
            }
            allowed.extend(pool);
            let mock = gen_candidate(&real, &s, seed, counter);
            prop_assert!(
                mock.chars().all(|c| allowed.contains(&c)),
                "shape mock {mock:?} has chars outside charset ∪ structure (allowed: {allowed:?})"
            );
        }
    }

    /// 构造一个 Auto 策略 (测试 helper).
    fn auto_strategy(prefix: &str, charset: Charset, length: usize) -> MockStrategy {
        MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: prefix.into(),
                charset,
                length_range: (length, length),
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        }
    }

    #[test]
    fn gen_candidate_auto_basic_shape() {
        let s = auto_strategy(
            "",
            Charset {
                digits: true,
                ..Default::default()
            },
            10,
        );
        let mock = gen_candidate("real", &s, 42, 0);
        assert_eq!(mock.len(), 10);
        assert!(mock.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn gen_candidate_auto_respects_prefix() {
        let s = auto_strategy(
            "sk-",
            Charset {
                digits: true,
                ..Default::default()
            },
            10,
        );
        let mock = gen_candidate("real", &s, 42, 0);
        assert!(mock.starts_with("sk-"));
        assert_eq!(mock.len(), 10);
        // prefix 后的部分全是 digits.
        assert!(mock["sk-".len()..].chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn gen_candidate_auto_respects_charset() {
        let s = auto_strategy(
            "",
            Charset {
                lowercase: true,
                ..Default::default()
            },
            20,
        );
        let mock = gen_candidate("real", &s, 1, 0);
        assert_eq!(mock.len(), 20);
        assert!(mock.chars().all(|c| c.is_ascii_lowercase()));
    }

    #[test]
    fn gen_candidate_auto_respects_other_chars() {
        let s = auto_strategy(
            "",
            Charset {
                other: vec!['!', '@', '#'],
                ..Default::default()
            },
            15,
        );
        let mock = gen_candidate("real", &s, 7, 0);
        assert_eq!(mock.len(), 15);
        assert!(mock.chars().all(|c| "!@#".contains(c)));
    }

    #[test]
    fn gen_candidate_auto_length_range_min() {
        // length_range = (5, 10): 不同 seed 可能产生 5-10 长度.
        let s = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec: Some(GenSpec {
                prefix: "".into(),
                charset: Charset {
                    digits: true,
                    ..Default::default()
                },
                length_range: (5, 10),
                shape: SecretShape::Plain,
            }),
            gen_inferred: false,
        };
        for seed in 0..100u64 {
            let mock = gen_candidate("real", &s, seed, 0);
            assert!(
                mock.len() >= 5 && mock.len() <= 10,
                "len {} not in [5,10] for seed {seed}: {mock}",
                mock.len()
            );
        }
    }

    #[test]
    fn gen_candidate_auto_fixed_length_when_min_eq_max() {
        let s = auto_strategy(
            "",
            Charset {
                digits: true,
                ..Default::default()
            },
            8,
        );
        for seed in 0..50u64 {
            for counter in 0..5u32 {
                let mock = gen_candidate("real", &s, seed, counter);
                assert_eq!(mock.len(), 8, "fixed length violated");
            }
        }
    }

    // ─── gen_candidate (确定性) ────────────────────────────────────────────

    #[test]
    fn gen_candidate_is_deterministic() {
        // 同一 (real, strategy, seed, counter) → 同一 mock.
        let s = auto_strategy(
            "",
            Charset {
                digits: true,
                lowercase: true,
                ..Default::default()
            },
            12,
        );
        let real = "sk-test";
        let seed = deterministic_seed(real, &s);
        let m1 = gen_candidate(real, &s, seed, 0);
        let m2 = gen_candidate(real, &s, seed, 0);
        assert_eq!(m1, m2, "must be deterministic for same input");
    }

    #[test]
    fn gen_candidate_candidate_sequence_stable() {
        // counter=0,1,2,... 产生稳定的候选序列.
        // 相同 strategy 多次调用, 序列相同 (这是"候选序列稳定"的核心, C3 的根基).
        let s = auto_strategy(
            "",
            Charset {
                digits: true,
                ..Default::default()
            },
            8,
        );
        let real = "my-secret";
        let seed = deterministic_seed(real, &s);

        let seq1: Vec<String> = (0..5).map(|c| gen_candidate(real, &s, seed, c)).collect();
        let seq2: Vec<String> = (0..5).map(|c| gen_candidate(real, &s, seed, c)).collect();
        assert_eq!(seq1, seq2, "candidate sequence must be stable");
    }

    #[test]
    fn gen_candidate_different_counter_usually_different() {
        // counter 0,1,2,... 通常产生不同候选 (否则 probing 无意义).
        let s = auto_strategy(
            "",
            Charset {
                digits: true,
                lowercase: true,
                uppercase: true,
                ..Default::default()
            },
            10,
        );
        let seed = 12345u64;
        let candidates: Vec<String> = (0..10)
            .map(|c| gen_candidate("real", &s, seed, c))
            .collect();
        let unique: std::collections::HashSet<_> = candidates.iter().collect();
        // 10 个候选中至少有 8 个不同 (允许少量碰撞, 但不应大量重复).
        assert!(
            unique.len() >= 8,
            "probing sequence too colliding: {} unique out of 10",
            unique.len()
        );
    }

    // ─── gen_candidate (Auto): C5 不含 real ≥k(L) 字符子串 (property-based) ──────
    //
    // 直接对 gen_candidate 做 property-based 覆盖: 现有测试只覆盖 validate_against_real
    // 的 prefix 校验, 或经 redact.rs 的 predict_mock 间接覆盖; 这里直接锁死 Auto 模式
    // body 生成的 C5 行为. 输入 real ∈ [A-Za-z0-9]{4,64} 覆盖短/长 secret.
    //
    // C5 契约、阈值公式与内部重试链的设计论据见模块头部 "C5" 段落 (SSOT).
    // 极低基数 real (如仅 2 个不同字符) 是已知 C5 边界, 不在输入域内
    // (历史 regression: proptest-regressions/redact.txt).

    /// RED-1 / RED-5 property 测试的 GenSpec 生成器: 随机 prefix / charset 类开关组合 /
    /// `other` 自定义字符 (含多字节 €, 覆盖非 ASCII 维度 — 生成器覆盖度本身是
    /// 契约要求, contracts.md §0.3) / length_range, 保证 `validate()` 通过
    /// (charset 非空, prefix_len ≤ min ≤ max, min > 0; prop_map 尾部
    /// debug_assert 机械守护). 全类开关关闭且 other 为空时回落 digits=true
    /// (避免空 charset, 免 prop_filter 拒绝采样开销).
    fn valid_auto_gen_spec() -> impl Strategy<Value = GenSpec> {
        (
            "[a-zA-Z0-9_]{0,6}",
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            "[@#$%€]{0,3}",
            0usize..24,
            0usize..24,
        )
            .prop_map(
                |(prefix, digits, lower, upper, under, hyph, other, min_pad, span)| {
                    let other: Vec<char> = other.chars().collect();
                    let charset = Charset {
                        digits: digits || !(lower || upper || under || hyph || !other.is_empty()),
                        lowercase: lower,
                        uppercase: upper,
                        underscore: under,
                        hyphen: hyph,
                        other,
                    };
                    let prefix_len = prefix.chars().count();
                    let min = prefix_len + 1 + min_pad; // ≥ prefix_len + 1 > 0
                    let max = min + span;
                    let gen_spec = GenSpec {
                        prefix,
                        charset,
                        length_range: (min, max),
                        shape: SecretShape::Plain,
                    };
                    debug_assert!(gen_spec.validate().is_ok());
                    gen_spec
                },
            )
    }

    /// resolve 后 Auto 策略的 gen spec 提取 (三条 RED-1/5 property 共用).
    /// resolve_against 保证 Auto 模式必有 gen spec (None → infer).
    fn resolved_gen(strategy: &MockStrategy) -> &GenSpec {
        strategy
            .gen_spec
            .as_ref()
            .expect("Auto after resolve_against always has gen spec")
    }

    /// RED-1/5 property 共用的前置: Auto 策略构造 + resolve (gen_spec None → infer,
    /// prefix 注入等语义由 resolve_against 统一处理).
    ///
    /// category 固定 Other (域收窄 Plain): default ApiKey 会让白名单前缀 real
    /// (AKIA/AIza 开头) 推断 PublicPrefixed, 与无豁免的 `assert_no_c5_substring`
    /// 口径冲突 (RED-5 公开段豁免语义) — 豁免路径由 shape 专项测试覆盖.
    fn resolved_auto_strategy(
        gen_spec: Option<GenSpec>,
        real: &str,
        global_prefix: &str,
    ) -> MockStrategy {
        let mut strategy = MockStrategy {
            initial: InitialValue::Auto,
            gen_spec,
            gen_inferred: false,
        };
        strategy.resolve_against(real, SecretCategory::Other, global_prefix);
        strategy
    }

    proptest! {
        /// 守卫 RED-5: gen_candidate (Auto) body 不含 real ≥k(L) 字符子串 (contracts.md §2).
        #[test]
        fn prop_c5_gen_candidate_auto_body_no_real_substring(
            real in "[A-Za-z0-9]{4,64}",
            seed in any::<u64>(),
        ) {
            // category = Other: 域收窄 Plain (resolve_against 的 PublicPrefixed
            // 豁免与无豁免断言口径冲突, 见 resolved_auto_strategy 注释).
            let mut strategy = MockStrategy::default();
            strategy.resolve_against(&real, SecretCategory::Other, "");
            let mock = gen_candidate(&real, &strategy, seed, 0);
            assert_no_c5_substring(&mock, &real);
        }

        /// 守卫 RED-5: probing 路径 (counter>0 候选) 同样不含 real ≥k(L) 字符子串.
        /// 同 C5 约束, counter>0 候选 (首项与 IR 冲突时的后备)
        /// 同样不应含 real 的 ≥k(L) 字符子串. 这条路径在生产 redact_ir 中由 gen_mock_for_ir
        /// 触发, 本测试直接对 gen_candidate 的多个 counter 取值覆盖.
        #[test]
        fn prop_c5_gen_candidate_probing_no_real_substring(
            real in "[A-Za-z0-9]{4,64}",
            seed in any::<u64>(),
        ) {
            // category = Other: 域收窄 Plain (同上).
            let mut strategy = MockStrategy::default();
            strategy.resolve_against(&real, SecretCategory::Other, "");
            for counter in 0u32..8 {
                let mock = gen_candidate(&real, &strategy, seed, counter);
                assert_no_c5_substring(&mock, &real);
            }
        }

        /// 守卫 RED-1: mock 字符全部来自 gen_spec.charset ∪ gen_spec.prefix
        /// (contracts.md §2). gen_spec 双来源覆盖: 显式配置 (Some) 与
        /// resolve_against infer (None → infer_default_for), 两条路径的产出
        /// 都受本性质约束.
        #[test]
        fn prop_mock_matches_gen_spec_charset(
            real in "[A-Za-z0-9]{4,32}",
            gen_spec in proptest::option::of(valid_auto_gen_spec()),
            global_prefix in "(sgm_|mock-)?",
            seed in any::<u64>(),
            counter in 0u32..4,
        ) {
            let strategy = resolved_auto_strategy(gen_spec, &real, &global_prefix);
            let mock = gen_candidate(&real, &strategy, seed, counter);
            let resolved = resolved_gen(&strategy);
            let allowed: std::collections::HashSet<char> = resolved
                .charset
                .enabled_chars()
                .into_iter()
                .chain(resolved.prefix.chars())
                .collect();
            prop_assert!(
                mock.chars().all(|c| allowed.contains(&c)),
                "mock {mock:?} has chars outside charset ∪ prefix (allowed: {allowed:?})"
            );
        }

        /// 守卫 RED-1: mock 总长 (char count) ∈ gen_spec.length_range (contracts.md §2).
        /// 长度语义: length_range 是**含 prefix 的总长** (GenSpec 文档 "char count"),
        /// body 长度区间 = length_range 减 prefix 字符数 (`body_length_range`),
        /// 实现见 `gen_one_auto_body` (prefix 固定 + body 随机).
        #[test]
        fn prop_mock_length_in_range(
            real in "[A-Za-z0-9]{4,32}",
            gen_spec in proptest::option::of(valid_auto_gen_spec()),
            global_prefix in "(sgm_|mock-)?",
            seed in any::<u64>(),
            counter in 0u32..4,
        ) {
            let strategy = resolved_auto_strategy(gen_spec, &real, &global_prefix);
            let mock = gen_candidate(&real, &strategy, seed, counter);
            let (min, max) = resolved_gen(&strategy).length_range;
            let len = mock.chars().count();
            prop_assert!(
                len >= min && len <= max,
                "mock char len {len} not in length_range [{min},{max}]: {mock:?}"
            );
        }

        /// 守卫 RED-5: Auto 模式确定性 — 同 (real, strategy, seed, counter) 两次调用
        /// gen_candidate 结果相等. 内部重试链 (C5_INTERNAL_RETRIES) 是纯函数
        /// (retry 经 hash 进候选, 无随机源 / 无全局状态), 使 C5 实质等价于确定性
        /// 契约 (contracts.md §2). 两次调用之间穿插不同 seed 的干扰调用, 排除
        /// 隐藏可变状态.
        ///
        /// 注: first == second 对恒空输出也平凡成立 — 非平凡性由姊妹 property
        /// `prop_mock_non_empty` / `_matches_gen_spec_charset` / `_length_in_range`
        /// 互补钉住, 勿单独删除姊妹测试.
        #[test]
        fn prop_c5_auto_mode_deterministic(
            real in "[A-Za-z0-9]{4,32}",
            gen_spec in proptest::option::of(valid_auto_gen_spec()),
            global_prefix in "(sgm_|mock-)?",
            seed in any::<u64>(),
            counter in 0u32..4,
        ) {
            let strategy = resolved_auto_strategy(gen_spec, &real, &global_prefix);
            let first = gen_candidate(&real, &strategy, seed, counter);
            // 干扰调用: 不同 seed 的候选穿插其间, 若存在隐藏全局状态会污染第二次结果.
            let _noise = gen_candidate(&real, &strategy, seed ^ 0xdead_beef, counter);
            let second = gen_candidate(&real, &strategy, seed, counter);
            prop_assert_eq!(first, second);
        }
    }

    // ─── gen_candidate (Fixed 模式) ──────────────────────────────────────

    #[test]
    fn gen_candidate_fixed_counter_zero_returns_value() {
        let s = MockStrategy {
            initial: InitialValue::Fixed {
                value: "my-mock-value".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        assert_eq!(gen_candidate("real", &s, 42, 0), "my-mock-value");
    }

    #[test]
    fn gen_candidate_fixed_counter_positive_adds_suffix() {
        let s = MockStrategy {
            initial: InitialValue::Fixed {
                value: "my-mock".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        assert_eq!(gen_candidate("real", &s, 42, 1), "my-mock_1");
        assert_eq!(gen_candidate("real", &s, 42, 2), "my-mock_2");
        assert_eq!(gen_candidate("real", &s, 42, 99), "my-mock_99");
    }

    #[test]
    fn gen_candidate_fixed_ignores_seed() {
        // Fixed 模式的候选与 seed 无关 (counter=0 时总是 value 本身).
        let s = MockStrategy {
            initial: InitialValue::Fixed {
                value: "fixed-val".into(),
            },
            gen_spec: None,
            gen_inferred: false,
        };
        assert_eq!(gen_candidate("real", &s, 0, 0), "fixed-val");
        assert_eq!(gen_candidate("real", &s, 99999, 0), "fixed-val");
    }

    // ─── 端到端: 候选序列 + probing 模拟 ──────────────────────────────────

    #[test]
    fn probing_finds_non_conflicting_candidate() {
        // 模拟 redact 的 probing: 构造一个"首项候选已在上下文中"的场景,
        // 验证 counter 递增能找到不冲突的候选.
        let s = auto_strategy(
            "",
            Charset {
                digits: true,
                ..Default::default()
            },
            8,
        );
        let real = "real-secret";
        let seed = deterministic_seed(real, &s);
        let first = gen_candidate(real, &s, seed, 0);

        // 模拟 IR 已含首项候选 → 需 probing.
        let mut allocated: std::collections::HashSet<String> = std::collections::HashSet::new();
        allocated.insert(first.clone());

        let mut found = None;
        for counter in 0..100 {
            let candidate = gen_candidate(real, &s, seed, counter);
            if !allocated.contains(&candidate) {
                found = Some(candidate);
                break;
            }
        }
        let found = found.expect("probing should find a candidate within 100 tries");
        assert!(!allocated.contains(&found));
        assert_ne!(found, first);
    }

    #[test]
    fn infer_and_generate_roundtrip() {
        // 从 real infer 策略 → resolve → gen_candidate 生成的 mock 长度 == real 长度.
        let real = "sk-Abc123_XY!";
        let mut s = MockStrategy::default();
        s.resolve_against(real, SecretCategory::default(), "");
        let seed = deterministic_seed(real, &s);
        let mock = gen_candidate(real, &s, seed, 0);
        assert_eq!(mock.chars().count(), real.chars().count());
        // mock 的字符集应与 real 的字符集一致 (来自 infer).
        let mock_cs = Charset::infer_from(&mock);
        // mock 用到的每个字符类都应在 real 的字符集中出现.
        if mock_cs.digits {
            assert!(s.gen_spec.as_ref().unwrap().charset.digits);
        }
        if mock_cs.uppercase {
            assert!(s.gen_spec.as_ref().unwrap().charset.uppercase);
        }
    }
}
