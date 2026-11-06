//! spec 域: Charset + GenSpec — 推断默认 gen spec (infer_default_for, 含 Auto
//! widen 兜底) / 合法性校验 (validate) / 候选空间计算 (candidate_space) 与
//! 配置期弱配置 lint 载体 (CandidateSpaceLint).
//! 两维度 mock 策略 / C3 确定性 / C5 阈值与豁免的设计论据 SSOT 见 `crate::mock`
//! 模块头部文档 (mod.rs), 此处不重复.

use serde::{Deserialize, Serialize};

use super::shape::{
    EMAIL_DOMAINS, EMAIL_LOCAL_SEPS, PUBLIC_KEY_PREFIXES, SecretCategory, SecretShape,
    USERNAME_SEPS, infer_shape, name_like_space, pem_boundary_label,
};

// ─── Charset ───────────────────────────────────────────────────────────────

/// 6 类正交字符集开关 + 自定义字符 (`other`).
///
/// `other` 收集 real secret 中出现但不属于 5 类标准字符的字符 (infer 时自动填充),
/// 让 infer 结果能完整覆盖 real 的字符使用情况. 用户也可手动添加任意字符.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct Charset {
    /// `0-9` (10 chars).
    #[serde(default)]
    pub digits: bool,
    /// `a-z` (26 chars).
    #[serde(default)]
    pub lowercase: bool,
    /// `A-Z` (26 chars).
    #[serde(default)]
    pub uppercase: bool,
    /// `_` (1 char).
    #[serde(default)]
    pub underscore: bool,
    /// `-` (1 char).
    #[serde(default)]
    pub hyphen: bool,
    /// real 中出现但不属于以上 5 类的字符 (去重). 用户可手动补充.
    #[serde(default)]
    pub other: Vec<char>,
}

impl Charset {
    /// 从 real secret 推断字符集: 每类开关在 real 中出现对应字符时自动开启;
    /// 不属于任何标准类的字符去重收集到 `other`.
    pub fn infer_from(real: &str) -> Self {
        let mut cs = Self::default();
        for c in real.chars() {
            if c.is_ascii_digit() {
                cs.digits = true;
            } else if c.is_ascii_lowercase() {
                cs.lowercase = true;
            } else if c.is_ascii_uppercase() {
                cs.uppercase = true;
            } else if c == '_' {
                cs.underscore = true;
            } else if c == '-' {
                cs.hyphen = true;
            } else if !cs.other.contains(&c) {
                cs.other.push(c);
            }
        }
        cs
    }

    /// 展开为有序字符列表 (去重). 生成器从此列表中按 hash 选字符.
    /// 顺序固定: digits → lowercase → uppercase → `_` → `-` → other.
    pub fn enabled_chars(&self) -> Vec<char> {
        let mut out = Vec::new();
        if self.digits {
            out.extend('0'..='9');
        }
        if self.lowercase {
            out.extend('a'..='z');
        }
        if self.uppercase {
            out.extend('A'..='Z');
        }
        if self.underscore {
            out.push('_');
        }
        if self.hyphen {
            out.push('-');
        }
        for &c in &self.other {
            if !out.contains(&c) {
                out.push(c);
            }
        }
        out
    }

    /// 字符集是否为空 (无法生成 mock).
    pub fn is_empty(&self) -> bool {
        !self.digits
            && !self.lowercase
            && !self.uppercase
            && !self.underscore
            && !self.hyphen
            && self.other.is_empty()
    }
}

/// sep 覆盖判定 (charset 校验侧, validate 用): '_'/'-' 有专用 flag 变体
/// (任一即算覆盖), 其余字符只认 `other` 显式成员.
fn sep_covered(cs: &Charset, c: char) -> bool {
    match c {
        '_' => cs.underscore || cs.other.contains(&c),
        '-' => cs.hyphen || cs.other.contains(&c),
        _ => cs.other.contains(&c),
    }
}

/// 强制 charset 覆盖 name-like 产出面 (infer 侧): lowercase + digits + seps
/// 归一进 other (只增不减). 与 [`sep_covered`] 是同一知识的两面 — seps 清单
/// 恒引用 [`EMAIL_LOCAL_SEPS`]/[`USERNAME_SEPS`] 常量 (生成器/空间计算同源),
/// 防手抄清单漂移导致 RED-1 静默破约.
fn force_name_face(cs: &mut Charset, seps: &[char]) {
    cs.lowercase = true;
    cs.digits = true;
    for &c in seps {
        if !cs.other.contains(&c) {
            cs.other.push(c);
        }
    }
}

// ─── GenSpec ───────────────────────────────────────────────────────────────

/// 生成策略: 固定前缀 + 字符集 + 长度范围 + 结构形状.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct GenSpec {
    /// 固定前缀. 默认空串 (不固定任何前缀, 全部随机).
    ///
    /// **仅 [`SecretShape::Plain`] 使用** (等价地, PublicPrefixed 的前缀在
    /// `shape.public_prefix`); 其他形状要求本字段为空 (validate 强制) — 结构
    /// 分段与公开前缀统一由 shape 携带, 避免双通道歧义.
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub charset: Charset,
    /// 闭区间 `[min, max]` (char count, 非 byte count) — **mock 总长** (含结构
    /// 分隔符与公开段). infer 出的形状恒为单点区间 (等长不变量).
    /// `(0, 0)` = 未配置 (由 [`crate::mock::MockStrategy::resolve_against`] 在拿到 real 后 infer).
    #[serde(default)]
    pub length_range: (usize, usize),
    /// 结构形状 (category-aware 推断, 见 [`SecretShape`]). 默认 Plain (兼容旧配置).
    #[serde(default)]
    pub shape: SecretShape,
}

impl GenSpec {
    /// 从 real secret 推断默认 gen spec:
    /// `prefix=global_prefix`, `charset=infer_from(real)` (**+ widen 兜底**),
    /// `length_range=(global_prefix.chars + n, ...)` (mock 总长 = global_prefix + real 等长 body).
    ///
    /// `global_prefix` 来自 `[redact] global_mock_prefix` 配置 (默认空串).
    /// 让 Auto 模式生成的 mock 带可配置的统一前缀, 便于在日志 / WebUI 中视觉辨识.
    /// 非空时恒推断 Plain (辨识度 > 仿真度, 见模块头部 "global_prefix 裁决").
    ///
    /// # category-aware shape (2026-10)
    ///
    /// `category` 参与 `infer_shape` 判定: PrivateKey + PEM / Email 形状自证 /
    /// Token + JWT / ApiKey + 公开前缀 / Phone 骨架 / Username 名字池 → 结构化
    /// shape (等长不变量保持, 仿真度提升); 其余 Plain. charset 推断源是 real 的
    /// **随机部分** (Jwt 去点 / Pem 取 body 行 / PublicPrefixed 去公开前缀 /
    /// Email 取 local 段 / Phone 取 digit 位 / Username 取全串), 结构分隔符不入
    /// pool; Email/Username 额外**强制** charset ⊇ 名字池 + 分隔符 + digits
    /// (名字池生成不从 charset 采样, RED-1 前提), Phone 强制 digits-only 且跳过
    /// widen (骨架仿真的字符域约束, 见函数体注释).
    ///
    /// # Auto widen 兜底 (2026-09, 生成器扩宽发现的老缺陷)
    ///
    /// 退化 real (全同字符, 如 `""""`) 推断出单字符 charset → 等长候选空间 = 1,
    /// 唯一候选 == real 本身 → probing 必拒 → 耗尽 (fail_closed 下 503).
    /// Auto 的产品语义是**开箱即用**, 不应要求用户懂 charset 配置, 故推断后
    /// 候选空间 < [`MIN_CANDIDATE_SPACE_WARN`] 时逐级并入标准类
    /// (lowercase → digits → uppercase), 直到达标或全部并入.
    /// - 与 lint 阈值对齐 ⇒ Auto 模式永不落入弱配置区 (lint 只对手动配置有意义);
    /// - widen 是 (real, category, prefix) 的纯函数 ⇒ C3 确定性保持;
    /// - 空间充足的 secret 不触发 ⇒ 已生成的 mock 不变, 前缀缓存兼容;
    /// - 并入只增不减 (charset ⊇ real 字符) ⇒ 仿真度单调不降;
    /// - 极短 real (n ≤ 3: 全开标准类后 65³ ≈ 27 万仍 < 2^20) 兜到"最大可达"即停 —
    ///   等长约束下空间上限 = charset_size^n, 属物理边界 (n ≥ 4 恒可达标: 62⁴ ≈ 1480 万),
    ///   该形态由配置期 redact 短值 gate 拒绝 (#383 方案 D: validate_and_resolve 对
    ///   redact + n<4 直接 Err 引导换策略), 运行时残余由 fail_closed 兜底.
    pub fn infer_default_for(real: &str, category: SecretCategory, global_prefix: &str) -> Self {
        let n = real.chars().count();
        let shape = infer_shape(real, category, global_prefix);
        // charset 推断源: real 的随机部分 (结构分隔符/公开段不入 pool, 生成器按
        // shape 重新放置结构). Plain 的随机部分就是 real 本身 (历史行为).
        // random_source 同时是 widen 基数 random_n 的来源 — 随机字符数, 与
        // candidate_space / body_length_range 的口径一致 (结构段不计入空间).
        // 已知偏差: Email 域交换 (非白名单域换白名单域) 时 random_n = real local
        // 长度, 与 shape 的 local_len 可不同 (见下方 Email arm) — widen 是
        // charset^random_n 的保守近似, 对 Email/Username 无实质作用 (name-like
        // 生成不从 pool 采样, candidate_space 由 name_like_space 覆写), 强制项
        // 只增不减, 最坏情况是多开 uppercase (装饰性, 不破坏 RED-1/C3).
        let (random_source, prefix) = match &shape {
            SecretShape::Plain => (real.to_string(), global_prefix.to_string()),
            SecretShape::PublicPrefixed { public_prefix } => (
                real.chars()
                    .skip(public_prefix.chars().count())
                    .collect::<String>(),
                String::new(),
            ),
            SecretShape::Jwt { .. } => (real.replace('.', ""), String::new()),
            SecretShape::Pem { .. } => {
                // body 行 concat (去边界行与换行)
                let lines: Vec<&str> = real.split('\n').collect();
                (lines[1..lines.len() - 1].concat(), String::new())
            }
            // Email: local 段 (real 的 '@' 前 — 形状自证 parse_email 已过).
            // 注: local_len (body 长度) 由 shape 的 domain 与 total 决定, 与 real
            // local 长度可不同 (非白名单域换白名单域时), random_source 只喂 charset.
            SecretShape::Email { .. } => (
                real.split_once('@')
                    .map(|(l, _)| l)
                    .unwrap_or("")
                    .to_string(),
                String::new(),
            ),
            // Phone: digit 字符集 (skeleton 展开的 digits = real 的 digit 位).
            SecretShape::Phone { .. } => (
                real.chars()
                    .filter(|c| c.is_ascii_digit())
                    .collect::<String>(),
                String::new(),
            ),
            // Username: real 全串 (随机部分就是整个 body).
            SecretShape::Username => (real.to_string(), String::new()),
        };
        let random_n = random_source.chars().count();
        let prefix_len = prefix.chars().count();
        let mut charset = Charset::infer_from(&random_source);
        // 形状强制字符面 (RED-1): Email/Username 的随机段由名字池常量表 + digit
        // pad 生成 (**不从 charset 采样**), charset 必须 ⊇ 名字池字符 (全小写) +
        // 分隔符 + digits — infer 路径在此强制. Phone 强制 digits-only 且跳过
        // widen (下方): mock 的随机位恒 digit (骨架仿真), 并入字母破坏 digit-only
        // 仿真; widen 的空间兜底对 Phone 无意义 (10^n 是 digit-only 的物理空间,
        // 推断 gate 已保证 digit ≥ 7 → 10^7 > 2^20).
        let mut skip_widen = false;
        match &shape {
            SecretShape::Email { .. } => force_name_face(&mut charset, EMAIL_LOCAL_SEPS),
            SecretShape::Username => force_name_face(&mut charset, USERNAME_SEPS),
            SecretShape::Phone { .. } => {
                charset = Charset {
                    digits: true,
                    ..Default::default()
                };
                skip_widen = true;
            }
            _ => {}
        }
        // body 候选空间 = charset_size^random_n (等长, 与 candidate_space 的单区间项一致).
        // saturating_pow: 空间封顶 u64::MAX, 溢出不 panic.
        // 注: `random_n as u32` 对 >u32::MAX (≈4.3e9 chars, 需 ≥4GB secret) 截断 — 物理不可达.
        let space_short = |cs: &Charset| {
            (cs.enabled_chars().len() as u64).saturating_pow(random_n as u32)
                < MIN_CANDIDATE_SPACE_WARN
        };
        // 逐级并入: lowercase 可能已被 infer 开启 (如全小写 real) — 第一步 no-op,
        // 由 recheck 驱动向 digits 推进, 自校正无需特判. 强制项 (上方) 只增不减,
        // widen 不会被关掉.
        if !skip_widen {
            if space_short(&charset) {
                charset.lowercase = true;
            }
            if space_short(&charset) {
                charset.digits = true;
            }
            if space_short(&charset) {
                charset.uppercase = true;
            }
        }
        Self {
            prefix,
            charset,
            length_range: (prefix_len + n, prefix_len + n),
            shape,
        }
    }

    /// 校验合法性 (Auto 模式且 gen 已配置时调用).
    pub fn validate(&self) -> Result<(), String> {
        let (min, max) = self.length_range;
        if min == 0 || max == 0 {
            return Err("length_range must be > 0".into());
        }
        if min > max {
            return Err(format!("length_range min({min}) > max({max})"));
        }
        let prefix_len = self.prefix.chars().count();
        if prefix_len > min {
            return Err(format!(
                "prefix length ({prefix_len}) > length_range min ({min}); body would be negative"
            ));
        }
        if self.charset.is_empty() {
            return Err("charset is empty (enable at least one character class)".into());
        }
        // shape 一致性: 结构形状 (非 Plain) 下 prefix 字段必须为空 (结构分段与公开
        // 前缀统一由 shape 携带, 拒绝双通道歧义配置), 且 length_range 必须与 shape
        // 的分段结构严格一致 (等长不变量的手动配置形态).
        //
        // 豁免前提的结构保证 (C5): c5_violated 豁免的固定段 (public_prefix /
        // PEM 边界行 / Email domain) 在此强制其"信息量为零的公开格式"属性 —
        // public_prefix 必须 ∈ PUBLIC_KEY_PREFIXES 白名单, header/footer 必须匹配
        // 标准 PEM 标签形态, domain 必须 ∈ EMAIL_DOMAINS 白名单.
        // 推断路径天然满足 (find_public_prefix 白名单产出 / parse_pem 的 label
        // 收紧), 手动配置经此拦截 — 杜绝"自定义固定段携带真值内容并整段豁免
        // C5 检查"的绕过面.
        if !matches!(self.shape, SecretShape::Plain) && !self.prefix.is_empty() {
            return Err(
                "gen.prefix must be empty when shape != plain (structure is carried by \
                 shape; for a plain prefix+body form use shape = plain)"
                    .into(),
            );
        }
        match &self.shape {
            SecretShape::Plain => {}
            SecretShape::PublicPrefixed { public_prefix } => {
                let pp_len = public_prefix.chars().count();
                if public_prefix.is_empty() || pp_len >= min {
                    return Err(format!(
                        "shape.public_prefixed prefix length ({pp_len}) must be in 1..min({min})"
                    ));
                }
                if !PUBLIC_KEY_PREFIXES.contains(&public_prefix.as_str()) {
                    return Err(format!(
                        "shape.public_prefixed prefix must be a member of the public key prefix \
                         whitelist (C5 exemption applies only to well-known format prefixes), got \
                         {pp_len} chars"
                    ));
                }
            }
            SecretShape::Jwt { seg_lens } => {
                if seg_lens.len() != 3 || seg_lens.contains(&0) {
                    return Err("shape.jwt requires exactly 3 non-empty segments".into());
                }
                // saturating 求和: 对抗性手动值 (WebUI upsert 可达的巨大分段) 不
                // panic (debug) / 不回绕 (release).
                let total: usize = seg_lens
                    .iter()
                    .fold(0usize, |a, &b| a.saturating_add(b))
                    .saturating_add(seg_lens.len())
                    .saturating_sub(1);
                if (min, max) != (total, total) {
                    return Err(format!(
                        "shape.jwt segments sum to {total} chars (incl. dots); length_range must \
                         be the single point ({total}, {total})"
                    ));
                }
            }
            SecretShape::Pem {
                header_line,
                footer_line,
                body_line_lens,
            } => {
                if header_line.is_empty() || footer_line.is_empty() {
                    return Err("shape.pem header/footer lines must be non-empty".into());
                }
                match (
                    pem_boundary_label(header_line, "BEGIN"),
                    pem_boundary_label(footer_line, "END"),
                ) {
                    (Some(h), Some(f)) if h == f => {}
                    _ => {
                        return Err(
                            "shape.pem header/footer must match the standard PEM label form \
                             (-----BEGIN/END [A-Z0-9 ]{1,64}-----, labels equal): C5 exemption \
                             applies only to well-known format boundaries"
                                .into(),
                        );
                    }
                }
                if body_line_lens.is_empty() || body_line_lens.contains(&0) {
                    return Err("shape.pem requires at least one non-empty body line".into());
                }
                let total: usize = header_line
                    .chars()
                    .count()
                    .saturating_add(footer_line.chars().count())
                    .saturating_add(1) // header 后换行
                    .saturating_add(
                        body_line_lens
                            .iter()
                            .fold(0usize, |a, &b| a.saturating_add(b)),
                    )
                    .saturating_add(body_line_lens.len()); // 每行后换行
                if (min, max) != (total, total) {
                    return Err(format!(
                        "shape.pem structure sums to {total} chars; length_range must be the \
                         single point ({total}, {total})"
                    ));
                }
            }
            SecretShape::Email { domain } => {
                // C5 豁免前提的结构保证: domain 必须是公开邮箱域白名单成员
                // (私有域携带部署特例内容, 整段豁免 C5 会绕过 RED-5 — 推断路径
                // 天然满足 (EMAIL_DOMAINS 产出), 手动配置经此拦截).
                let domain_len = domain.chars().count();
                if !EMAIL_DOMAINS.contains(&domain.as_str()) {
                    return Err(
                        "shape.email domain must be a member of the public email domain \
                         whitelist (C5 exemption applies only to well-known public domains)"
                            .into(),
                    );
                }
                // 结构总长 = local_len + 1 ('@') + domain_len, local_len ≥ 1 →
                // min ≥ domain_len + 2 (local_len 由 length_range 反推, 单点一致).
                if min < domain_len + 2 {
                    return Err(format!(
                        "shape.email requires a non-empty local part: length_range min({min}) \
                         must be ≥ domain length ({domain_len}) + 2 (local + '@')"
                    ));
                }
                if min != max {
                    return Err(format!(
                        "shape.email structure requires a single-point length_range, got \
                         ({min}, {max}); local length = min - {domain_len} - 1"
                    ));
                }
                // RED-1 charset 合规的结构保证 (镜像 infer 路径的强制, phone
                // digits-only 同型): Email 的 local 段由名字池 (小写) +
                // EMAIL_LOCAL_SEPS + digit pad 生成 — 不从 charset 采样, charset
                // 必须覆盖产出面, 手动配置经此拦截 (否则 mock 字符越出声明 charset).
                if !(self.charset.lowercase
                    && self.charset.digits
                    && EMAIL_LOCAL_SEPS
                        .iter()
                        .all(|&c| sep_covered(&self.charset, c)))
                {
                    return Err("shape.email charset must cover the name-like output face: \
                         lowercase + digits + '.' separator in other (mock chars ⊆ \
                         charset, RED-1)"
                        .into());
                }
            }
            SecretShape::Phone { skeleton } => {
                let skeleton_len = skeleton.chars().count();
                if skeleton.is_empty() {
                    return Err("shape.phone skeleton must be non-empty".into());
                }
                if !skeleton
                    .chars()
                    .all(|c| matches!(c, '#' | '+' | ' ' | '-' | '(' | ')' | '.'))
                {
                    return Err(
                        "shape.phone skeleton chars must be a subset of {'#', '+', ' ', '-', \
                         '(', ')', '.'} (digit placeholder + phone separators)"
                            .into(),
                    );
                }
                if !skeleton.contains('#') {
                    return Err(
                        "shape.phone skeleton requires at least one '#' digit placeholder".into(),
                    );
                }
                // charset 必须纯 digits: 随机位从 charset pool 取 (骨架仿真),
                // 并入字母会破坏 digit-only 形态 (与 infer 路径的强制一致).
                if !(self.charset.digits
                    && !self.charset.lowercase
                    && !self.charset.uppercase
                    && !self.charset.underscore
                    && !self.charset.hyphen
                    && self.charset.other.is_empty())
                {
                    return Err(
                        "shape.phone charset must be digits-only (random digits come from \
                         charset; letters would break the digit skeleton simulation)"
                            .into(),
                    );
                }
                if (min, max) != (skeleton_len, skeleton_len) {
                    return Err(format!(
                        "shape.phone skeleton sums to {skeleton_len} chars; length_range must \
                         be the single point ({skeleton_len}, {skeleton_len})"
                    ));
                }
            }
            // Username 无结构字段 (prefix 空已由上方通用规则强制); length_range
            // 区间允许非单点 (生成器按区间 hash 选 target, 同 Plain 的 body 长度选择).
            // charset 强制 (RED-1, 同 Email): 产出面 = 名字池 (小写) +
            // USERNAME_SEPS + digit pad; sep 覆盖判定见 `sep_covered` ('_'/'-'
            // 可经 flag 或 other — flag 变体).
            SecretShape::Username => {
                if !(self.charset.lowercase
                    && self.charset.digits
                    && USERNAME_SEPS.iter().all(|&c| sep_covered(&self.charset, c)))
                {
                    return Err(
                        "shape.username charset must cover the name-like output face: \
                         lowercase + digits + '_'/'.'/'-' separators (mock chars ⊆ \
                         charset, RED-1)"
                            .into(),
                    );
                }
            }
        }
        Ok(())
    }
}

// ─── 候选空间 lint (拒绝前的信息载体) ──────────────────────────────────────

/// 配置期候选空间 gate 的阈值: gen spec 的候选空间低于此值时,
/// [`crate::mock::MockStrategy::lint_candidate_space`] 返回 `Some` — 由调用方
/// ([`crate::secrets::SecretEntry::validate_and_resolve`], redact 策略) 转为
/// **fail-fast 拒绝** (#383 方案 D, 2026-10-21; 历史形态是 WARN).
///
/// # rationale
///
/// 运行时 mock probing 上限是 `redact::MOCK_PROBE_LIMIT` (生产 2^20, 见
/// `src/redact.rs`): redact 需要为每个 secret 找到**不在 IR 中且未被分配**的 mock,
/// 有效空间还要再扣除 IR 已有内容与已分配 mock — 因此名义候选空间一旦低于探测
/// 上限, 配合对抗性 IR 内容即可让 probing 耗尽 (触发
/// `[redact] on_probe_exhausted` 的 fail-open/fail-closed). 本 gate 把这类弱配置
/// 拒绝在配置写入时 (static 加载 / WebUI upsert), 从源头消灭耗尽触发面
/// (fail_open 形态的 record 真值回显与 SEC-1 冲突 — issue #383 裁决).
///
/// # 与 `redact::MOCK_PROBE_LIMIT` 的关系
///
/// 阈值语义独立成常量, **不引用** `redact::MOCK_PROBE_LIMIT` — mock → redact 是
/// 反向依赖 (依赖方向图见根 AGENTS.md, redact → codec/mock 才是合法方向).
/// 两者数值若需联动, 由人维护同步 (当前同为 2^20).
pub const MIN_CANDIDATE_SPACE_WARN: u64 = 1 << 20;

/// 弱候选空间 lint 的结果 (纯数据; 由调用方转成拒绝 message, 便于单元测试).
/// 严禁携带 secret value 或 mock 明文 (SEC 红线).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CandidateSpaceLint {
    /// 候选空间 Σ charset_size^len (body 区间, u64 saturating — 超大空间封顶).
    pub space: u64,
    /// 去重后 charset 大小 ([`Charset::enabled_chars`] 的长度).
    pub charset_size: usize,
    /// 参与求和的 body 长度闭区间 (总长 `length_range` 减 prefix 字符数;
    /// prefix 是固定字节不参与随机选择, 同 `GenSpec::body_length_range` 的语义).
    pub body_length_range: (usize, usize),
}

impl GenSpec {
    /// 平坦两形态 (Plain / PublicPrefixed) 的固定前缀: Plain 用 `gen.prefix`,
    /// PublicPrefixed 用 shape 携带的白名单公开前缀. 其余形状 (Jwt / Pem /
    /// Email / Phone / Username) 无平坦前缀概念 (validate 强制其 prefix 为空).
    /// "哪个前缀生效" 的单一落点.
    pub(super) fn flat_fixed_prefix(&self) -> &str {
        match &self.shape {
            SecretShape::PublicPrefixed { public_prefix } => public_prefix,
            _ => &self.prefix,
        }
    }

    /// body (随机部分) 的长度闭区间 (saturating). 与 `gen_one_auto_body` 的生成
    /// 语义对齐 — 固定结构段 (prefix / 公开前缀 / PEM 边界行 / 点分隔符 /
    /// Email 的 '@'+domain / Phone 的骨架 literal) 不参与随机选择.
    ///
    /// shape-aware: 平坦两形态按 `length_range - flat_fixed_prefix()` (Plain 即
    /// 历史行为); Jwt / Pem / Email / Phone 的分段长度由 shape 携带 (等长, 单点
    /// 区间 — infer 保证, 手动配置由 validate 强制); Username 的 body 即全串
    /// (prefix 恒空, 区间原样保留 — 生成器按区间 hash 选 target).
    pub(super) fn body_length_range(&self) -> (usize, usize) {
        match &self.shape {
            // Username 归平坦族 (validate 强制非 Plain 形状 prefix 为空, 公式与
            // Plain 同构): length_range 区间原样 (生成器按区间 hash 选 target).
            SecretShape::Plain | SecretShape::PublicPrefixed { .. } | SecretShape::Username => {
                let prefix_len = self.flat_fixed_prefix().chars().count();
                (
                    self.length_range.0.saturating_sub(prefix_len),
                    self.length_range.1.saturating_sub(prefix_len),
                )
            }
            SecretShape::Jwt { seg_lens } => {
                // saturating: 与 validate 侧的对抗性保证对齐 (巨大手动分段不 panic).
                let total: usize = seg_lens.iter().fold(0usize, |a, &b| a.saturating_add(b));
                (total, total)
            }
            SecretShape::Pem { body_line_lens, .. } => {
                let total: usize = body_line_lens
                    .iter()
                    .fold(0usize, |a, &b| a.saturating_add(b));
                (total, total)
            }
            SecretShape::Email { domain } => {
                // local_len = 总长 (单点, 取 min) - '@' - domain 长.
                let local_len = self
                    .length_range
                    .0
                    .saturating_sub(1 + domain.chars().count());
                (local_len, local_len)
            }
            SecretShape::Phone { skeleton } => {
                // 随机位 = skeleton 的 '#' 占位数 (literal 分隔符不计入).
                let digits = skeleton.chars().filter(|&c| c == '#').count();
                (digits, digits)
            }
        }
    }

    /// 候选空间大小: 对 body 长度区间求和 `Σ charset_size^len`, u64 saturating
    /// (超大空间封顶于 `u64::MAX`, 不因溢出 panic).
    ///
    /// # 假设声明 (lenient, 纯算术不 panic)
    ///
    /// 输入按"已 resolve + 已 validate"的 spec 设计 (min ≥ 1, min ≤ max,
    /// prefix ≤ min, charset 非空), 但对未 resolve / 畸形形态按字面求和:
    /// - charset 为空 → `0` (无法生成任何候选; validate 已拒绝此形态);
    /// - `length_range = (0, 0)` (未配置) → `charset_size^0 = 1` (唯一空 body 候选);
    /// - `min > max` (畸形区间) → 求和为空集 → `0` (validate 已拒绝此形态).
    ///
    /// # name-like 形状覆写 (Email / Username)
    ///
    /// 随机段由名字池常量表 + digit pad 生成 (**不从 charset 采样**), 诚实空间 =
    /// `name_like_space` 对 body 区间求和 (Email: local_len 单点 + seps =
    /// [`EMAIL_LOCAL_SEPS`]; Username: Σ per len, seps = [`USERNAME_SEPS`]).
    /// Phone 不覆写: 随机位从 charset pool 取, charset 恒 digits-only (validate
    /// 强制) — 既有 `charset^body` 公式即诚实空间.
    pub fn candidate_space(&self) -> u64 {
        let charset_size = self.charset.enabled_chars().len() as u64;
        if charset_size == 0 {
            return 0;
        }
        let (bmin, bmax) = self.body_length_range();
        if bmax < bmin {
            return 0;
        }
        match &self.shape {
            SecretShape::Email { .. } => {
                return name_like_space(bmin, EMAIL_LOCAL_SEPS, charset_size);
            }
            SecretShape::Username => {
                let mut total: u64 = 0;
                for len in bmin..=bmax {
                    total = total.saturating_add(name_like_space(len, USERNAME_SEPS, charset_size));
                    if total == u64::MAX {
                        break; // 早退: 极宽区间防长循环 (同下方饱和早退).
                    }
                }
                return total;
            }
            _ => {}
        }
        if charset_size == 1 {
            // 每个长度恰 1 个候选: 空间 = 区间宽度. 直接算, 避免对极宽区间逐长度循环.
            return ((bmax - bmin) as u64).saturating_add(1);
        }
        // charset ≥ 2: term 每步至少 ×2, ≤64 步内饱和; 饱和后早退, 循环有界
        // (防极宽 length_range 造成 lint 自身长循环).
        let mut term: u64 = if bmin >= 64 {
            u64::MAX
        } else {
            charset_size.saturating_pow(bmin as u32)
        };
        let mut total = term;
        for _ in (bmin + 1)..=bmax {
            if term == u64::MAX {
                break;
            }
            term = term.saturating_mul(charset_size);
            total = total.saturating_add(term);
        }
        total
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::testutil::{charset_of, shape_spec};

    // ─── Charset ──────────────────────────────────────────────────────────

    #[test]
    fn charset_infer_from_pure_lowercase() {
        let cs = Charset::infer_from("abcdef");
        assert!(cs.lowercase);
        assert!(!cs.digits);
        assert!(!cs.uppercase);
        assert!(!cs.underscore);
        assert!(!cs.hyphen);
        assert!(cs.other.is_empty());
    }

    #[test]
    fn charset_infer_from_mixed() {
        let cs = Charset::infer_from("sk-Abc123_X!");
        assert!(cs.digits, "digits");
        assert!(cs.lowercase, "lowercase");
        assert!(cs.uppercase, "uppercase");
        assert!(cs.underscore, "underscore");
        assert!(cs.hyphen, "hyphen");
        assert_eq!(cs.other, vec!['!']);
    }

    #[test]
    fn charset_infer_dedup_other() {
        let cs = Charset::infer_from("a!b!c!");
        assert!(cs.lowercase);
        // `!` 出现 3 次但只收集一次.
        assert_eq!(cs.other, vec!['!']);
    }

    #[test]
    fn charset_infer_empty_real() {
        let cs = Charset::infer_from("");
        assert!(cs.is_empty());
    }

    /// widen 兜底: 退化 real 推断空间 1 → 拓宽到 ≥ 阈值 (机制与不变量见
    /// `GenSpec::infer_default_for` doc; lint 有效范围见 `lint_candidate_space` doc).
    #[test]
    fn infer_default_widens_degenerate_charset() {
        // real = 4 个双引号: infer 出 other=['"'] 单字符, 空间 1^4 = 1.
        // 停在 lowercase+digits: (1+26+10)^4 = 37^4 ≈ 187 万 ≥ 2^20, uppercase 不开
        // (最小拓宽断言 — 防"一刀切全开"回归静默扩大缓存失效面).
        let spec = GenSpec::infer_default_for("\"\"\"\"", SecretCategory::default(), "");
        assert!(spec.candidate_space() >= MIN_CANDIDATE_SPACE_WARN);
        assert!(spec.charset.lowercase && spec.charset.digits && !spec.charset.uppercase);
        // widen 只并入标准类, real 的字符仍在池中 (仿真度: charset ⊇ real 字符).
        assert!(spec.charset.enabled_chars().contains(&'"'));
    }

    /// 空间充足的典型 secret 不触发 widen (行为/缓存兼容: 已生成的 mock 不变).
    #[test]
    fn infer_default_no_widen_when_space_sufficient() {
        // 32 位混合 charset API key: 62^29 >> 2^20. ApiKey + sk- 公开前缀 →
        // PublicPrefixed shape (category-aware), charset 推断源是 body (去 sk-).
        let real = "sk-A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6";
        let spec = GenSpec::infer_default_for(real, SecretCategory::default(), "");
        assert_eq!(
            spec.shape,
            SecretShape::PublicPrefixed {
                public_prefix: "sk-".into()
            }
        );
        assert_eq!(
            spec.charset,
            Charset::infer_from("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6")
        );
        // 等长不变量: mock 总长 (含公开前缀) == real 总长.
        assert_eq!(
            spec.length_range,
            (real.chars().count(), real.chars().count())
        );
        // 同一 real 归为 Other (归类错误场景): 退化为 Plain, charset 推断源回到 real.
        let plain = GenSpec::infer_default_for(real, SecretCategory::Other, "");
        assert_eq!(plain.shape, SecretShape::Plain);
        assert_eq!(plain.charset, Charset::infer_from(real));
    }

    /// 短 real 的固有边界 (n ≤ 3): 全开标准类也达不到阈值 — widen 兜到
    /// "最大可达"即停 (等长约束下空间上限 = charset_size^n, 物理边界).
    #[test]
    fn infer_default_widen_stops_at_physical_limit() {
        let spec = GenSpec::infer_default_for("a", SecretCategory::default(), "");
        // 1 字符 body 全开 (62 标准字符) 候选 62 < 2^20: widen 并完全部标准类后停止.
        assert!(spec.charset.lowercase && spec.charset.digits && spec.charset.uppercase);
    }

    /// unicode 退化 real: 4 个相同 CJK 字符 (other=['密'], 多字节按 char 计数 = 1)
    /// 同样走 widen — charset 处理与 ASCII 无关 (enabled_chars 按 char, 非 byte).
    #[test]
    fn infer_default_widens_unicode_degenerate_charset() {
        let spec = GenSpec::infer_default_for("密密密密", SecretCategory::default(), "");
        assert!(spec.candidate_space() >= MIN_CANDIDATE_SPACE_WARN);
        assert!(spec.charset.enabled_chars().contains(&'密'));
    }

    #[test]
    fn charset_enabled_chars_order() {
        let cs = Charset {
            digits: true,
            lowercase: false,
            uppercase: true,
            underscore: true,
            hyphen: false,
            other: vec!['@'],
        };
        let chars = cs.enabled_chars();
        // 顺序: digits → uppercase → underscore → other.
        assert_eq!(&chars[..10], "0123456789".chars().collect::<Vec<_>>());
        assert_eq!(&chars[10..36], ('A'..='Z').collect::<Vec<_>>());
        assert_eq!(chars[36], '_');
        assert_eq!(chars[37], '@');
    }

    #[test]
    fn charset_enabled_chars_dedup_other() {
        // other 中有与标准类重复的字符 → 去重.
        let cs = Charset {
            digits: true,
            lowercase: false,
            uppercase: false,
            underscore: false,
            hyphen: false,
            other: vec!['0', '5', '!'], // '0','5' 与 digits 重复.
        };
        let chars = cs.enabled_chars();
        // digits 10 + '!' 1 = 11, '0'/'5' 不重复加入.
        assert_eq!(chars.len(), 11);
        assert!(chars.contains(&'!'));
    }

    #[test]
    fn charset_is_empty() {
        assert!(Charset::default().is_empty());
        assert!(
            !Charset {
                digits: true,
                ..Default::default()
            }
            .is_empty()
        );
    }

    // ─── GenSpec ──────────────────────────────────────────────────────────

    #[test]
    fn genspec_infer_default_for_real() {
        // 默认 (空 global_prefix): prefix 空, length == real 长度.
        let gen_spec = GenSpec::infer_default_for("sk-Abc123", SecretCategory::default(), "");
        assert_eq!(gen_spec.prefix, "");
        assert!(gen_spec.charset.lowercase);
        assert!(gen_spec.charset.uppercase);
        assert!(gen_spec.charset.digits);
        assert!(gen_spec.charset.hyphen);
        assert_eq!(gen_spec.length_range, (9, 9)); // "sk-Abc123" = 9 chars.
    }

    #[test]
    fn genspec_infer_default_with_global_prefix() {
        // 配置 global_prefix="sgm_": mock 总长 = prefix(4) + real(9) = 13.
        let gen_spec = GenSpec::infer_default_for("sk-Abc123", SecretCategory::default(), "sgm_");
        assert_eq!(gen_spec.prefix, "sgm_");
        assert_eq!(gen_spec.length_range, (13, 13));
    }

    #[test]
    fn genspec_infer_default_empty_real() {
        let gen_spec = GenSpec::infer_default_for("", SecretCategory::default(), "");
        assert_eq!(gen_spec.length_range, (0, 0));
        // 空 real: n=0 时空间恒 1 < 阈值, widen 全开标准类 (空 real 在生产路径
        // 被 redact_ir_inner 的 !value.is_empty() 过滤, 此形态仅测试可达).
        assert!(
            gen_spec.charset.lowercase && gen_spec.charset.digits && gen_spec.charset.uppercase
        );
    }

    #[test]
    fn genspec_validate_rejects_zero_length() {
        let gen_spec = GenSpec {
            prefix: "".into(),
            charset: Charset {
                digits: true,
                ..Default::default()
            },
            length_range: (0, 0),
            shape: SecretShape::Plain,
        };
        assert!(gen_spec.validate().is_err());
    }

    #[test]
    fn genspec_validate_rejects_min_gt_max() {
        let gen_spec = GenSpec {
            prefix: "".into(),
            charset: Charset {
                digits: true,
                ..Default::default()
            },
            length_range: (10, 5),
            shape: SecretShape::Plain,
        };
        assert!(gen_spec.validate().is_err());
    }

    #[test]
    fn genspec_validate_rejects_prefix_longer_than_min() {
        let gen_spec = GenSpec {
            prefix: "longprefix".into(),
            charset: Charset {
                digits: true,
                ..Default::default()
            },
            length_range: (5, 10), // min=5 < prefix=10.
            shape: SecretShape::Plain,
        };
        let err = gen_spec.validate().unwrap_err();
        assert!(err.contains("prefix length"), "{err}");
    }

    #[test]
    fn genspec_validate_rejects_empty_charset() {
        let gen_spec = GenSpec {
            prefix: "".into(),
            charset: Charset::default(),
            length_range: (10, 10),
            shape: SecretShape::Plain,
        };
        let err = gen_spec.validate().unwrap_err();
        assert!(err.contains("charset is empty"), "{err}");
    }

    #[test]
    fn genspec_validate_accepts_valid() {
        let gen_spec = GenSpec {
            prefix: "sk-".into(),
            charset: Charset {
                digits: true,
                lowercase: true,
                ..Default::default()
            },
            length_range: (10, 20),
            shape: SecretShape::Plain,
        };
        assert!(gen_spec.validate().is_ok());
    }

    // ─── 候选空间 (candidate_space) ────────────────────────────────────────

    #[test]
    fn candidate_space_fixed_small() {
        // charset 2 × 固定长度 4 = 2^4 = 16 (任务书示例的弱配置).
        let gen_spec = GenSpec {
            prefix: "".into(),
            charset: charset_of("ab"),
            length_range: (4, 4),
            shape: SecretShape::Plain,
        };
        assert_eq!(gen_spec.candidate_space(), 16);
    }

    #[test]
    fn candidate_space_range_sum() {
        // charset 2 × 区间 [3,5] = 2^3 + 2^4 + 2^5 = 56.
        let gen_spec = GenSpec {
            prefix: "".into(),
            charset: charset_of("ab"),
            length_range: (3, 5),
            shape: SecretShape::Plain,
        };
        assert_eq!(gen_spec.candidate_space(), 8 + 16 + 32);
    }

    #[test]
    fn candidate_space_subtracts_prefix() {
        // prefix "ab" 固定 2 字符 → body 区间 [2,2], charset 2 → 2^2 = 4.
        let gen_spec = GenSpec {
            prefix: "ab".into(),
            charset: charset_of("xy"),
            length_range: (4, 4),
            shape: SecretShape::Plain,
        };
        assert_eq!(gen_spec.candidate_space(), 4);
        assert_eq!(gen_spec.body_length_range(), (2, 2));
    }

    #[test]
    fn candidate_space_saturates() {
        // charset 36 × 长度 64: 36^64 远超 u64 → 封顶 u64::MAX, 不 panic.
        let gen_spec = GenSpec {
            prefix: "".into(),
            charset: Charset {
                digits: true,
                lowercase: true,
                ..Default::default()
            },
            length_range: (64, 64),
            shape: SecretShape::Plain,
        };
        assert_eq!(gen_spec.candidate_space(), u64::MAX);
        // 极宽区间同样封顶 (早退, 不长循环).
        let wide = GenSpec {
            prefix: "".into(),
            charset: charset_of("ab"),
            length_range: (1, usize::MAX),
            shape: SecretShape::Plain,
        };
        assert_eq!(wide.candidate_space(), u64::MAX);
    }

    #[test]
    fn candidate_space_single_char_charset() {
        // charset 1: 每个长度恰 1 个候选, 空间 = 区间宽度 [4,8] = 5.
        let gen_spec = GenSpec {
            prefix: "".into(),
            charset: charset_of("x"),
            length_range: (4, 8),
            shape: SecretShape::Plain,
        };
        assert_eq!(gen_spec.candidate_space(), 5);
    }

    #[test]
    fn candidate_space_lenient_degenerate_shapes() {
        // 假设声明的字面语义 (validate 已拒绝的形态, 纯算术不 panic):
        // 空 charset → 0.
        let empty_cs = GenSpec {
            prefix: "".into(),
            charset: Charset::default(),
            length_range: (4, 4),
            shape: SecretShape::Plain,
        };
        assert_eq!(empty_cs.candidate_space(), 0);
        // 未配置 (0,0) → 单一空 body 候选 = 1.
        let unconfigured = GenSpec {
            prefix: "".into(),
            charset: charset_of("ab"),
            length_range: (0, 0),
            shape: SecretShape::Plain,
        };
        assert_eq!(unconfigured.candidate_space(), 1);
        // 畸形 min > max → 空集求和 = 0.
        let malformed = GenSpec {
            prefix: "".into(),
            charset: charset_of("ab"),
            length_range: (5, 3),
            shape: SecretShape::Plain,
        };
        assert_eq!(malformed.candidate_space(), 0);
    }

    #[test]
    fn validate_rejects_prefix_with_structural_shape() {
        // 结构形状下 prefix 字段必须为空 (双通道歧义拒绝).
        let spec = GenSpec {
            prefix: "sgm_".into(),
            ..shape_spec(
                SecretShape::Jwt {
                    seg_lens: vec![10, 9, 9],
                },
                (30, 30),
            )
        };
        let err = spec.validate().unwrap_err();
        assert!(err.contains("gen.prefix must be empty"), "{err}");
    }

    #[test]
    fn validate_jwt_length_range_must_match_segments() {
        // 结构总长 10+9+9+2 = 30.
        let mk = |len: (usize, usize)| {
            shape_spec(
                SecretShape::Jwt {
                    seg_lens: vec![10, 9, 9],
                },
                len,
            )
        };
        assert!(mk((30, 30)).validate().is_ok());
        let err = mk((29, 30)).validate().unwrap_err();
        assert!(err.contains("single point (30, 30)"), "{err}");
    }

    #[test]
    fn validate_pem_structure_must_match_length_range() {
        let header = "-----BEGIN X-----";
        let footer = "-----END X-----";
        let total = header.chars().count() + 1 + 8 + 1 + footer.chars().count();
        let mk = |len: (usize, usize)| {
            shape_spec(
                SecretShape::Pem {
                    header_line: header.into(),
                    footer_line: footer.into(),
                    body_line_lens: vec![8],
                },
                len,
            )
        };
        assert!(mk((total, total)).validate().is_ok());
        assert!(mk((total + 1, total + 1)).validate().is_err());
    }

    #[test]
    fn validate_email_domain_must_be_whitelisted_and_single_point() {
        // 合法: 白名单域 + 单点长度 (local = 14 - 1 - 10 = 3 ≥ 1). charset 需
        // 显式覆盖 name-like 产出面 (lowercase + digits + '.'), shape_spec 默认
        // other 为空 — 单独构造 (phone digits-only 同型的形状 charset 约束).
        let mk = |domain: &str, len: (usize, usize), charset: Charset| GenSpec {
            prefix: String::new(),
            charset,
            length_range: len,
            shape: SecretShape::Email {
                domain: domain.into(),
            },
        };
        let name_face = Charset {
            lowercase: true,
            digits: true,
            other: vec!['.'],
            ..Default::default()
        };
        assert!(
            mk("gmail.com", (14, 14), name_face.clone())
                .validate()
                .is_ok()
        );
        // 私有域 (携带部署特例内容) → 拒绝 (C5 豁免前提的结构保证).
        let err = mk("corp.example.internal", (34, 34), name_face.clone())
            .validate()
            .unwrap_err();
        assert!(err.contains("whitelist"), "{err}");
        // 非单点区间 → 拒绝.
        let err = mk("gmail.com", (14, 15), name_face.clone())
            .validate()
            .unwrap_err();
        assert!(err.contains("single-point"), "{err}");
        // local 为空 (min < domain_len + 2) → 拒绝.
        let err = mk("protonmail.com", (14, 14), name_face)
            .validate()
            .unwrap_err();
        assert!(err.contains("non-empty local"), "{err}");
        // charset 未覆盖产出面 (digits-only — mock local 含名字池字母与 '.') →
        // 拒绝 (RED-1: 生成不从 charset 采样, 声明面必须覆盖产出面).
        let digits_only = Charset {
            digits: true,
            ..Default::default()
        };
        let err = mk("gmail.com", (14, 14), digits_only)
            .validate()
            .unwrap_err();
        assert!(err.contains("output face"), "{err}");
    }

    #[test]
    fn validate_phone_skeleton_and_digits_only_charset() {
        // 合法: 骨架 + digits-only charset + 单点长度 (charset 需显式 digits-only,
        // shape_spec 默认 lowercase+digits 不满足 — 单独构造).
        let mk = |skeleton: &str, charset: Charset| GenSpec {
            prefix: String::new(),
            charset,
            length_range: (skeleton.chars().count(), skeleton.chars().count()),
            shape: SecretShape::Phone {
                skeleton: skeleton.into(),
            },
        };
        let digits_only = Charset {
            digits: true,
            ..Default::default()
        };
        assert!(
            mk("+## ###-####-####", digits_only.clone())
                .validate()
                .is_ok()
        );
        // 骨架含非法字符 (字母) → 拒绝.
        let err = mk("+## ab#-####-####", digits_only.clone())
            .validate()
            .unwrap_err();
        assert!(err.contains("subset of"), "{err}");
        // 骨架无 '#' (纯 literal, 无随机位) → 拒绝.
        let err = mk("+--", digits_only.clone()).validate().unwrap_err();
        assert!(err.contains("at least one '#'"), "{err}");
        // 骨架空 → 拒绝 (通用 length_range>0 检查先行拦截 — 单点 (0,0) 不合法;
        // skeleton 非空检查是纵深防御).
        let err = mk("", digits_only.clone()).validate().unwrap_err();
        assert!(err.contains("length_range must be > 0"), "{err}");
        // charset 非纯 digits (含字母) → 拒绝 (破坏 digit 骨架仿真).
        let with_lower = Charset {
            digits: true,
            lowercase: true,
            ..Default::default()
        };
        let err = mk("+## ###-####-####", with_lower).validate().unwrap_err();
        assert!(err.contains("digits-only"), "{err}");
        // 长度与骨架不一致 → 拒绝.
        let bad_len = GenSpec {
            prefix: String::new(),
            charset: digits_only,
            length_range: (18, 18),
            shape: SecretShape::Phone {
                skeleton: "+## ###-####-####".into(), // 17 chars ≠ 18.
            },
        };
        let err = bad_len.validate().unwrap_err();
        assert!(err.contains("single point (17, 17)"), "{err}");
    }

    #[test]
    fn validate_username_accepts_range_lengths() {
        // Username 无结构字段: 区间允许非单点 (生成器按区间 hash 选 target);
        // charset 需显式覆盖 name-like 产出面 (shape_spec 默认 other 为空 —
        // 单独构造; '_'/'-' 经 other, flag 变体见下).
        let name_face = Charset {
            lowercase: true,
            digits: true,
            other: vec!['_', '.', '-'],
            ..Default::default()
        };
        let mk = |len: (usize, usize), charset: Charset| GenSpec {
            prefix: String::new(),
            charset,
            length_range: len,
            shape: SecretShape::Username,
        };
        assert!(mk((8, 16), name_face.clone()).validate().is_ok());
        assert!(mk((10, 10), name_face).validate().is_ok());
        // sep 经 flag 覆盖 ('_'/'-' flag + '.' other) 同样合法 (charset 展开等价).
        let via_flags = Charset {
            lowercase: true,
            digits: true,
            underscore: true,
            hyphen: true,
            other: vec!['.'],
            ..Default::default()
        };
        assert!(mk((8, 16), via_flags).validate().is_ok());
        // charset 未覆盖产出面 (digits-only — mock 含名字池字母与 seps) →
        // 拒绝 (RED-1, 同 Email).
        let digits_only = Charset {
            digits: true,
            ..Default::default()
        };
        let err = mk((8, 16), digits_only).validate().unwrap_err();
        assert!(err.contains("output face"), "{err}");
    }

    // ─── 豁免前提的结构保证 (C5 信任面) ──────────────────────────────────

    #[test]
    fn validate_rejects_public_prefix_outside_whitelist() {
        // 手动配置的 public_prefix 必须是公开格式白名单成员: 任意自定义串 (如
        // 真值子串) 携带真实内容, 整段豁免 C5 会绕过 RED-5 — validate 拦截.
        let spec = shape_spec(
            SecretShape::PublicPrefixed {
                public_prefix: "ZebraSecret12345".into(), // 真值的 16 字符逐字子串
            },
            (40, 40),
        );
        let err = spec.validate().unwrap_err();
        assert!(err.contains("whitelist"), "{err}");
        // 白名单成员 (同长度) 通过.
        let ok = shape_spec(
            SecretShape::PublicPrefixed {
                public_prefix: "github_pat_".into(),
            },
            (40, 40),
        );
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn validate_rejects_non_standard_pem_boundary() {
        // 手动配置的 header/footer 同样必须匹配标准 PEM 标签形态.
        let spec = shape_spec(
            SecretShape::Pem {
                header_line: "-----BEGIN hunter2-password-----".into(),
                footer_line: "-----END hunter2-password-----".into(),
                body_line_lens: vec![10],
            },
            (60, 60),
        );
        let err = spec.validate().unwrap_err();
        assert!(err.contains("standard PEM label form"), "{err}");
    }
}
