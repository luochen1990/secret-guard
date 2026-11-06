//! 形状域: real 值 → SecretShape 的纯推断 (category 语义 hint + 手写形状判定
//! parse_pem/jwt/email/phone + 名字池空间计算) 与常量表 (公开前缀/邮箱域/名字池).
//! 两维度 mock 策略 / C3 确定性 / C5 阈值与豁免的设计论据 SSOT 见 `crate::mock`
//! 模块头部文档 (mod.rs), 此处不重复.

use serde::{Deserialize, Serialize};

use super::spec::MIN_CANDIDATE_SPACE_WARN;

// ─── SecretCategory (mock 生成器的选择参数) ────────────────────────────────

/// Secret 类别. Auto 模式 gen spec 推断的语义 hint (参与 [`SecretShape`] 判定,
/// 见模块头部 "category-aware 形状推断" 段).
///
/// 定义于 mock::shape (而非 secrets.rs): 它是 mock 生成策略的输入, 依赖方向
/// `secrets → mock` 保持单向 (secrets.rs re-export 维持既有 API 兼容).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SecretCategory {
    /// 密码 (相对短, 任意可打印字符).
    Password,
    /// API key (通常较长, 固定前缀如 sk-/sk-ant-/AKIA).
    #[default]
    ApiKey,
    /// 长 bearer token (JWT 等).
    Token,
    /// Cookie 值.
    Cookie,
    /// 私钥 (PEM 等, 多行).
    PrivateKey,
    /// 电子邮件地址 (`local@domain` 结构; Email 形状推断见 `infer_email`).
    Email,
    /// 电话号码 (分隔符骨架 + digit 位随机, 见 `parse_phone`).
    Phone,
    /// 用户名 (名字池组合 + digit pad, 见 `gen_name_like`).
    Username,
    /// 兜底.
    Other,
}

impl SecretCategory {
    /// 所有变体及其字符串名 — 派生自 `as_str()` (const fn match 是字符串单源).
    /// serde rename 同步由 roundtrip 测试守卫; 定长数组不随新增 variant 自动扩 —
    /// ALL 漏项无自动守卫, 需人工随新增 variant 同步.
    pub const ALL: [(Self, &'static str); 9] = [
        (Self::Password, Self::Password.as_str()),
        (Self::ApiKey, Self::ApiKey.as_str()),
        (Self::Token, Self::Token.as_str()),
        (Self::Cookie, Self::Cookie.as_str()),
        (Self::PrivateKey, Self::PrivateKey.as_str()),
        (Self::Email, Self::Email.as_str()),
        (Self::Phone, Self::Phone.as_str()),
        (Self::Username, Self::Username.as_str()),
        (Self::Other, Self::Other.as_str()),
    ];

    pub const fn as_str(self) -> &'static str {
        // 穷尽 match: 新增 variant 编译期引导补齐 (本 match 是字符串单源, ALL 派生自它).
        match self {
            Self::Password => "password",
            Self::ApiKey => "apikey",
            Self::Token => "token",
            Self::Cookie => "cookie",
            Self::PrivateKey => "privatekey",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Username => "username",
            Self::Other => "other",
        }
    }
}

// ─── SecretShape (结构形状维度) ─────────────────────────────────────────────

/// GenSpec 的结构形状: mock 的分段结构 (category-aware 推断, 见模块头部
/// "category-aware 形状推断" 段). 用户也可经 `mock_strategy.gen.shape` 显式配置.
///
/// **等长不变量**: 所有形状生成的 mock 总字符数 == real 总字符数
/// (infer 出的 `length_range` 是单点区间) — wire 字节量无扰动, 与 Plain 一致.
///
/// **公开格式子串与 C5**: PublicPrefixed 的 `public_prefix`、Pem 的边界行与
/// Email 的 `@domain` 公开邮箱域段是 real 中信息量为零的公开格式串, C5 检查
/// 豁免这些段 (见 `c5_violated` 与模块头部 "公开格式子串豁免" 段).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecretShape {
    /// 平坦串: `prefix + 随机 body` (历史唯一形态; 所有形状不匹配场景的兜底).
    #[default]
    Plain,
    /// 公开前缀 + 随机 body: `public_prefix` 来自 [`PUBLIC_KEY_PREFIXES`] 白名单
    /// (精确大小写, 最长命中), C5 检查豁免该前缀段. 推断 gate: category == ApiKey
    /// 且 body (去前缀后) ≥ 8 chars.
    PublicPrefixed {
        /// 公开格式前缀 (白名单精确匹配, 区分大小写).
        public_prefix: String,
    },
    /// JWT 三段点分: 三段等长随机 base64url + `.` 连接. 推断 gate: category ==
    /// Token 且 real 匹配 JWT 形状 (见 `parse_jwt`).
    Jwt {
        /// 三段的 body 长度 (随机字符数, 不含点分隔符).
        seg_lens: Vec<usize>,
    },
    /// PEM 块: 复用 real 的公开边界行 (BEGIN/END) + 每行等长随机 b64 body.
    /// 推断 gate: real 匹配 PEM 结构 (见 `parse_pem`) — **不 gate category**
    /// (形状自证, 归类错误免疫).
    Pem {
        header_line: String,
        footer_line: String,
        /// 每条 body 行的长度 (随机字符数, 不含 `\n`).
        body_line_lens: Vec<usize>,
    },
    /// Email: `local@domain` — local 为 name-like 随机段 (名字池 + digit pad, 见
    /// `gen_name_like`), domain 为白名单公开邮箱域 ([`EMAIL_DOMAINS`], shape 携带,
    /// C5 豁免该段). 推断 gate: 形状自证 (`parse_email`, 不 gate category, 同 PEM
    /// 先例) + 域名放得下 + local 候选空间达标 (见 `infer_email`).
    Email {
        /// 公开邮箱域 (白名单成员, 小写; real 的域在白名单时复用).
        domain: String,
    },
    /// Phone: 分隔符骨架保持 (`#` = digit 占位, 其余字符 literal 复用 real 的
    /// 分隔符), digit 位随机. 推断 gate: category == Phone + 字符域合法 + digit
    /// 数 ≥ 7 (见 `parse_phone`).
    Phone {
        /// digit 占位骨架 (`#` = 随机 digit 位, 其余字符 literal).
        skeleton: String,
    },
    /// Username: 名字池组合 + digit pad 到等长 (见 `gen_name_like`). 推断 gate:
    /// category == Username + name-like 候选空间达标 (real 长度 ≥ 7).
    Username,
}

/// 公开 API key 前缀白名单 (业界格式约定, 精确大小写匹配; 匹配取最长命中 —
/// `sk-ant-` 优先于 `sk-`). 新增前缀改此表: 公开格式是业界共识而非部署特例,
/// 不做配置化 (YAGNI).
pub const PUBLIC_KEY_PREFIXES: &[&str] = &[
    "github_pat_",
    "sk-ant-",
    "glpat-",
    "AKIA",
    "ASIA",
    "AIza",
    "xoxb-",
    "xoxa-",
    "xoxp-",
    "xoxs-",
    "xoxr-",
    "xapp-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "hf_",
    "gsk_",
    "sg_",
    "sk_",
    "gl_",
    "sk-",
];

/// 公开邮箱域名白名单 (业界公共邮箱域, 小写精确匹配). Email 形状的公开段
/// (`@domain`) 由此表供给 — C5 豁免只覆盖白名单成员: 手动配置携带私有域会被
/// `GenSpec::validate` 拒绝 (同 `PUBLIC_KEY_PREFIXES` 哲学 — 防 "固定段夹带
/// 真值并整段豁免 C5" 的绕过面). 新增域名改此表 (公开邮箱域是业界共识).
pub const EMAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "outlook.com",
    "hotmail.com",
    "yahoo.com",
    "icloud.com",
    "proton.me",
    "protonmail.com",
    "live.com",
    "aol.com",
    "qq.com",
    "163.com",
    "126.com",
    "sina.com",
    "foxmail.com",
    "yeah.net",
    "example.com",
];

/// name-like 段的名字池 (西方名 + 拼音混合, 全小写 ASCII, 长度 2..=9; 供
/// `gen_name_like` / `name_like_space`). 2..3 char 短名 20 个 (设计下限 ≥ 16,
/// 供短 target — 短 email local / username — 的名字挑选与空间计算).
pub const FIRST_NAMES: &[&str] = &[
    // 2..3 char (短名, 20 个):
    "li",
    "bo",
    "yu",
    "qi",
    "he",
    "an",
    "yi",
    "ze",
    "en",
    "ru",
    "wei",
    "mei",
    "tao",
    "hui",
    "jun",
    "xia",
    "lei",
    "yan",
    "tom",
    "max",
    // 4 char (14 个):
    "ling",
    "yuan",
    "chen",
    "jing",
    "ming",
    "feng",
    "john",
    "jane",
    "alex",
    "mary",
    "lily",
    "anna",
    "noah",
    "liam",
    // 5 char (8 个):
    "maria",
    "sarah",
    "david",
    "laura",
    "kevin",
    "emily",
    "chris",
    "james",
    // 6..9 char (9 个):
    "robert",
    "olivia",
    "sophia",
    "michael",
    "jessica",
    "william",
    "matthew",
    "jennifer",
    "christina",
];

/// name-like 段的姓氏池 (拼音 + 西方混合, 全小写 ASCII, 长度 3..=8; 供
/// `gen_name_like` 的 two-part 模式与 `name_like_space`).
pub const LAST_NAMES: &[&str] = &[
    "liu", "sun", "zhu", "lin", "gao", "luo", "han", "wang", "chen", "yang", "zhao", "zhou",
    "feng", "tang", "deng", "zhang", "huang", "zheng", "smith", "brown", "davis", "moore", "white",
    "taylor", "wilson", "thomas", "harris", "martin", "miller", "johnson", "jackson", "anderson",
];

/// username 形态的分隔符集 (`first + sep + last` 的 sep, 见 `gen_name_like`).
pub const USERNAME_SEPS: &[char] = &['_', '.', '-'];

/// email local 段的分隔符集 (固定 `.` — email local 的常见形态是
/// `first.last`, 不引入 `_`/`-` 保持拟真).
pub const EMAIL_LOCAL_SEPS: &[char] = &['.'];

/// real 的公开 API key 前缀 (白名单最长命中). body (去前缀后) < 8 chars 时返回
/// `None` — 短 body 前缀保留意义弱 (仿真增益小) 且 C5 随机窗口空间过窄.
pub(super) fn find_public_prefix(real: &str) -> Option<&'static str> {
    PUBLIC_KEY_PREFIXES
        .iter()
        .copied()
        .filter(|p| real.starts_with(p))
        .max_by_key(|p| p.len())
        .filter(|p| real.chars().count() >= p.chars().count() + 8)
}

/// real 是否 PEM 块 (手写形状判定, 零依赖): 首行 `-----BEGIN <label>-----` + 末行
/// `-----END <label>-----` + 中间 ≥1 行全为 base64 字符 (`A-Za-z0-9+/=`).
/// 命中返回 parse 出的形状参数 (header/footer 原样复用 — 公开格式串).
///
/// **label 收紧** (C5 豁免前提的结构保证): `<label>` 必须匹配 `[A-Z0-9 ]+`
/// (RFC 7468 标准标签形态, 如 `OPENSSH PRIVATE KEY`). 非标准 label (如含用户
/// 可控内容的 `-----BEGIN hunter2-password-----`) 不识别 — C5 豁免的合法性
/// 前提是"被豁免段是信息量为零的公开格式串", 任意 label 不满足该前提,
/// 保守退化 Plain (等长平坦串, 无豁免). 已知边界: CRLF / 尾随换行的 PEM 因
/// 行尾 `\r` 不匹配 b64 字符集而静默退化 Plain (value_file 的 trim 只去首尾).
pub(super) fn parse_pem(real: &str) -> Option<SecretShape> {
    let (header, rest) = real.split_once('\n')?;
    let (body, footer) = rest.rsplit_once('\n')?;
    // BEGIN/END label 一致 + 标准形态 (公开格式前提, 见 pem_boundary_label).
    if pem_boundary_label(header, "BEGIN")? != pem_boundary_label(footer, "END")? {
        return None;
    }
    let is_b64_line = |l: &str| {
        !l.is_empty()
            && l.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
    };
    if !body.split('\n').all(is_b64_line) {
        return None;
    }
    Some(SecretShape::Pem {
        header_line: header.to_string(),
        footer_line: footer.to_string(),
        body_line_lens: body.split('\n').map(|l| l.chars().count()).collect(),
    })
}

/// PEM 边界行的标准形态 label (`-----<which> <label>-----`, which ∈ BEGIN|END):
/// 返回 `Some(label)` 当且仅当边界行是**公开格式** — label 匹配 `[A-Z0-9 ]{1,64}`
/// (RFC 7468 标准标签形态, 长度上限挡住 "label 内嵌大写载荷" 的伪 PEM 自伤面).
/// 这是 Pem 形状 C5 豁免的结构前提: 推断路径 (parse_pem) 与手动配置路径
/// (validate) 共用 — 保证被豁免的边界行恒为信息量为零的标准形态, 杜绝
/// "自定义 label 携带真值内容整行豁免"的绕过面.
pub(super) fn pem_boundary_label<'a>(line: &'a str, which: &str) -> Option<&'a str> {
    let label = line
        .strip_prefix(&format!("-----{which} "))
        .and_then(|s| s.strip_suffix("-----"))?;
    let public_form = !label.is_empty()
        && label.chars().count() <= 64
        && label
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == ' ');
    public_form.then_some(label)
}

/// real 是否 JWT (手写形状判定): 三段点分 base64url (`A-Za-z0-9_-`), 每段
/// ≥ 10 chars, 总长 ≥ 32. 段长下限挡掉版本号 / 主机名等三段点分误判;
/// 与 category == Token 的 gate (infer 调用处) 双重收紧.
pub(super) fn parse_jwt(real: &str) -> Option<SecretShape> {
    let segs: Vec<&str> = real.split('.').collect();
    if segs.len() != 3 || real.chars().count() < 32 {
        return None;
    }
    let ok = segs.iter().all(|s| {
        s.chars().count() >= 10
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    });
    ok.then(|| SecretShape::Jwt {
        seg_lens: segs.iter().map(|s| s.chars().count()).collect(),
    })
}

/// real 是否 email 地址 (手写语法判定, 零依赖; **语法级检测, 不做空间判定** —
/// 空间 gate 在 `infer_email`): 恰一个 `@`; local 1..=64 chars, 字符 ∈
/// `[a-zA-Z0-9._%+-]`; domain ≥1 个 `.`, 每 label 1..=63 chars ∈ `[a-zA-Z0-9-]`,
/// TLD (最后一个 label) ≥2 chars 且全 alpha. 整串无空白 (local/domain 的字符域
/// 检查已隐含覆盖 — 两者拼回即整串).
///
/// 返回 `(local_len, domain)` — domain 取**小写归一**形态 (email domain 大小写
/// 不敏感; `infer_email` 的白名单匹配依赖归一).
pub(super) fn parse_email(real: &str) -> Option<(usize, String)> {
    let (local, domain) = real.split_once('@')?;
    if domain.contains('@') {
        return None; // 恰一个 '@' (split_once 已取首个, 尾部再有即非法).
    }
    let local_len = local.chars().count();
    if local_len == 0 || local_len > 64 {
        return None;
    }
    if !local
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
    {
        return None;
    }
    let domain = domain.to_ascii_lowercase();
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in &labels {
        let n = label.chars().count();
        if n == 0 || n > 63 {
            return None;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return None;
        }
    }
    let tld = *labels.last().expect("labels non-empty (len ≥ 2 checked)");
    if tld.chars().count() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some((local_len, domain))
}

/// real 是否电话号码形态 (仅在 category == Phone 时由 `infer_shape` 调用):
/// real 非空; 字符域 ⊆ `{0-9, '+', ' ', '-', '(', ')', '.'}`; `+` 仅允许首位;
/// digit 数 ≥ 7 (**空间物理边界**: 10^7 > 2^20, 不足返回 None 退化 Plain).
/// 返回 digit 占位骨架: digit → `#`, 其余字符 (分隔符) → 原字符 literal 复用.
fn parse_phone(real: &str) -> Option<String> {
    if real.is_empty() {
        return None;
    }
    let mut digit_count = 0usize;
    for (i, c) in real.chars().enumerate() {
        match c {
            '0'..='9' => digit_count += 1,
            '+' if i == 0 => {}
            ' ' | '-' | '(' | ')' | '.' => {}
            _ => return None,
        }
    }
    if digit_count < 7 {
        return None;
    }
    Some(
        real.chars()
            .map(|c| if c.is_ascii_digit() { '#' } else { c })
            .collect(),
    )
}

/// name-like 组合的诚实候选空间 (saturating u64):
/// `Σ_{first ∈ FIRST, |f| ≤ target} 10^(target-|f|)`
/// `+ Σ_{(first,sep,last), |f|+1+|l| ≤ target} 10^(target-|f|-1-|l|)`
/// 若无任何 first 放得下 (target < 2, 名字池最短 2 chars): `charset_size^target`
/// (全随机兜底分支).
///
/// 10^pad 与生成一致: pad 恒为 digit (`gen_name_like` 的 `hash % 10`, 拟真
/// "john92" 而非 "johnXz"); 名字项与 charset 无关 (名字池是常量表, 不从 charset
/// 采样 — charset 只喂兜底分支). saturating 求和/求幂: 超大空间封顶 u64::MAX,
/// 不因溢出 panic (ROB).
pub(super) fn name_like_space(target: usize, seps: &[char], charset_size: u64) -> u64 {
    // 10^e: e ≥ 20 恒饱和 (10^20 ≈ 1e20 > u64::MAX ≈ 1.8e19), 免 as u32 截断.
    let pow10 = |e: usize| -> u64 {
        if e >= 20 {
            u64::MAX
        } else {
            10u64.pow(e as u32)
        }
    };
    let mut total: u64 = 0;
    // first-only: first + digit pad.
    for f in FIRST_NAMES {
        let fl = f.chars().count();
        if fl <= target {
            total = total.saturating_add(pow10(target - fl));
        }
    }
    // two-part: first + sep + last + digit pad (sep ∈ seps, 每组合同空间).
    for f in FIRST_NAMES {
        for l in LAST_NAMES {
            let used = f.chars().count() + 1 + l.chars().count();
            if used > target {
                continue;
            }
            let term = pow10(target - used).saturating_mul(seps.len() as u64);
            total = total.saturating_add(term);
        }
    }
    if total == 0 {
        // 无任何 first 放得下 (target < 2): 全随机兜底分支.
        // u32::try_from 防御 target 超宽 (物理不可达) 的 as-truncation 低估.
        charset_size.saturating_pow(u32::try_from(target).unwrap_or(u32::MAX))
    } else {
        total
    }
}

/// email 形状推断 (形状自证, 不 gate category — 同 `parse_pem` 先例, 存量
/// other 归类的 email secret 直接受益). 语法过 (`parse_email`) 后选 domain:
/// ① real 的 domain (小写归一) ∈ [`EMAIL_DOMAINS`] → 复用 (公开格式段复用);
/// ② 否则从白名单筛放得下的成员 (`len ≤ total - 2`, local ≥ 1), `hash64(real)`
/// 确定性挑一个; ③ 空 (real 过短放不下任何白名单域) → None. domain 定了后
/// `local_len = total - 1 - domain_len`, 再 gate: `name_like_space(local_len,
/// EMAIL_LOCAL_SEPS, 10) ≥ MIN_CANDIDATE_SPACE_WARN` — 不足 → None → Plain
/// (短 local 物理空间不足, 仿真与空间不可兼得, 取空间; 预检 charset_size 用
/// 10 即可: pad 恒 digit, 名字项与 charset 无关).
fn infer_email(real: &str) -> Option<SecretShape> {
    let (real_local_len, real_domain) = parse_email(real)?;
    let total = real.chars().count();
    let (domain, local_len) = if EMAIL_DOMAINS.contains(&real_domain.as_str()) {
        (real_domain, real_local_len)
    } else {
        let fitting: Vec<&str> = EMAIL_DOMAINS
            .iter()
            .copied()
            .filter(|d| d.chars().count() + 2 <= total)
            .collect();
        // fitting 可空 (real 过短放不下任何白名单域, 如 total < 8 = 最短白名单
        // "qq.com" + local 1 + '@') → None (退化 Plain, 其 local 空间也必不足).
        if fitting.is_empty() {
            return None;
        }
        let picked = fitting[(crate::util::hash64(real) % fitting.len() as u64) as usize];
        let local_len = total - 1 - picked.chars().count();
        ((*picked).to_string(), local_len)
    };
    (name_like_space(local_len, EMAIL_LOCAL_SEPS, 10) >= MIN_CANDIDATE_SPACE_WARN)
        .then_some(SecretShape::Email { domain })
}

/// shape 推断 (category + real 形状). `global_prefix` 非空时恒 Plain
/// (用户显式要辨识前缀 = 放弃结构仿真, 见模块头部裁决).
pub(super) fn infer_shape(
    real: &str,
    category: SecretCategory,
    global_prefix: &str,
) -> SecretShape {
    if !global_prefix.is_empty() {
        return SecretShape::Plain;
    }
    // PEM / Email 不 gate category: 形状自证, 归类错误免疫.
    if let Some(pem) = parse_pem(real) {
        return pem;
    }
    if let Some(email) = infer_email(real) {
        return email;
    }
    let n = real.chars().count();
    match category {
        SecretCategory::Token => parse_jwt(real).unwrap_or_default(),
        SecretCategory::ApiKey => find_public_prefix(real)
            .map(|p| SecretShape::PublicPrefixed {
                public_prefix: p.to_string(),
            })
            .unwrap_or_default(),
        SecretCategory::Phone => parse_phone(real)
            .map(|skeleton| SecretShape::Phone { skeleton })
            .unwrap_or_default(),
        // Username gate: name-like 候选空间达标 (real ≥ 7 — 短 username 物理空间
        // 不足, 仿真与空间不可兼得, 取空间; 预检 charset_size 用 10, 同 infer_email).
        SecretCategory::Username => {
            if name_like_space(n, USERNAME_SEPS, 10) >= MIN_CANDIDATE_SPACE_WARN {
                SecretShape::Username
            } else {
                SecretShape::Plain
            }
        }
        _ => SecretShape::Plain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockStrategy;
    use crate::mock::testutil::{TEST_JWT, TEST_PEM, resolved, shape_spec};

    // ─── category-aware shape (结构仿真) ─────────────────────────────────

    #[test]
    fn shape_infer_pem_not_gated_by_category() {
        // 归类错误免疫: PEM 形状自证, 任意 category (含 Other/ApiKey) 都推断 Pem.
        for cat in SecretCategory::ALL.iter().map(|(c, _)| *c) {
            let s = resolved(TEST_PEM, cat);
            assert!(
                matches!(&s.gen_spec.as_ref().unwrap().shape, SecretShape::Pem { .. }),
                "category {cat:?} should still infer Pem"
            );
        }
    }

    #[test]
    fn shape_infer_jwt_gated_by_token_category() {
        assert!(matches!(
            resolved(TEST_JWT, SecretCategory::Token)
                .gen_spec
                .unwrap()
                .shape,
            SecretShape::Jwt { .. }
        ));
        // 非 Token 归类 (映射错误场景) → Plain (归类错误无害).
        for cat in [
            SecretCategory::ApiKey,
            SecretCategory::Other,
            SecretCategory::PrivateKey,
        ] {
            assert_eq!(
                resolved(TEST_JWT, cat).gen_spec.unwrap().shape,
                SecretShape::Plain
            );
        }
    }

    #[test]
    fn shape_infer_public_prefix_gated_by_apikey_and_body_length() {
        let real = "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6";
        assert!(matches!(
            resolved(real, SecretCategory::ApiKey).gen_spec.unwrap().shape,
            SecretShape::PublicPrefixed { public_prefix } if public_prefix == "ghp_"
        ));
        // 非 ApiKey → Plain.
        assert_eq!(
            resolved(real, SecretCategory::Token)
                .gen_spec
                .unwrap()
                .shape,
            SecretShape::Plain
        );
        // body < 8 chars → Plain (前缀保留意义弱).
        assert_eq!(
            resolved("ghp_Ab12", SecretCategory::ApiKey)
                .gen_spec
                .unwrap()
                .shape,
            SecretShape::Plain
        );
    }

    #[test]
    fn shape_infer_global_prefix_forces_plain() {
        // 用户显式辨识前缀 = 放弃结构仿真 (模块头部 "global_prefix 裁决").
        let mut s = MockStrategy::default();
        s.resolve_against(TEST_PEM, SecretCategory::PrivateKey, "sgm_");
        assert_eq!(s.gen_spec.unwrap().shape, SecretShape::Plain);
    }

    // ─── category-aware shape: email / phone / username (issue #410) ──────

    #[test]
    fn shape_infer_email_not_gated_by_category() {
        // 形状自证 (同 PEM 先例): 任意 category (含存量 Other 归类) 都推断 Email.
        let real = "zhang.wei@gmail.com";
        for cat in SecretCategory::ALL.iter().map(|(c, _)| *c) {
            let s = resolved(real, cat);
            assert!(
                matches!(
                    &s.gen_spec.as_ref().unwrap().shape,
                    SecretShape::Email { domain } if domain == "gmail.com"
                ),
                "category {cat:?} should still infer Email (whitelisted domain reused)"
            );
        }
        // 非白名单域: 确定性挑一个放得下的白名单成员 (白名单不含私有域,
        // 挑中的必然 ≠ real 的域).
        let s = resolved("jennifer.liu@corp.example.internal", SecretCategory::Email);
        match &s.gen_spec.unwrap().shape {
            SecretShape::Email { domain } => {
                assert!(
                    EMAIL_DOMAINS.contains(&domain.as_str()),
                    "picked domain {domain:?} must be a whitelisted member"
                );
            }
            other => panic!("expected Email shape, got {other:?}"),
        }
    }

    #[test]
    fn shape_infer_space_fallbacks_to_plain() {
        // ① email real 但 local 极短 (name 空间不足) → Plain.
        assert_eq!(
            resolved("ab@163.com", SecretCategory::Email)
                .gen_spec
                .unwrap()
                .shape,
            SecretShape::Plain
        );
        // ② category=Phone 但 digit 数 < 7 (空间物理边界) → Plain.
        assert_eq!(
            resolved("123456", SecretCategory::Phone)
                .gen_spec
                .unwrap()
                .shape,
            SecretShape::Plain
        );
        // ③ category=Username 但 real 长 4 (name 空间不足) → Plain.
        assert_eq!(
            resolved("abcd", SecretCategory::Username)
                .gen_spec
                .unwrap()
                .shape,
            SecretShape::Plain
        );
    }

    #[test]
    fn find_public_prefix_longest_match_wins() {
        // sk-ant- (Anthropic) 优先于 sk- (OpenAI 系), 防前缀截断.
        let real = "sk-ant-api03-ABCDEFGHIJKLMNOP";
        let s = resolved(real, SecretCategory::ApiKey);
        assert!(matches!(
            s.gen_spec.unwrap().shape,
            SecretShape::PublicPrefixed { public_prefix } if public_prefix == "sk-ant-"
        ));
    }

    /// ALL 完整性 (新变体登记): 9 项 + 新变体的 as_str / serde 名一致. 运行时
    /// as_str↔ALL↔serde 三方一致的全量守卫在 secrets.rs
    /// `secret_category_roundtrip_str` (迭代 ALL, 自动覆盖新变体), 此处钉住
    /// 新变体的存在性与字符串名 (ALL 漏项无编译期守卫).
    #[test]
    fn secret_category_all_covers_email_phone_username() {
        assert_eq!(SecretCategory::ALL.len(), 9);
        let names: Vec<&str> = SecretCategory::ALL.iter().map(|(_, s)| *s).collect();
        for name in ["email", "phone", "username"] {
            assert!(names.contains(&name), "ALL missing {name}");
        }
        // serde lowercase 名 (用户手写 toml / WebUI 词表的 wire 面).
        assert_eq!(
            serde_json::to_string(&SecretCategory::Email).unwrap(),
            "\"email\""
        );
        assert_eq!(
            serde_json::to_string(&SecretCategory::Phone).unwrap(),
            "\"phone\""
        );
        assert_eq!(
            serde_json::to_string(&SecretCategory::Username).unwrap(),
            "\"username\""
        );
    }

    #[test]
    fn parse_pem_rejects_non_standard_label() {
        // 非标准 label (用户可控内容, 如 `-----BEGIN hunter2-password-----`) 不
        // 识别为 PEM — 豁免前提是"信息量为零的公开格式串", 任意 label 不满足.
        let evil = "-----BEGIN hunter2-password-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END hunter2-password-----";
        for cat in SecretCategory::ALL.iter().map(|(c, _)| *c) {
            // 断言 "不识别为 PEM" (非 == Plain: category-aware 推断下非 PEM 串可
            // 得其他形状, 如长串 + Username 标注 → Username — 与本测试意图正交).
            assert!(
                !matches!(
                    resolved(evil, cat).gen_spec.unwrap().shape,
                    SecretShape::Pem { .. }
                ),
                "non-standard label must not infer Pem (category {cat:?})"
            );
        }
        // 标准 label 形态 ([A-Z0-9 ]+, RFC 7468) 正常识别.
        let std = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----";
        assert!(matches!(
            resolved(std, SecretCategory::PrivateKey)
                .gen_spec
                .unwrap()
                .shape,
            SecretShape::Pem { .. }
        ));
    }

    #[test]
    fn parse_pem_rejects_mismatched_and_oversized_labels() {
        // BEGIN/END label 不一致 → 退化 Plain (RFC 7468 要求成对; 拒绝即无豁免,
        // fail-safe).
        let mismatched = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END RSA PRIVATE KEY-----";
        assert_eq!(
            resolved(mismatched, SecretCategory::PrivateKey)
                .gen_spec
                .unwrap()
                .shape,
            SecretShape::Plain
        );
        // label > 64 chars (标准形态上限) → 退化 Plain — 挡 "label 内嵌大写载荷"
        // 的伪 PEM 自伤面.
        let long_label = "A".repeat(65);
        let oversized = format!(
            "-----BEGIN {long_label}-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END {long_label}-----"
        );
        assert_eq!(
            resolved(&oversized, SecretCategory::PrivateKey)
                .gen_spec
                .unwrap()
                .shape,
            SecretShape::Plain
        );
        // validate 手动路径同款收紧: label 一致但超长 → Err.
        let spec = shape_spec(
            SecretShape::Pem {
                header_line: format!("-----BEGIN {long_label}-----"),
                footer_line: format!("-----END {long_label}-----"),
                body_line_lens: vec![8],
            },
            (200, 200),
        );
        let err = spec.validate().unwrap_err();
        assert!(err.contains("standard PEM label form"), "{err}");
    }
}
