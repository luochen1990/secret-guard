//! mock 子模块测试共享 helper (被 ≥2 个测试文件用到的构造器/样本常量).
//! 单文件私用 helper 留在各自 tests mod 内, 不在此处集中.
//! 编译期由 mod.rs 的 `#[cfg(test)] mod testutil;` 声明处门控 (全仓惯例).

use super::MockStrategy;
use super::shape::{SecretCategory, SecretShape};
use super::spec::{Charset, GenSpec};

/// 构造仅含 n 个自定义字符的 charset (其余全关).
pub(crate) fn charset_of(n_chars: &str) -> Charset {
    Charset {
        other: n_chars.chars().collect(),
        ..Default::default()
    }
}

/// 测试用 PEM 样本 (OpenSSH format 形状: BEGIN/END 边界 + 2 行 b64 body).
pub(crate) const TEST_PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn\nNhAAAAAwEAAQAAAQEAtc0vLB3n6e5h8xNB7FJ7dX08ZD7kWrvFarcOeSNBjSM=\n-----END OPENSSH PRIVATE KEY-----";
/// 测试用 JWT 样本 (三段 b64url, 段长 36/27/43).
pub(crate) const TEST_JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

/// resolve 辅助: Auto + 无用户 gen → infer (生产路径同型).
pub(crate) fn resolved(real: &str, category: SecretCategory) -> MockStrategy {
    let mut s = MockStrategy::default();
    s.resolve_against(real, category, "");
    s
}

/// validate 组测试共用的 GenSpec 构造: 空前缀 + lowercase/digits charset +
/// 指定 shape/length_range.
pub(crate) fn shape_spec(shape: SecretShape, len: (usize, usize)) -> GenSpec {
    GenSpec {
        prefix: String::new(),
        charset: Charset {
            lowercase: true,
            digits: true,
            ..Default::default()
        },
        length_range: len,
        shape,
    }
}
