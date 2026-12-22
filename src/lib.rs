//! QMC2 按偏移解密组件，对外仅暴露 C ABI 与 Android JNI。
//!
//! 算法思路来源于公开研究（unlock-music、qmc2-rust 及其衍生实现）。

mod base64;
mod cipher;
mod ekey;
pub mod ffi;
mod footer;
#[cfg(any(target_os = "android", test))]
mod jni;
mod tea;
#[cfg(test)]
mod testutil;

/// 取值与宿主约定的错误码一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
enum Error {
    Base64 = 1,
    V2Unwrap = 2,
    KeyLength = 3,
    TeaPadding = 4,
    EmptyKey = 5,
    InvalidArgument = 6,
}
