//! C ABI（版本 1）。任何入口都不允许 panic 越过边界。

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::{ptr, slice};

use crate::cipher::Cipher;
use crate::ekey::MAX_EKEY_LEN;
use crate::{ekey, footer, Error};

const ABI_VERSION: u32 = 1;
const OK: i32 = 0;
const INTERNAL_ERROR: i32 = -1;

/// 打开后只读，可被多个线程并发使用。
pub struct Session(Cipher);

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Session>();
};

#[no_mangle]
pub extern "C" fn mdc_abi_version() -> u32 {
    ABI_VERSION
}

/// 失败返回空指针，`err` 非空时写入错误码。
///
/// # Safety
/// `ekey` 须指向 `ekey_len` 个可读字节，`err` 须为空或可写。
#[no_mangle]
pub unsafe extern "C" fn mdc_session_open(
    ekey: *const u8,
    ekey_len: usize,
    err: *mut i32,
) -> *mut Session {
    let result = catch_unwind(|| {
        if ekey.is_null() {
            return Err(Error::InvalidArgument);
        }
        if ekey_len > MAX_EKEY_LEN {
            return Err(Error::KeyLength);
        }
        // SAFETY: 非空且长度受限，可读性由调用方保证
        let ekey = unsafe { slice::from_raw_parts(ekey, ekey_len) };
        ekey::derive_key(ekey).map(|key| Box::new(Session(Cipher::new(key))))
    });
    let (session, code) = match result {
        Ok(Ok(session)) => (Box::into_raw(session), OK),
        Ok(Err(error)) => (ptr::null_mut(), error as i32),
        Err(_) => (ptr::null_mut(), INTERNAL_ERROR),
    };
    if !err.is_null() {
        // SAFETY: 调用方保证 err 可写
        unsafe { err.write(code) };
    }
    session
}

/// 按文件绝对偏移原地解密，返回 0 表示成功。
///
/// # Safety
/// `session` 须为空或来自 `mdc_session_open` 且未关闭，`buf` 须指向 `len` 个可写字节。
#[no_mangle]
pub unsafe extern "C" fn mdc_session_decrypt(
    session: *mut Session,
    offset: u64,
    buf: *mut u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: 调用方保证句柄有效
        let Some(session) = (unsafe { session.as_ref() }) else {
            return Error::InvalidArgument as i32;
        };
        if buf.is_null() || len > isize::MAX as usize || offset.checked_add(len as u64).is_none() {
            return Error::InvalidArgument as i32;
        }
        // SAFETY: 非空且长度合法，可写性由调用方保证
        let buf = unsafe { slice::from_raw_parts_mut(buf, len) };
        session.0.decrypt(offset, buf);
        OK
    }))
    .unwrap_or(INTERNAL_ERROR)
}

/// 返回音频实际长度，参数非法时返回负的错误码。
///
/// # Safety
/// `session` 须为空或有效句柄，`tail` 须指向 `tail_len` 个可读字节（长度为 0 时可为空）。
#[no_mangle]
pub unsafe extern "C" fn mdc_audio_length(
    session: *mut Session,
    file_size: u64,
    tail: *const u8,
    tail_len: usize,
) -> i64 {
    let invalid = -(Error::InvalidArgument as i64);
    catch_unwind(|| {
        if session.is_null()
            || (tail.is_null() && tail_len > 0)
            || tail_len > isize::MAX as usize
            || tail_len as u64 > file_size
            || i64::try_from(file_size).is_err()
        {
            return invalid;
        }
        let tail = if tail_len == 0 {
            &[]
        } else {
            // SAFETY: 非空且长度合法，可读性由调用方保证
            unsafe { slice::from_raw_parts(tail, tail_len) }
        };
        footer::audio_length(file_size, tail) as i64
    })
    .unwrap_or(i64::from(INTERNAL_ERROR))
}

/// 空指针忽略。
///
/// # Safety
/// `session` 只能关闭一次，且关闭时不能有并发调用。
#[no_mangle]
pub unsafe extern "C" fn mdc_session_close(session: *mut Session) {
    if !session.is_null() {
        // SAFETY: 指针来自 Box::into_raw 且未释放
        let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(session) })));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{base64_encode, ekey_v1, ekey_v2, sample_key};

    fn open(ekey: &[u8]) -> (*mut Session, i32) {
        let mut err = 99;
        // SAFETY: 指针与长度来自同一切片
        let session = unsafe { mdc_session_open(ekey.as_ptr(), ekey.len(), &mut err) };
        (session, err)
    }

    #[test]
    fn decrypts_through_c_abi() {
        assert_eq!(mdc_abi_version(), 1);
        for ekey in [ekey_v1(&sample_key(256)), ekey_v2(&sample_key(512))] {
            let (session, err) = open(ekey.as_bytes());
            assert_eq!(err, 0);
            assert!(!session.is_null());

            let plain: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
            let mut data = plain.clone();
            // SAFETY: 句柄有效，缓冲区来自切片
            unsafe {
                assert_eq!(
                    mdc_session_decrypt(session, 0, data.as_mut_ptr(), data.len()),
                    0
                );
                assert_ne!(data, plain);
                let tail = &mut data[7000..];
                assert_eq!(
                    mdc_session_decrypt(session, 7000, tail.as_mut_ptr(), tail.len()),
                    0
                );
                assert_eq!(data[7000..], plain[7000..]);
                assert_eq!(mdc_audio_length(session, 20_000, ptr::null(), 0), 20_000);
                assert_eq!(
                    mdc_audio_length(session, 20_000, plain.as_ptr(), 8192),
                    20_000
                );
                mdc_session_close(session);
            }
        }
    }

    #[test]
    fn session_is_shareable_across_threads() {
        let (session, _) = open(ekey_v1(&sample_key(512)).as_bytes());
        let address = session as usize;
        let decrypt = move || {
            let mut data = vec![0u8; 12_000];
            // SAFETY: 线程结束前句柄不关闭
            let code = unsafe {
                mdc_session_decrypt(address as *mut Session, 100, data.as_mut_ptr(), data.len())
            };
            assert_eq!(code, 0);
            data
        };
        let workers: Vec<_> = (0..4).map(|_| std::thread::spawn(decrypt)).collect();
        let expected = decrypt();
        for worker in workers {
            assert_eq!(worker.join().unwrap(), expected);
        }
        // SAFETY: 所有线程已结束
        unsafe { mdc_session_close(session) };
    }

    #[test]
    fn open_reports_error_codes() {
        let corrupted = base64_encode(&[0x5a; 40]);
        let broken_v2 = base64_encode(b"QQMusic EncV2,Key:broken");
        for (ekey, code) in [
            ("!!!!", 1),
            (broken_v2.as_str(), 2),
            ("aGk=", 3),
            (corrupted.as_str(), 4),
            ("", 5),
        ] {
            assert_eq!(open(ekey.as_bytes()), (ptr::null_mut(), code), "{ekey}");
        }
        assert_eq!(open(&vec![b'A'; 9000]), (ptr::null_mut(), 3));
        // SAFETY: 验证空指针分支
        unsafe {
            let mut err = 0;
            assert!(mdc_session_open(ptr::null(), 10, &mut err).is_null());
            assert_eq!(err, 6);
            assert!(mdc_session_open(ptr::null(), 0, ptr::null_mut()).is_null());
        }
    }

    #[test]
    fn rejects_invalid_arguments() {
        let (session, _) = open(ekey_v1(&sample_key(256)).as_bytes());
        let mut data = [0u8; 16];
        let buf = data.as_mut_ptr();
        // SAFETY: 非法参数在解引用前被拒绝
        unsafe {
            assert_eq!(mdc_session_decrypt(ptr::null_mut(), 0, buf, 16), 6);
            assert_eq!(mdc_session_decrypt(session, 0, ptr::null_mut(), 16), 6);
            assert_eq!(mdc_session_decrypt(session, u64::MAX, buf, 16), 6);
            assert_eq!(mdc_session_decrypt(session, 0, buf, usize::MAX), 6);
            assert_eq!(mdc_session_decrypt(session, 0, buf, 0), 0);
            assert_eq!(mdc_audio_length(ptr::null_mut(), 16, buf, 16), -6);
            assert_eq!(mdc_audio_length(session, 16, ptr::null(), 16), -6);
            assert_eq!(mdc_audio_length(session, 8, buf, 16), -6);
            assert_eq!(mdc_audio_length(session, u64::MAX, buf, 16), -6);
            mdc_session_close(session);
            mdc_session_close(ptr::null_mut());
        }
        assert_eq!(data, [0; 16]);
    }
}
