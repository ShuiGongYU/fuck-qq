//! 宿主类 `NativeDecryptBridge` 的 JNI 入口。

use std::cell::Cell;
use std::ffi::c_void;

use crate::ekey::MAX_EKEY_LEN;
use crate::ffi::{self, Session};
use crate::Error;

/// 与宿主读取尾部的上限一致。
const TAIL_PROBE_BYTES: usize = 8192;
const CHUNK: usize = 64 * 1024;

type JInt = i32;
type JLong = i64;
type JObject = *mut c_void;
type JByteArray = *mut c_void;
type Env = *mut *const NativeInterface;

/// `JNINativeInterface` 函数表，仅声明用到的项，其余按 jni.h 顺序占位。
#[repr(C)]
pub(crate) struct NativeInterface {
    before_array_length: [*const c_void; 171],
    get_array_length: unsafe extern "system" fn(Env, JByteArray) -> JInt,
    before_get_region: [*const c_void; 28],
    get_byte_array_region: unsafe extern "system" fn(Env, JByteArray, JInt, JInt, *mut i8),
    before_set_region: [*const c_void; 7],
    set_byte_array_region: unsafe extern "system" fn(Env, JByteArray, JInt, JInt, *const i8),
}

thread_local! {
    static LAST_OPEN_ERROR: Cell<JInt> = const { Cell::new(0) };
}

/// # Safety
/// `env` 须为当前线程的 JNIEnv，`array` 须为非空 byte[]。
unsafe fn array_len(env: Env, array: JByteArray) -> usize {
    usize::try_from(((**env).get_array_length)(env, array)).unwrap_or(0)
}

/// # Safety
/// 同 `array_len`，且 `start + out.len()` 不超过数组长度。
unsafe fn read_region(env: Env, array: JByteArray, start: usize, out: &mut [u8]) {
    ((**env).get_byte_array_region)(
        env,
        array,
        start as JInt,
        out.len() as JInt,
        out.as_mut_ptr().cast(),
    );
}

#[no_mangle]
pub extern "system" fn Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_abiVersion(
    _env: Env,
    _this: JObject,
) -> JInt {
    ffi::mdc_abi_version() as JInt
}

/// # Safety
/// 仅由 JVM 调用。
#[no_mangle]
pub unsafe extern "system" fn Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_open(
    env: Env,
    _this: JObject,
    ekey: JByteArray,
) -> JLong {
    let (handle, error) = if env.is_null() || ekey.is_null() {
        (0, Error::InvalidArgument as JInt)
    } else {
        let len = array_len(env, ekey);
        if len > MAX_EKEY_LEN {
            (0, Error::KeyLength as JInt)
        } else {
            let mut bytes = vec![0u8; len];
            read_region(env, ekey, 0, &mut bytes);
            let mut error = 0;
            let session = ffi::mdc_session_open(bytes.as_ptr(), bytes.len(), &mut error);
            (session as JLong, error)
        }
    };
    LAST_OPEN_ERROR.with(|last| last.set(error));
    handle
}

#[no_mangle]
pub extern "system" fn Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_lastOpenError(
    _env: Env,
    _this: JObject,
) -> JInt {
    LAST_OPEN_ERROR.with(Cell::get)
}

/// # Safety
/// `handle` 须为 0 或 `open` 返回且未关闭的值。
#[no_mangle]
pub unsafe extern "system" fn Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_decrypt(
    env: Env,
    _this: JObject,
    handle: JLong,
    offset: JLong,
    buf: JByteArray,
    off: JInt,
    len: JInt,
) -> JInt {
    let invalid = Error::InvalidArgument as JInt;
    if env.is_null() || buf.is_null() || handle == 0 {
        return invalid;
    }
    let (Ok(mut offset), Ok(mut start), Ok(len)) = (
        u64::try_from(offset),
        usize::try_from(off),
        usize::try_from(len),
    ) else {
        return invalid;
    };
    let end = match start.checked_add(len) {
        Some(end) if end <= array_len(env, buf) => end,
        _ => return invalid,
    };
    let mut chunk = vec![0u8; len.min(CHUNK)];
    while start < end {
        let size = chunk.len().min(end - start);
        let part = &mut chunk[..size];
        read_region(env, buf, start, part);
        let code =
            ffi::mdc_session_decrypt(handle as *mut Session, offset, part.as_mut_ptr(), size);
        if code != 0 {
            return code;
        }
        ((**env).set_byte_array_region)(
            env,
            buf,
            start as JInt,
            size as JInt,
            part.as_ptr().cast(),
        );
        start += size;
        offset += size as u64;
    }
    0
}

/// # Safety
/// `handle` 须为 0 或 `open` 返回且未关闭的值。
#[no_mangle]
pub unsafe extern "system" fn Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_audioLength(
    env: Env,
    _this: JObject,
    handle: JLong,
    file_size: JLong,
    tail: JByteArray,
) -> JLong {
    let invalid = -(Error::InvalidArgument as JLong);
    let Ok(file_size) = u64::try_from(file_size) else {
        return invalid;
    };
    if env.is_null() || tail.is_null() || handle == 0 {
        return invalid;
    }
    let len = array_len(env, tail);
    let mut bytes = vec![0u8; len.min(TAIL_PROBE_BYTES)];
    read_region(env, tail, len - bytes.len(), &mut bytes);
    ffi::mdc_audio_length(
        handle as *mut Session,
        file_size,
        bytes.as_ptr(),
        bytes.len(),
    )
}

/// # Safety
/// `handle` 须为 0 或 `open` 返回且未关闭的值。
#[no_mangle]
pub unsafe extern "system" fn Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_close(
    _env: Env,
    _this: JObject,
    handle: JLong,
) {
    ffi::mdc_session_close(handle as *mut Session);
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};
    use std::ptr;

    use super::*;
    use crate::testutil::{ekey_v1, sample_key};

    // 假 JVM：jbyteArray 实为 Vec<u8> 指针
    unsafe extern "system" fn fake_length(_: Env, array: JByteArray) -> JInt {
        (*array.cast::<Vec<u8>>()).len() as JInt
    }

    unsafe extern "system" fn fake_get(
        _: Env,
        array: JByteArray,
        start: JInt,
        len: JInt,
        out: *mut i8,
    ) {
        let array = &*array.cast::<Vec<u8>>();
        let region = &array[start as usize..(start + len) as usize];
        ptr::copy_nonoverlapping(region.as_ptr(), out.cast(), region.len());
    }

    unsafe extern "system" fn fake_set(
        _: Env,
        array: JByteArray,
        start: JInt,
        len: JInt,
        input: *const i8,
    ) {
        let array = &mut *array.cast::<Vec<u8>>();
        let region = &mut array[start as usize..(start + len) as usize];
        ptr::copy_nonoverlapping(input.cast(), region.as_mut_ptr(), region.len());
    }

    fn table() -> NativeInterface {
        NativeInterface {
            before_array_length: [ptr::null(); 171],
            get_array_length: fake_length,
            before_get_region: [ptr::null(); 28],
            get_byte_array_region: fake_get,
            before_set_region: [ptr::null(); 7],
            set_byte_array_region: fake_set,
        }
    }

    fn array(data: &mut Vec<u8>) -> JByteArray {
        ptr::from_mut(data).cast()
    }

    #[test]
    fn table_offsets_match_jni_h() {
        let slot = size_of::<*const c_void>();
        assert_eq!(offset_of!(NativeInterface, get_array_length), 171 * slot);
        assert_eq!(
            offset_of!(NativeInterface, get_byte_array_region),
            200 * slot
        );
        assert_eq!(
            offset_of!(NativeInterface, set_byte_array_region),
            208 * slot
        );
    }

    #[test]
    fn bridge_decrypts_requested_region_only() {
        let table = table();
        let mut table_ptr: *const NativeInterface = &table;
        let env: Env = &mut table_ptr;
        let this = ptr::null_mut();
        let mut ekey = ekey_v1(&sample_key(512)).into_bytes();
        let mut data = vec![0u8; CHUNK * 2 + 100];
        let mut whole = vec![0u8; data.len()];
        // SAFETY: 假 env 与数组在调用期间有效
        unsafe {
            let handle = Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_open(
                env,
                this,
                array(&mut ekey),
            );
            assert_ne!(handle, 0);
            assert_eq!(
                Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_lastOpenError(
                    env, this
                ),
                0
            );
            ffi::mdc_session_decrypt(
                handle as *mut Session,
                5000,
                whole.as_mut_ptr(),
                whole.len(),
            );

            let len = data.len() as JInt - 20;
            let decrypt = Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_decrypt;
            assert_eq!(
                decrypt(env, this, handle, 5000, array(&mut data), 10, len),
                0
            );
            assert_eq!(data[10..10 + len as usize], whole[..len as usize]);
            assert!(data[..10]
                .iter()
                .chain(&data[10 + len as usize..])
                .all(|&b| b == 0));

            for (offset, off, len) in [(-1, 0, 1), (0, -1, 1), (0, 0, -1), (0, 1, JInt::MAX)] {
                assert_eq!(
                    decrypt(env, this, handle, offset, array(&mut data), off, len),
                    6
                );
            }
            assert_eq!(decrypt(env, this, 0, 0, array(&mut data), 0, 1), 6);
            assert_eq!(decrypt(env, this, handle, 0, ptr::null_mut(), 0, 1), 6);

            let audio_length =
                Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_audioLength;
            let mut tail = vec![0u8; 9000];
            tail.extend_from_slice(&192u32.to_le_bytes());
            tail.extend_from_slice(&1u32.to_le_bytes());
            tail.extend_from_slice(b"musicex\0");
            assert_eq!(
                audio_length(env, this, handle, 50_000, array(&mut tail)),
                49_808
            );
            assert_eq!(audio_length(env, this, handle, -1, array(&mut tail)), -6);
            assert_eq!(audio_length(env, this, handle, 50_000, ptr::null_mut()), -6);

            Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_close(
                env, this, handle,
            );
        }
    }

    #[test]
    fn bridge_records_open_error() {
        let table = table();
        let mut table_ptr: *const NativeInterface = &table;
        let env: Env = &mut table_ptr;
        let this = ptr::null_mut();
        let open = Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_open;
        let last_error =
            Java_com_lin0721_linmusic_core_player_decrypt_NativeDecryptBridge_lastOpenError;
        // SAFETY: 假 env 与数组在调用期间有效
        unsafe {
            for (mut ekey, code) in [(b"!!!!".to_vec(), 1), (vec![b'A'; 9000], 3)] {
                assert_eq!(open(env, this, array(&mut ekey)), 0);
                assert_eq!(last_error(env, this), code);
            }
            assert_eq!(open(env, this, ptr::null_mut()), 0);
            assert_eq!(last_error(env, this), 6);
        }
    }
}
