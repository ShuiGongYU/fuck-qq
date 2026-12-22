//! 识别加密文件尾部的附加数据，得到音频实际长度。

use crate::ekey;

const MUSICEX_MAGIC: &[u8] = b"musicex\0";
/// 尺寸(4) + 版本(4) + 魔数(8)
const MUSICEX_TRAILER: u64 = 16;
const MAX_EMBEDDED_KEY: usize = 0x1000;

/// 未识别或数据不足以确认时返回 `file_size`。
pub(crate) fn audio_length(file_size: u64, tail: &[u8]) -> u64 {
    footer_length(file_size, tail).map_or(file_size, |len| file_size - len)
}

fn footer_length(file_size: u64, tail: &[u8]) -> Option<u64> {
    let length = if tail.ends_with(MUSICEX_MAGIC) {
        musicex_length(tail)?
    } else if tail.ends_with(b"QTag") || tail.ends_with(b"STag") {
        tagged_length(tail)?
    } else {
        embedded_key_length(tail)?
    };
    (length <= file_size).then_some(length)
}

fn musicex_length(tail: &[u8]) -> Option<u64> {
    let start = tail.len().checked_sub(MUSICEX_TRAILER as usize)?;
    let size = u32::from_le_bytes(tail[start..start + 4].try_into().ok()?);
    Some(u64::from(size)).filter(|&size| size >= MUSICEX_TRAILER)
}

/// QTag / STag：元数据 + 大端长度(4) + 标记(4)。
fn tagged_length(tail: &[u8]) -> Option<u64> {
    let start = tail.len().checked_sub(8)?;
    let size = u32::from_be_bytes(tail[start..start + 4].try_into().ok()?);
    (size > 0).then(|| u64::from(size) + 8)
}

/// V1：密钥区 + 小端长度(4)。密钥区须能派生出密钥，否则视为音频数据。
fn embedded_key_length(tail: &[u8]) -> Option<u64> {
    let end = tail.len().checked_sub(4)?;
    let size = u32::from_le_bytes(tail[end..].try_into().ok()?) as usize;
    if size > MAX_EMBEDDED_KEY {
        return None;
    }
    let area = &tail[end.checked_sub(size)?..end];
    let valid = ekey::derive_key(area).is_ok() || ekey::derive_from_decoded(area).is_ok();
    valid.then_some(size as u64 + 4)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{ekey_v1, ekey_v2, sample_key};

    const AUDIO: usize = 10_000;

    fn file_with(footer: &[u8]) -> Vec<u8> {
        let mut file = vec![0xa7u8; AUDIO];
        file.extend_from_slice(footer);
        file
    }

    fn length_of(file: &[u8]) -> u64 {
        let tail = &file[file.len().saturating_sub(8192)..];
        audio_length(file.len() as u64, tail)
    }

    fn musicex(size: u32) -> Vec<u8> {
        let mut footer = vec![0u8; 192 - 16];
        footer.extend_from_slice(&size.to_le_bytes());
        footer.extend_from_slice(&1u32.to_le_bytes());
        footer.extend_from_slice(MUSICEX_MAGIC);
        footer
    }

    fn tagged(tag: &[u8], meta: &[u8]) -> Vec<u8> {
        [meta, &(meta.len() as u32).to_be_bytes(), tag].concat()
    }

    fn embedded(area: &[u8]) -> Vec<u8> {
        [area, &(area.len() as u32).to_le_bytes()].concat()
    }

    #[test]
    fn recognizes_known_footers() {
        let key = sample_key(512);
        let blob = crate::base64::decode(ekey_v1(&key).as_bytes()).unwrap();
        for footer in [
            musicex(192),
            tagged(b"QTag", b"ZWtleQ==,123456,2"),
            tagged(b"STag", b"123456,2,002abcDEF"),
            embedded(ekey_v1(&sample_key(256)).as_bytes()),
            embedded(ekey_v1(&key).as_bytes()),
            embedded(ekey_v2(&key).as_bytes()),
            embedded(format!("{}\0\0", ekey_v1(&key)).as_bytes()),
            embedded(&blob),
        ] {
            assert_eq!(length_of(&file_with(&footer)), AUDIO as u64);
        }
    }

    #[test]
    fn keeps_full_size_without_footer() {
        for footer in [
            Vec::new(),
            embedded(&[0x11; 64]),
            embedded(b""),
            musicex(8),
            musicex(u32::MAX),
            tagged(b"QTag", b""),
            [u32::MAX.to_be_bytes().as_slice(), b"STag"].concat(),
        ] {
            let file = file_with(&footer);
            assert_eq!(length_of(&file), file.len() as u64);
        }
    }

    #[test]
    fn short_input_never_panics() {
        for tail in [
            &b""[..],
            b"a",
            b"QTag",
            b"STag",
            b"musicex\0",
            &[1, 0, 0, 0],
        ] {
            assert_eq!(audio_length(tail.len() as u64, tail), tail.len() as u64);
        }
    }

    #[test]
    fn truncated_key_area_is_ignored() {
        let file = file_with(&embedded(ekey_v1(&sample_key(512)).as_bytes()));
        assert_eq!(
            audio_length(file.len() as u64, &file[file.len() - 64..]),
            file.len() as u64
        );
    }
}
