use crate::{base64, tea, Error};

pub(crate) const MAX_EKEY_LEN: usize = 8192;
pub(crate) const V2_PREFIX: &[u8] = b"QQMusic EncV2,Key:";
pub(crate) const V2_OUTER_KEY: &[u8; 16] = b"386ZJY!@#*$%^&)(";
pub(crate) const V2_INNER_KEY: &[u8; 16] = b"**#!(#$%&^a1cZ,T";
/// 公开实现中由 `|tan(106 + i * 0.1)| * 100` 生成，固化以避开浮点差异。
const V1_SIMPLE_KEY: [u8; 8] = [0x69, 0x56, 0x46, 0x38, 0x2b, 0x20, 0x15, 0x0b];
const HEADER_LEN: usize = 8;

pub(crate) fn v1_tea_key(header: &[u8]) -> [u8; 16] {
    let mut key = [0u8; 16];
    let pairs = key.as_chunks_mut::<2>().0;
    for (pair, (&simple, &byte)) in pairs.iter_mut().zip(V1_SIMPLE_KEY.iter().zip(header)) {
        *pair = [simple, byte];
    }
    key
}

fn trim(ekey: &[u8]) -> &[u8] {
    let end = ekey
        .iter()
        .rposition(|&b| b != 0 && !b.is_ascii_whitespace())
        .map_or(0, |last| last + 1);
    &ekey[..end]
}

/// 由 Base64 文本形式的 ekey 派生流密钥。
pub(crate) fn derive_key(ekey: &[u8]) -> Result<Vec<u8>, Error> {
    if ekey.len() > MAX_EKEY_LEN {
        return Err(Error::KeyLength);
    }
    let text = trim(ekey);
    if text.is_empty() {
        return Err(Error::EmptyKey);
    }
    derive_from_decoded(&base64::decode(text).ok_or(Error::Base64)?)
}

pub(crate) fn derive_from_decoded(decoded: &[u8]) -> Result<Vec<u8>, Error> {
    match decoded.strip_prefix(V2_PREFIX) {
        Some(wrapped) => derive_v1(&unwrap_v2(wrapped).ok_or(Error::V2Unwrap)?),
        None => derive_v1(decoded),
    }
}

fn unwrap_v2(wrapped: &[u8]) -> Option<Vec<u8>> {
    let outer = tea::decrypt(wrapped, V2_OUTER_KEY)?;
    let inner = tea::decrypt(&outer, V2_INNER_KEY)?;
    base64::decode(trim(&inner))
}

fn derive_v1(raw: &[u8]) -> Result<Vec<u8>, Error> {
    if raw.is_empty() {
        return Err(Error::EmptyKey);
    }
    if raw.len() < HEADER_LEN + 2 * tea::BLOCK || !raw.len().is_multiple_of(tea::BLOCK) {
        return Err(Error::KeyLength);
    }
    let (header, body) = raw.split_at(HEADER_LEN);
    let body = tea::decrypt(body, &v1_tea_key(header)).ok_or(Error::TeaPadding)?;
    Ok([header, &body].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{base64_encode, ekey_v1, ekey_v2, sample_key, tea_encrypt};

    #[test]
    fn matches_public_v1_vector() {
        // 来自 jixunmoe/qmc2-rust 的公开向量
        let ekey = b"VGhpcyBpcyBHFWEh4cjZ1Vi7rJ56XeoPlqGM1sxBGPg7mt89umKclFBr9iqfmFdS";
        assert_eq!(
            derive_key(ekey).unwrap(),
            b"This is a test key for test purpose :D"
        );
    }

    #[test]
    fn derives_v1_and_v2() {
        for len in [16, 256, 300, 301, 512] {
            let key = sample_key(len);
            assert_eq!(derive_key(ekey_v1(&key).as_bytes()).unwrap(), key);
            assert_eq!(derive_key(ekey_v2(&key).as_bytes()).unwrap(), key);
        }
    }

    #[test]
    fn ignores_trailing_nul_and_newline() {
        let key = sample_key(64);
        let padded = format!("{}\n\0\0", ekey_v1(&key));
        assert_eq!(derive_key(padded.as_bytes()).unwrap(), key);
    }

    #[test]
    fn reports_each_failure() {
        assert_eq!(derive_key(b""), Err(Error::EmptyKey));
        assert_eq!(derive_key(b"\0\0"), Err(Error::EmptyKey));
        assert_eq!(derive_key(b"!!!!"), Err(Error::Base64));
        assert_eq!(derive_key(b"aGk="), Err(Error::KeyLength));
        assert_eq!(
            derive_key(&vec![b'A'; MAX_EKEY_LEN + 4]),
            Err(Error::KeyLength)
        );
        let corrupted = base64_encode(&[0x5a; 40]);
        assert_eq!(derive_key(corrupted.as_bytes()), Err(Error::TeaPadding));
        let broken_v2 = base64_encode(&[V2_PREFIX, &[0x5a; 32]].concat());
        assert_eq!(derive_key(broken_v2.as_bytes()), Err(Error::V2Unwrap));
        let bad_inner = tea_encrypt(&tea_encrypt(b"!!!!", V2_INNER_KEY), V2_OUTER_KEY);
        let bad_inner = base64_encode(&[V2_PREFIX, &bad_inner].concat());
        assert_eq!(derive_key(bad_inner.as_bytes()), Err(Error::V2Unwrap));
    }
}
