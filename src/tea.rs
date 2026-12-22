//! QQ 变体 TEA-CBC：16 轮、大端、零 IV。
//! 明文布局为 填充长度(1) + 填充(0..=7) + 盐(2) + 正文 + 零(7)。

pub(crate) const BLOCK: usize = 8;
pub(crate) const DELTA: u32 = 0x9e37_79b9;
pub(crate) const ROUNDS: u32 = 16;
pub(crate) const SALT_LEN: usize = 2;
pub(crate) const ZERO_LEN: usize = 7;

pub(crate) fn key_words(key: &[u8; 16]) -> [u32; 4] {
    let key = u128::from_be_bytes(*key);
    [96, 64, 32, 0].map(|shift| (key >> shift) as u32)
}

fn decrypt_block(block: u64, key: &[u32; 4]) -> u64 {
    let mut y = (block >> 32) as u32;
    let mut z = block as u32;
    let mut sum = DELTA.wrapping_mul(ROUNDS);
    for _ in 0..ROUNDS {
        z = z.wrapping_sub(
            (y << 4).wrapping_add(key[2]) ^ y.wrapping_add(sum) ^ (y >> 5).wrapping_add(key[3]),
        );
        y = y.wrapping_sub(
            (z << 4).wrapping_add(key[0]) ^ z.wrapping_add(sum) ^ (z >> 5).wrapping_add(key[1]),
        );
        sum = sum.wrapping_sub(DELTA);
    }
    (u64::from(y) << 32) | u64::from(z)
}

/// 长度或尾部零校验不通过时返回 `None`。
pub(crate) fn decrypt(data: &[u8], key: &[u8; 16]) -> Option<Vec<u8>> {
    if data.len() < 2 * BLOCK || !data.len().is_multiple_of(BLOCK) {
        return None;
    }
    let words = key_words(key);
    let mut plain = Vec::with_capacity(data.len());
    let mut state = 0u64;
    let mut previous = 0u64;
    for &chunk in data.as_chunks::<BLOCK>().0 {
        let cipher = u64::from_be_bytes(chunk);
        state = decrypt_block(state ^ cipher, &words);
        plain.extend_from_slice(&(state ^ previous).to_be_bytes());
        previous = cipher;
    }
    let start = 1 + usize::from(plain[0] & 7) + SALT_LEN;
    let end = plain.len() - ZERO_LEN;
    if start > end || plain[end..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(plain[start..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::tea_encrypt;

    #[test]
    fn roundtrips_every_padding_length() {
        let key = *b"0123456789abcdef";
        for len in 0..64 {
            let body: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
            assert_eq!(decrypt(&tea_encrypt(&body, &key), &key), Some(body));
        }
    }

    #[test]
    fn rejects_bad_length_truncation_and_wrong_key() {
        let key = [1u8; 16];
        assert_eq!(decrypt(&[0; 8], &key), None);
        assert_eq!(decrypt(&[0; 17], &key), None);
        let cipher = tea_encrypt(&[0; 7], &key);
        assert_eq!(decrypt(&cipher[..16], &key), None);
        assert_eq!(decrypt(&cipher, &[2; 16]), None);
    }
}
