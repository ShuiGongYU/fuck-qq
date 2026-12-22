//! 测试专用：按解密算法的逆过程构造样本。

use crate::ekey::{v1_tea_key, V2_INNER_KEY, V2_OUTER_KEY, V2_PREFIX};
use crate::tea::{key_words, BLOCK, DELTA, ROUNDS, SALT_LEN, ZERO_LEN};

fn encrypt_block(block: u64, key: &[u32; 4]) -> u64 {
    let mut y = (block >> 32) as u32;
    let mut z = block as u32;
    let mut sum = 0u32;
    for _ in 0..ROUNDS {
        sum = sum.wrapping_add(DELTA);
        y = y.wrapping_add(
            (z << 4).wrapping_add(key[0]) ^ z.wrapping_add(sum) ^ (z >> 5).wrapping_add(key[1]),
        );
        z = z.wrapping_add(
            (y << 4).wrapping_add(key[2]) ^ y.wrapping_add(sum) ^ (y >> 5).wrapping_add(key[3]),
        );
    }
    (u64::from(y) << 32) | u64::from(z)
}

pub(crate) fn tea_encrypt(body: &[u8], key: &[u8; 16]) -> Vec<u8> {
    let padding = (BLOCK - (body.len() + 1 + SALT_LEN + ZERO_LEN) % BLOCK) % BLOCK;
    let mut plain = vec![0xa0 | padding as u8];
    plain.resize(1 + padding + SALT_LEN, 0x3c);
    plain.extend_from_slice(body);
    plain.resize(plain.len() + ZERO_LEN, 0);

    let words = key_words(key);
    let mut output = Vec::with_capacity(plain.len());
    let mut state = 0u64;
    let mut previous = 0u64;
    for &chunk in plain.as_chunks::<BLOCK>().0 {
        let next_state = u64::from_be_bytes(chunk) ^ previous;
        previous = encrypt_block(next_state, &words) ^ state;
        state = next_state;
        output.extend_from_slice(&previous.to_be_bytes());
    }
    output
}

pub(crate) fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::new();
    for chunk in data.chunks(3) {
        let mut group = [0u8; 4];
        group[1..1 + chunk.len()].copy_from_slice(chunk);
        let value = u32::from_be_bytes(group);
        for index in 0..4 {
            if index <= chunk.len() {
                output.push(char::from(
                    ALPHABET[(value >> (18 - 6 * index)) as usize & 63],
                ));
            } else {
                output.push('=');
            }
        }
    }
    output
}

/// 不含零字节的确定性密钥。
pub(crate) fn sample_key(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 47 + 11) % 255 + 1) as u8).collect()
}

fn v1_blob(key: &[u8]) -> Vec<u8> {
    let (header, body) = key.split_at(8);
    [header, &tea_encrypt(body, &v1_tea_key(header))].concat()
}

pub(crate) fn ekey_v1(key: &[u8]) -> String {
    base64_encode(&v1_blob(key))
}

pub(crate) fn ekey_v2(key: &[u8]) -> String {
    let inner = tea_encrypt(ekey_v1(key).as_bytes(), V2_INNER_KEY);
    let outer = tea_encrypt(&inner, V2_OUTER_KEY);
    base64_encode(&[V2_PREFIX, &outer].concat())
}
