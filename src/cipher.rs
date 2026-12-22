//! 两种流密码都是异或且只依赖绝对偏移，可在任意区间独立解密。

const RC4_MIN_KEY_LEN: usize = 301;
const MAP_PERIOD: u64 = 0x7fff;
const RC4_HEAD: u64 = 128;
const RC4_SEGMENT: u64 = 5120;

pub(crate) enum Cipher {
    Map(Box<[u8]>),
    Rc4(Rc4),
}

impl Cipher {
    /// `key` 不能为空。
    pub(crate) fn new(key: Vec<u8>) -> Self {
        if key.len() >= RC4_MIN_KEY_LEN {
            Cipher::Rc4(Rc4::new(key))
        } else {
            Cipher::Map((0..=MAP_PERIOD).map(|i| map_mask(&key, i)).collect())
        }
    }

    /// 调用方保证 `offset + buf.len()` 不溢出。
    pub(crate) fn decrypt(&self, offset: u64, buf: &mut [u8]) {
        match self {
            Cipher::Map(masks) => decrypt_map(masks, offset, buf),
            Cipher::Rc4(rc4) => rc4.decrypt(offset, buf),
        }
    }
}

fn map_mask(key: &[u8], position: u64) -> u8 {
    let index = ((position * position + 71214) % key.len() as u64) as usize;
    let rotation = ((index & 7) + 4) % 8;
    let value = key[index];
    // 左右移同一位数，并非循环移位
    (value << rotation) | (value >> rotation)
}

fn decrypt_map(masks: &[u8], mut offset: u64, mut buf: &mut [u8]) {
    while !buf.is_empty() {
        // 仅超过周期后才取模，偏移 0x7fff 本身不折回
        let window = if offset <= MAP_PERIOD {
            &masks[offset as usize..]
        } else {
            &masks[(offset % MAP_PERIOD) as usize..MAP_PERIOD as usize]
        };
        let len = window.len().min(buf.len());
        let (head, tail) = buf.split_at_mut(len);
        for (byte, mask) in head.iter_mut().zip(window) {
            *byte ^= mask;
        }
        buf = tail;
        offset += len as u64;
    }
}

pub(crate) struct Rc4 {
    key: Vec<u8>,
    state: Vec<u8>,
    hash: u32,
}

impl Rc4 {
    fn new(key: Vec<u8>) -> Self {
        let n = key.len();
        // 状态盒按字节截断是原算法行为
        let mut state: Vec<u8> = (0..n).map(|i| i as u8).collect();
        let mut j = 0;
        for i in 0..n {
            j = (j + usize::from(state[i]) + usize::from(key[i])) % n;
            state.swap(i, j);
        }
        let hash = hash_base(&key);
        Rc4 { key, state, hash }
    }

    fn skip(&self, id: u64) -> usize {
        let n = self.key.len() as u64;
        let seed = u64::from(self.key[(id % n) as usize]);
        if seed == 0 {
            return 0;
        }
        let quotient = f64::from(self.hash) / ((id + 1) * seed) as f64 * 100.0;
        (quotient as u64 % n) as usize
    }

    fn decrypt(&self, mut offset: u64, mut buf: &mut [u8]) {
        if offset < RC4_HEAD {
            let len = buf.len().min((RC4_HEAD - offset) as usize);
            let (head, tail) = buf.split_at_mut(len);
            for byte in head {
                *byte ^= self.key[self.skip(offset)];
                offset += 1;
            }
            buf = tail;
        }
        let mut work = Vec::new();
        while !buf.is_empty() {
            let within = (offset % RC4_SEGMENT) as usize;
            let len = buf.len().min(RC4_SEGMENT as usize - within);
            let (segment, tail) = buf.split_at_mut(len);
            work.clone_from(&self.state);
            let mut stream = Keystream {
                state: &mut work,
                j: 0,
                k: 0,
            };
            for _ in 0..within + self.skip(offset / RC4_SEGMENT) {
                stream.next();
            }
            for byte in segment {
                *byte ^= stream.next();
            }
            buf = tail;
            offset += len as u64;
        }
    }
}

struct Keystream<'a> {
    state: &'a mut [u8],
    j: usize,
    k: usize,
}

impl Keystream<'_> {
    fn next(&mut self) -> u8 {
        let n = self.state.len();
        self.j = (self.j + 1) % n;
        self.k = (self.k + usize::from(self.state[self.j])) % n;
        self.state.swap(self.j, self.k);
        let index = usize::from(self.state[self.j]) + usize::from(self.state[self.k]);
        self.state[index % n]
    }
}

fn hash_base(key: &[u8]) -> u32 {
    let mut hash = 1u32;
    for &value in key.iter().filter(|&&value| value != 0) {
        let next = hash.wrapping_mul(u32::from(value));
        if next == 0 || next <= hash {
            break;
        }
        hash = next;
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::sample_key;

    #[test]
    fn selects_cipher_by_key_length() {
        assert!(matches!(Cipher::new(sample_key(300)), Cipher::Map(_)));
        assert!(matches!(Cipher::new(sample_key(301)), Cipher::Rc4(_)));
    }

    #[test]
    fn map_matches_public_vector() {
        let mut data = [0u8; 16];
        Cipher::new(b"ABCDEFGHIJKLMNOP".to_vec()).decrypt(0, &mut data);
        assert_eq!(
            data,
            [
                0x3f, 0x8a, 0xc1, 0x49, 0x3f, 0x49, 0xc1, 0x8a, 0x3f, 0x8a, 0xc1, 0x49, 0x3f, 0x49,
                0xc1, 0x8a
            ]
        );
        let mut data = [0u8; 16];
        Cipher::new(b"ABCDEFGHIJKLMNOP".to_vec()).decrypt(0x7fff - 8, &mut data);
        assert_eq!(
            data,
            [
                0x8a, 0x3f, 0x8a, 0xc1, 0x49, 0x3f, 0x49, 0xc1, 0x8a, 0x8a, 0xc1, 0x49, 0x3f, 0x49,
                0xc1, 0x8a
            ]
        );
    }

    #[test]
    fn rc4_matches_public_vectors() {
        // 来自 amtoaer/lyrune 的公开向量
        let key = (0..512).map(|i| ((i * 47 + 11) % 255 + 1) as u8).collect();
        let mut data = vec![0u8; 5128];
        Cipher::new(key).decrypt(0, &mut data);
        assert_eq!(&data[124..132], &[247, 227, 125, 73, 212, 226, 67, 146]);
        assert_eq!(
            &data[5116..],
            &[137, 145, 250, 167, 50, 234, 70, 183, 107, 36, 82, 104]
        );
    }

    #[test]
    fn hash_skips_zero_bytes() {
        assert_eq!(hash_base(&[0xff; 16]), 0xfc05_fc01);
        let mut key = vec![0];
        key.extend_from_slice(&[0xff; 16]);
        assert_eq!(hash_base(&key), 0xfc05_fc01);
    }

    #[test]
    fn chunked_and_random_access_match_whole_decrypt() {
        const TOTAL: usize = 0x7fff * 3;
        for key_len in [16, 256, 300, 301, 512, 700] {
            let cipher = Cipher::new(sample_key(key_len));
            let mut whole = vec![0u8; TOTAL];
            cipher.decrypt(0, &mut whole);
            assert!(whole.iter().any(|&b| b != 0));

            for chunk_len in [127, 881, 5120, 9999] {
                let mut chunked = vec![0u8; TOTAL];
                for (index, chunk) in chunked.chunks_mut(chunk_len).enumerate() {
                    cipher.decrypt((index * chunk_len) as u64, chunk);
                }
                assert!(chunked == whole, "key {key_len} chunk {chunk_len}");
            }

            for offset in [
                0, 1, 127, 128, 129, 5119, 5120, 5121, 0x7ffe, 0x7fff, 0x8000, 0xfffe,
            ] {
                for len in [0, 1, 2, 130, 6000] {
                    let mut part = vec![0u8; len];
                    cipher.decrypt(offset as u64, &mut part);
                    assert_eq!(part, whole[offset..offset + len], "key {key_len} @{offset}");
                }
            }
        }
    }

    #[test]
    fn huge_offsets_do_not_panic() {
        for key_len in [16, 512] {
            let mut data = [0u8; 8];
            Cipher::new(sample_key(key_len)).decrypt(u64::MAX - 8, &mut data);
        }
    }
}
