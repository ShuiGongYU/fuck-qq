/// 标准字母表，填充可省略。
pub(crate) fn decode(input: &[u8]) -> Option<Vec<u8>> {
    let padding = input.iter().rev().take_while(|&&c| c == b'=').count();
    if padding > 2 || (padding > 0 && !input.len().is_multiple_of(4)) {
        return None;
    }
    let body = &input[..input.len() - padding];
    if body.len() % 4 == 1 {
        return None;
    }
    let mut output = Vec::with_capacity(body.len() / 4 * 3 + 2);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for &c in body {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((accumulator >> bits) as u8);
        }
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn decodes_rfc4648_vectors() {
        for (encoded, plain) in [
            ("", ""),
            ("Zg==", "f"),
            ("Zm8=", "fo"),
            ("Zm9v", "foo"),
            ("Zm9vYg==", "foob"),
            ("Zm9vYmE", "fooba"),
            ("Zm9vYmFy", "foobar"),
        ] {
            assert_eq!(decode(encoded.as_bytes()).unwrap(), plain.as_bytes());
        }
    }

    #[test]
    fn rejects_malformed_input() {
        for input in ["A", "Zg=", "Z===", "Zm9 ", "Zm=v", "Zm9v!"] {
            assert_eq!(decode(input.as_bytes()), None, "{input}");
        }
    }
}
