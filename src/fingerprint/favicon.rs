use reqwest::Client;
use tracing::debug;

pub async fn compute_favicon_hash(client: &Client, url: &str) -> Option<String> {
    let resp = match client.get(url).send().await {
        Ok(r) if r.status().is_success() => r,
        _ => return None,
    };

    let bytes = resp.bytes().await.ok()?;
    if bytes.is_empty() {
        return None;
    }

    let b64 = base64_with_newlines(&bytes);

    let hash = murmurhash3_x86_32(b64.as_bytes(), 0) as i32;
    debug!("Favicon hash for {}: {}", url, hash);
    Some(hash.to_string())
}

fn base64_with_newlines(data: &[u8]) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(data);
    let mut result = String::with_capacity(encoded.len() + encoded.len() / 76 + 1);
    for (i, ch) in encoded.chars().enumerate() {
        result.push(ch);
        if (i + 1) % 76 == 0 {
            result.push('\n');
        }
    }
    result.push('\n');
    result
}

pub fn murmurhash3_x86_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e2d51;
    const C2: u32 = 0x1b873593;

    let len = data.len();
    let nblocks = len / 4;
    let mut h1: u32 = seed;

    let blocks = &data[..nblocks * 4];
    for block in blocks.chunks_exact(4) {
        let mut k1 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);

        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe6546b64);
    }

    let tail = &data[nblocks * 4..];
    let mut k1: u32 = 0;
    match tail.len() {
        3 => {
            k1 ^= (tail[2] as u32) << 16;
            k1 ^= (tail[1] as u32) << 8;
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1);
            k1 = k1.rotate_left(15);
            k1 = k1.wrapping_mul(C2);
            h1 ^= k1;
        }
        2 => {
            k1 ^= (tail[1] as u32) << 8;
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1);
            k1 = k1.rotate_left(15);
            k1 = k1.wrapping_mul(C2);
            h1 ^= k1;
        }
        1 => {
            k1 ^= tail[0] as u32;
            k1 = k1.wrapping_mul(C1);
            k1 = k1.rotate_left(15);
            k1 = k1.wrapping_mul(C2);
            h1 ^= k1;
        }
        _ => {}
    }

    h1 ^= len as u32;
    h1 = fmix32(h1);
    h1
}

fn fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85ebca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2ae35);
    h ^= h >> 16;
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mmh3_known_value() {
        let result = murmurhash3_x86_32(b"hello", 0) as i32;
        assert_eq!(result, 613153351);
    }
}
