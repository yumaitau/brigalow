//! The compression used inside macro projects: [MS-OVBA] 2.4.1.
use std::collections::HashMap;

const CHUNK: usize = 4096;
/// How many bits of a copy token say how far back to look, `at` bytes into a chunk.
fn distance_bits(at: usize) -> u32 {
    (usize::BITS - (at - 1).leading_zeros()).max(4)
}
/// `None` if it's damaged or unpacks to more than `limit` bytes.
pub fn decompress(data: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut rest = data.strip_prefix(&[1])?;
    let mut out = vec![];
    while !rest.is_empty() {
        let head = u16::from_le_bytes(*rest.first_chunk()?);
        let size = usize::from(head & 0x0fff) + 1;
        let chunk = rest.get(2..2 + size)?;
        rest = &rest[2 + size..];
        let start = out.len();
        if head & 0x7000 != 0x3000 {
            return None;
        }
        if head & 0x8000 == 0 {
            if out.len().saturating_add(chunk.len()) > limit {
                return None;
            }
            out.extend_from_slice(chunk);
        } else {
            unpack(chunk, &mut out, start)?;
        }
        if out.len() - start > CHUNK || out.len() > limit {
            return None;
        }
    }
    Some(out)
}
fn unpack(chunk: &[u8], out: &mut Vec<u8>, start: usize) -> Option<()> {
    let mut bytes = chunk.iter().copied();
    while let Some(flags) = bytes.next() {
        for bit in 0..8 {
            let Some(first) = bytes.next() else {
                break;
            };
            if flags >> bit & 1 == 0 {
                if out.len() - start >= CHUNK {
                    return None;
                }
                out.push(first);
                continue;
            }
            let token = u16::from_le_bytes([first, bytes.next()?]);
            let at = out.len() - start;
            if at == 0 {
                return None;
            }
            let bits = distance_bits(at);
            // A chunk that's already too long is refused before it can grow any further.
            if bits > 12 {
                return None;
            }
            let length = usize::from(token & (0xffff >> bits)) + 3;
            let back = usize::from(token >> (16 - bits)) + 1;
            if back > at || at + length > CHUNK {
                return None;
            }
            for _ in 0..length {
                out.push(out[out.len() - back]);
            }
        }
    }
    Some(())
}
/// `None` only for a short last chunk that can't be made any smaller, which text never is.
pub fn compress(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![1];
    for chunk in data.chunks(CHUNK) {
        let body = pack(chunk);
        let (kind, body) = if body.len() <= CHUNK {
            (0xb000, body.as_slice())
        } else if chunk.len() == CHUNK {
            (0x3000, chunk)
        } else {
            return None;
        };
        out.extend_from_slice(&(kind | u16::try_from(body.len() - 1).ok()?).to_le_bytes());
        out.extend_from_slice(body);
    }
    Some(out)
}
fn pack(chunk: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    let mut seen: HashMap<&[u8], Vec<usize>> = HashMap::new();
    let mut at = 0;
    while at < chunk.len() {
        let flags = out.len();
        out.push(0);
        for bit in 0..8 {
            if at == chunk.len() {
                break;
            }
            let (length, back) = longest(chunk, at, &seen);
            if length < 3 {
                out.push(chunk[at]);
            } else {
                let bits = distance_bits(at);
                let token = (back - 1) << (16 - bits) | (length - 3);
                out.extend_from_slice(&(token as u16).to_le_bytes());
                out[flags] |= 1 << bit;
            }
            for _ in 0..length.max(1) {
                if let Some(next) = chunk.get(at..at + 3) {
                    seen.entry(next).or_default().push(at);
                }
                at += 1;
            }
        }
    }
    out
}
/// The longest earlier copy of what's at `at`, and how far back it is.
fn longest(chunk: &[u8], at: usize, seen: &HashMap<&[u8], Vec<usize>>) -> (usize, usize) {
    let Some(earlier) = chunk.get(at..at + 3).and_then(|next| seen.get(next)) else {
        return (0, 0);
    };
    let most = (chunk.len() - at).min((0xffff >> distance_bits(at)) + 3);
    let mut best = (0, 0);
    for &from in earlier.iter().rev().take(64) {
        let length = (0..most)
            .take_while(|i| chunk[from + i] == chunk[at + i])
            .count();
        if length > best.0 {
            best = (length, at - from);
        }
    }
    best
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn microsofts_own_examples_unpack() {
        // [MS-OVBA] 3.2.1 to 3.2.3.
        let plain = b"\x01\x19\xb0\x00abcdefgh\x00ijklmnop\x00qrstuv.";
        assert_eq!(
            decompress(plain, 100).unwrap(),
            b"abcdefghijklmnopqrstuv.".as_slice()
        );
        let normal = b"\x01\x2f\xb0\x00#aaabcde\x82f\x00paghij\x018\x08akl\x000mnop\x06q\x02p\x04\x10rstuv\x10wxyz\x00<";
        assert_eq!(
            decompress(normal, 100).unwrap(),
            b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa".as_slice()
        );
        assert_eq!(
            decompress(b"\x01\x03\xb0\x02a\x45\x00", 100).unwrap(),
            [b'a'; 73]
        );
    }
    #[test]
    fn whatever_is_packed_comes_back() {
        let mut noise = 1u32;
        let mut random = |n: usize| -> Vec<u8> {
            (0..n)
                .map(|_| {
                    noise = noise.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    (noise >> 16) as u8
                })
                .collect()
        };
        let text = "Sub Run()\r\n    MsgBox \"Hello\"\r\nEnd Sub\r\n".repeat(700);
        for data in [
            vec![],
            b"a".to_vec(),
            vec![b'a'; 4096],
            vec![b'a'; 4097],
            text.into_bytes(),
            random(3600),
            random(8192),
        ] {
            let packed = compress(&data).unwrap();
            assert_eq!(decompress(&packed, 1 << 20).unwrap(), data);
        }
        assert!(compress(&random(4000)).is_none());
    }
    #[test]
    fn damaged_or_oversized_data_is_refused() {
        let packed = compress(&[b'a'; 9000]).unwrap();
        assert!(decompress(&packed, 8999).is_none());
        assert!(decompress(&packed[..packed.len() - 1], 9000).is_none());
        for bad in [
            &b""[..],
            b"\x02",
            b"\x01\x00",
            // Copies from before the start.
            b"\x01\x02\xb0\x01\x00\x00",
            b"\x01\x03\xb0\x02a\x00\xf0",
            // The wrong kind of chunk.
            b"\x01\x00\x00a",
        ] {
            assert!(decompress(bad, 100).is_none(), "{bad:?}");
        }
    }
    #[test]
    fn compress_decompress_roundtrip_and_corrupted_stream_invariants() {
        let mut seed = 0x5eed_1234_9abc_def0u64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as u32
        };
        // Round-trip varied lengths (including chunk boundaries 4095..4098 and 8192) with compressible patterns.
        let lengths = [
            0, 1, 2, 3, 7, 15, 63, 255, 1024, 4095, 4096, 4097, 8192, 9001,
        ];
        for &len in &lengths {
            for alphabet in [1u32, 2, 4, 16] {
                let data: Vec<u8> = (0..len).map(|_| b'a' + (next() % alphabet) as u8).collect();
                if let Some(packed) = compress(&data) {
                    assert_eq!(decompress(&packed, len).unwrap(), data);
                    if len > 0 {
                        assert!(decompress(&packed, len - 1).is_none());
                    }
                }
            }
        }
        // Mutated or random compressed byte streams never panic and never exceed limit.
        let base = compress(&b"Sub AutoOpen()\r\nMsgBox 1\r\nEnd Sub\r\n".repeat(40)).unwrap();
        for _ in 0..400 {
            let mut mutated = base.clone();
            let edits = (next() % 6) as usize + 1;
            for _ in 0..edits {
                if !mutated.is_empty() {
                    let idx = (next() as usize) % mutated.len();
                    mutated[idx] = (next() & 0xff) as u8;
                }
            }
            let limit = (next() % 2048) as usize;
            if let Some(out) = decompress(&mutated, limit) {
                assert!(out.len() <= limit);
            }
        }
    }
}
