//! Read-only interpretations. Never synthesize missing bytes or assume a type.
use chrono::DateTime;

/// Inspect fixed offsets across a bounded sample of captured transport payloads.
pub fn hypotheses(samples: &[&[u8]]) -> Vec<String> {
    let mut lines = vec![format!(
        "{} pinned payloads, frame order. Candidates only.",
        samples.len()
    )];
    if samples.len() < 3 {
        lines.push("Pin at least three related TCP or UDP payloads.".into());
        return lines;
    }
    let common = samples.iter().map(|s| s.len()).min().unwrap_or(0).min(128);
    let mut previous = None;
    for offset in 0..common {
        let fixed = samples.iter().all(|s| s[offset] == samples[0][offset]);
        if previous != Some(fixed) {
            let kind = if fixed { "constant" } else { "varying" };
            lines.push(format!("+{offset:04x} possible boundary: {kind} bytes"));
            previous = Some(fixed);
        }
        for width in [1, 2, 4] {
            if offset + width > common {
                continue;
            }
            for little in [false, true] {
                if width == 1 && little {
                    continue;
                }
                let read = |packet: &[u8]| {
                    let mut n = 0u64;
                    for i in 0..width {
                        let pos = if little { width - 1 - i } else { i };
                        n = (n << 8) | u64::from(packet[offset + pos]);
                    }
                    n
                };
                let label = format!(
                    "+{offset:04x} u{} {}",
                    width * 8,
                    if little { "LE" } else { "BE" }
                );
                let sizes_vary = samples.iter().any(|s| s.len() != samples[0].len());
                if sizes_vary && samples.iter().all(|s| read(s) == s.len() as u64) {
                    lines.push(format!("{label} possible payload length"));
                } else if sizes_vary
                    && samples
                        .iter()
                        .all(|s| read(s) == (s.len() - offset - width) as u64)
                {
                    lines.push(format!("{label} possible remaining length"));
                }
                let step = read(samples[1]).checked_sub(read(samples[0]));
                if let Some(delta) = step.filter(|&n| n > 0)
                    && samples
                        .windows(2)
                        .all(|pair| read(pair[0]) + delta == read(pair[1]))
                {
                    lines.push(format!("{label} possible counter (+{delta})"));
                }
            }
        }
    }
    lines
}

pub fn entropy(data: &[u8]) -> Vec<String> {
    use crate::net::inspector::shannon_entropy;
    let mut lines = vec![format!(
        "Selection: {:.3} bits/byte (not proof of encryption)",
        shannon_entropy(data)
    )];
    let window = data.len().div_ceil(64).max(32);
    for (i, chunk) in data.chunks(window).enumerate() {
        let value = shannon_entropy(chunk);
        let bar = "#".repeat((value * 3.).round() as usize);
        lines.push(format!(
            "+{:04x}  {:5} B  {value:.3}  {bar}",
            i * window,
            chunk.len()
        ));
    }
    lines
}

pub fn patterns(data: &[u8], peers: &[(u64, &[u8])]) -> Vec<String> {
    use std::collections::HashMap;
    let mut lines = vec!["Exact selection in pinned frames (first offset)".into()];
    if data.is_empty() {
        return lines;
    }
    let finder = memchr::memmem::Finder::new(data);
    for (no, packet) in peers {
        if let Some(pos) = finder.find(packet) {
            lines.push(format!("#{no} at 0x{pos:04x}"));
        }
    }
    if lines.len() == 1 {
        lines.push("No other matches".into());
    }
    lines.push("Repeated sequences within selection (overlaps included)".into());
    let sample = &data[..data.len().min(65536)];
    if sample.len() < data.len() {
        lines.push("Sample limited to first 65536 bytes".into());
    }
    for width in [2, 4, 8, 16] {
        let mut counts = HashMap::new();
        for (offset, chunk) in sample.windows(width).enumerate() {
            let entry = counts.entry(chunk).or_insert((0usize, offset));
            entry.0 += 1;
        }
        let mut repeats: Vec<_> = counts
            .into_iter()
            .filter(|(_, (count, _))| *count > 1)
            .collect();
        repeats.sort_unstable_by_key(|(_, (count, offset))| (std::cmp::Reverse(*count), *offset));
        for (chunk, (count, offset)) in repeats.into_iter().take(4) {
            lines.push(format!("+{offset:04x}  x{count}  {chunk:02x?}"));
        }
    }
    lines
}

pub fn interpret(data: &[u8]) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(&byte) = data.first() else {
        return lines;
    };
    lines.push(format!("u8 {byte}   i8 {}   bits {byte:08b}", byte as i8));
    macro_rules! read {
        ($size:literal, $unsigned:ty, $signed:ty) => {
            if let Some(part) = data.first_chunk::<$size>() {
                let be = <$unsigned>::from_be_bytes(*part);
                let le = <$unsigned>::from_le_bytes(*part);
                lines.push(format!("{} BE {be} / LE {le}", stringify!($unsigned)));
                lines.push(format!(
                    "{} BE {} / LE {}",
                    stringify!($signed),
                    be as $signed,
                    le as $signed
                ));
            }
        };
    }
    read!(2, u16, i16);
    read!(4, u32, i32);
    read!(8, u64, i64);
    if let Some(part) = data.first_chunk::<4>() {
        lines.push(format!(
            "f32 BE {:e} / LE {:e}",
            f32::from_be_bytes(*part),
            f32::from_le_bytes(*part)
        ));
        for (order, n) in [
            ("BE", u32::from_be_bytes(*part)),
            ("LE", u32::from_le_bytes(*part)),
        ] {
            if let Some(time) = DateTime::from_timestamp(i64::from(n), 0) {
                lines.push(format!("Unix seconds {order}: {time}"));
            }
        }
    }
    if let Some(part) = data.first_chunk::<8>() {
        lines.push(format!(
            "f64 BE {:e} / LE {:e}",
            f64::from_be_bytes(*part),
            f64::from_le_bytes(*part)
        ));
        for (order, n) in [
            ("BE", i64::from_be_bytes(*part)),
            ("LE", i64::from_le_bytes(*part)),
        ] {
            if let Some(time) = DateTime::from_timestamp_millis(n) {
                lines.push(format!("Unix ms {order}: {time}"));
            }
        }
    }
    lines
}

pub fn bit_lines(data: &[u8], bit: usize) -> Vec<String> {
    let Some(&value) = data.get(bit / 8) else {
        return Vec::new();
    };
    let mask = 0x80 >> (bit % 8);
    let index = bit / 8;
    let mut result = vec![
        format!(
            "MSB first | byte +{index} bit {} | mask 0x{mask:02x} | value {}",
            7 - bit % 8,
            u8::from(value & mask != 0)
        ),
        format!("0x{value:02x}   {value:08b}"),
        format!("       {}^", " ".repeat(bit % 8)),
    ];
    for (i, b) in data
        .iter()
        .enumerate()
        .skip(index.saturating_sub(3))
        .take(8)
    {
        let marker = if i == index { ">" } else { " " };
        result.push(format!("{marker} +{i:04x}  {b:02x}  {b:08b}"));
    }
    result
}
