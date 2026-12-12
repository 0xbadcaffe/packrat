use super::{CraftField, wire::hex_decode};
use crate::dissector::{DissectorDef, FieldDef};

pub(super) fn form(layout: &DissectorDef) -> Result<Vec<CraftField>, String> {
    let max_payload = u16::MAX as usize
        - 14
        - 20
        - match layout.transport.to_ascii_lowercase().as_str() {
            "tcp" => 20,
            "udp" => 8,
            _ => return Err(format!("{} needs TCP or UDP transport", layout.name)),
        };
    if layout.name.trim().is_empty() {
        return Err("The protocol layout needs a name".into());
    }
    if layout.fields.is_empty() {
        return Err(format!("{} has no payload fields", layout.name));
    }
    let mut occupied = vec![false; max_payload];
    layout
        .fields
        .iter()
        .map(|field| {
            let end = field.offset.saturating_add(field.length);
            if field.length == 0 || end > max_payload {
                return Err(format!(
                    "{} has an invalid range for {}",
                    layout.name, field.name
                ));
            }
            let range = &mut occupied[field.offset..end];
            if range.contains(&true) {
                return Err(format!(
                    "{} has overlapping fields at {}",
                    layout.name, field.name
                ));
            }
            range.fill(true);
            let format = match field.display.as_str() {
                "ascii" => "ASCII · short values use zero padding",
                "dec" if matches!(field.length, 1 | 2 | 4) => "unsigned decimal · big-endian",
                "dec" => "space-separated decimal bytes",
                _ => "hex bytes",
            };
            let hint = format!(
                "{} bytes at payload offset {} · {format}",
                field.length, field.offset
            );
            Ok(CraftField::new(&field.name, "", &hint))
        })
        .collect()
}

pub(super) fn encode(layout: &DissectorDef, fields: &[CraftField]) -> Result<Vec<u8>, String> {
    let length = layout
        .fields
        .iter()
        .map(|field| field.offset + field.length)
        .max()
        .unwrap_or(0);
    let mut payload = vec![0; length];
    for (field, input) in layout.fields.iter().zip(fields) {
        if input.value.is_empty() {
            continue;
        }
        let (bytes, allow_short) = encode_field(field, &input.value)
            .map_err(|error| format!("{}: {error}", field.name))?;
        if bytes.len() > field.length || (!allow_short && bytes.len() != field.length) {
            return Err(format!("{} needs {} bytes", field.name, field.length));
        }
        payload[field.offset..field.offset + bytes.len()].copy_from_slice(&bytes);
    }
    Ok(payload)
}

fn encode_field(field: &FieldDef, value: &str) -> Result<(Vec<u8>, bool), &'static str> {
    const DECIMAL_HINT: &str = "Enter an unsigned decimal value that fits the field";
    let value_without_spaces = value.trim();
    let bytes = match (field.display.as_str(), field.length) {
        ("ascii", _) if value.is_ascii() => return Ok((value.as_bytes().to_vec(), true)),
        ("ascii", _) => return Err("Use ASCII characters"),
        ("dec", 1) => vec![
            value_without_spaces
                .parse::<u8>()
                .map_err(|_| DECIMAL_HINT)?,
        ],
        ("dec", 2) => value_without_spaces
            .parse::<u16>()
            .map_err(|_| DECIMAL_HINT)?
            .to_be_bytes()
            .to_vec(),
        ("dec", 4) => value_without_spaces
            .parse::<u32>()
            .map_err(|_| DECIMAL_HINT)?
            .to_be_bytes()
            .to_vec(),
        ("dec", _) => value_without_spaces
            .split_ascii_whitespace()
            .map(|part| {
                part.parse::<u8>()
                    .map_err(|_| "Use decimal bytes between 0 and 255")
            })
            .collect::<Result<_, _>>()?,
        _ => hex_decode(value_without_spaces)?,
    };
    Ok((bytes, false))
}
