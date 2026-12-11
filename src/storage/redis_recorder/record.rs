use super::super::{reader, valid_capture_id};
use crate::net::packet::Packet;
use sha2::{Digest, Sha256};

const HEADER: usize = 4 + 4 + 8 + 2 + 32;
const MAX_PAYLOAD_BYTES: usize = 1_048_576;

pub(super) struct Encoded<'a> {
    header: [u8; HEADER],
    scope: &'a str,
    metadata: String,
    payload: &'a [u8],
}

impl<'a> Encoded<'a> {
    pub(super) fn new(scope: Option<&'a str>, packet: &'a Packet) -> Result<Self, String> {
        if !packet.timestamp.is_finite() || packet.bytes.len() > MAX_PAYLOAD_BYTES {
            return Err("Invalid packet timestamp or archive record length".into());
        }
        let metadata = reader::encode_metadata(packet, scope)?;
        if metadata.len() > reader::MAX_ARCHIVE_ROW_BYTES as usize {
            return Err("Archive packet metadata exceeds its size limit".into());
        }
        let scope = scope.unwrap_or_default();
        let mut header = [0; HEADER];
        header[..4].copy_from_slice(&(metadata.len() as u32).to_le_bytes());
        header[4..8].copy_from_slice(&(packet.bytes.len() as u32).to_le_bytes());
        header[8..16].copy_from_slice(&packet.no.to_le_bytes());
        header[16..18].copy_from_slice(&(scope.len() as u16).to_le_bytes());
        header[18..].copy_from_slice(&Sha256::digest(&packet.bytes));
        Ok(Self {
            header,
            scope,
            metadata,
            payload: &packet.bytes,
        })
    }

    pub(super) fn parts(&self) -> [&[u8]; 4] {
        [
            &self.header,
            self.scope.as_bytes(),
            self.metadata.as_bytes(),
            self.payload,
        ]
    }

    pub(super) fn len(&self) -> usize {
        HEADER + self.scope.len() + self.metadata.len() + self.payload.len()
    }
}

pub(super) struct Entry<'a> {
    pub raw: &'a [u8],
    pub scope: Option<&'a str>,
    pub frame: u64,
    digest: &'a [u8],
    metadata: &'a [u8],
    payload: &'a [u8],
}

impl<'a> Entry<'a> {
    pub(super) fn take(input: &mut &'a [u8]) -> Result<Self, String> {
        let invalid = || "Invalid flight recorder record".to_owned();
        let header = input.get(..HEADER).ok_or_else(invalid)?;
        let metadata_len = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        let payload_len = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
        let frame = u64::from_le_bytes(header[8..16].try_into().unwrap());
        let scope_len = u16::from_le_bytes(header[16..18].try_into().unwrap()) as usize;
        if metadata_len > reader::MAX_ARCHIVE_ROW_BYTES as usize
            || payload_len > MAX_PAYLOAD_BYTES
            || scope_len > 128
        {
            return Err(invalid());
        }
        let metadata_offset = HEADER + scope_len;
        let payload_offset = metadata_offset + metadata_len;
        let end = payload_offset + payload_len;
        let (raw, remaining) = input.split_at_checked(end).ok_or_else(invalid)?;
        *input = remaining;
        let scope = std::str::from_utf8(&raw[HEADER..metadata_offset]).map_err(|_| invalid())?;
        if !scope.is_empty() && !valid_capture_id(scope) {
            return Err(invalid());
        }
        Ok(Self {
            raw,
            scope: (!scope.is_empty()).then_some(scope),
            frame,
            digest: &header[18..],
            metadata: &raw[metadata_offset..payload_offset],
            payload: &raw[payload_offset..],
        })
    }

    pub(super) fn packet(&self) -> Result<Packet, String> {
        if &Sha256::digest(self.payload)[..] != self.digest {
            return Err("Packet archive integrity check failed".into());
        }
        let packet = reader::decode_metadata(self.metadata, self.payload.to_vec(), self.scope)?;
        if packet.no != self.frame {
            return Err("Archive capture index points to a different frame".into());
        }
        Ok(packet)
    }
}
