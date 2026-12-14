//! Zero-allocation binary packet encoder writing directly into caller-provided mutable buffers.

use crate::checksum::crc32_ieee;
use crate::error::EncodeError;
use crate::protocol::{
    PacketFlags, PacketType, Tlv, CHECKSUM_LEN, HEADER_LEN, MAGIC, MAX_PAYLOAD_LEN, MAX_TLV_LEN,
    PROTOCOL_VERSION, TLV_HEADER_LEN,
};

/// Borrowed specification of a packet to encode into a caller-supplied `&mut [u8]` buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketSpec<'a> {
    /// Discriminated packet type.
    pub packet_type: PacketType,
    /// QoS priority level (`0..=255`).
    pub priority: u8,
    /// 16-bit handling flags bitmask.
    pub flags: PacketFlags,
    /// Source endpoint identifier.
    pub source_id: u32,
    /// Destination endpoint identifier.
    pub dest_id: u32,
    /// Per-flow sequence number.
    pub sequence_num: u32,
    /// Borrowed slice of TLV extensions to serialize in order.
    pub tlvs: &'a [Tlv<'a>],
    /// Borrowed payload bytes.
    pub payload: &'a [u8],
}

/// Computes the exact wire byte length required to encode `spec`, validating size limits.
pub fn encoded_len(spec: &PacketSpec<'_>) -> Result<usize, EncodeError> {
    let tlv_total = compute_tlv_block_len(spec.tlvs)?;
    if spec.payload.len() > MAX_PAYLOAD_LEN {
        return Err(EncodeError::PayloadTooLarge {
            len: spec.payload.len(),
            max: MAX_PAYLOAD_LEN,
        });
    }
    Ok(HEADER_LEN + tlv_total + spec.payload.len() + CHECKSUM_LEN)
}

/// Encodes `spec` directly into `out` without heap allocation, returning the exact written frame.
pub fn encode_packet<'b>(
    spec: &PacketSpec<'_>,
    out: &'b mut [u8],
) -> Result<&'b [u8], EncodeError> {
    let tlv_total = compute_tlv_block_len(spec.tlvs)?;
    if spec.payload.len() > MAX_PAYLOAD_LEN {
        return Err(EncodeError::PayloadTooLarge {
            len: spec.payload.len(),
            max: MAX_PAYLOAD_LEN,
        });
    }

    let body_len = HEADER_LEN + tlv_total + spec.payload.len();
    let total_len = body_len + CHECKSUM_LEN;
    if out.len() < total_len {
        return Err(EncodeError::BufferTooSmall {
            required: total_len,
            available: out.len(),
        });
    }

    let Ok(tlv_len_u16) = u16::try_from(tlv_total) else {
        return Err(EncodeError::TlvTooLarge {
            len: tlv_total,
            max: MAX_TLV_LEN,
        });
    };
    let Ok(payload_len_u16) = u16::try_from(spec.payload.len()) else {
        return Err(EncodeError::PayloadTooLarge {
            len: spec.payload.len(),
            max: MAX_PAYLOAD_LEN,
        });
    };

    let Some(hdr_dst) = out.get_mut(..HEADER_LEN) else {
        return Err(EncodeError::BufferTooSmall {
            required: total_len,
            available: out.len(),
        });
    };

    let flags_be = spec.flags.bits().to_be_bytes();
    let src_be = spec.source_id.to_be_bytes();
    let dst_be = spec.dest_id.to_be_bytes();
    let seq_be = spec.sequence_num.to_be_bytes();
    let tlv_be = tlv_len_u16.to_be_bytes();
    let pay_be = payload_len_u16.to_be_bytes();

    let header_bytes: [u8; HEADER_LEN] = [
        MAGIC[0],
        MAGIC[1],
        PROTOCOL_VERSION,
        spec.packet_type.as_u8(),
        spec.priority,
        0,
        flags_be[0],
        flags_be[1],
        src_be[0],
        src_be[1],
        src_be[2],
        src_be[3],
        dst_be[0],
        dst_be[1],
        dst_be[2],
        dst_be[3],
        seq_be[0],
        seq_be[1],
        seq_be[2],
        seq_be[3],
        tlv_be[0],
        tlv_be[1],
        pay_be[0],
        pay_be[1],
    ];
    hdr_dst.copy_from_slice(&header_bytes);

    let mut pos = HEADER_LEN;
    for tlv in spec.tlvs {
        let Ok(val_len_u16) = u16::try_from(tlv.value.len()) else {
            return Err(EncodeError::TlvValueTooLarge {
                len: tlv.value.len(),
                max: usize::from(u16::MAX),
            });
        };
        let len_be = val_len_u16.to_be_bytes();
        let entry_hdr = [tlv.kind, len_be[0], len_be[1]];

        let Some(dst) = out.get_mut(pos..pos + TLV_HEADER_LEN) else {
            return Err(EncodeError::BufferTooSmall {
                required: total_len,
                available: out.len(),
            });
        };
        dst.copy_from_slice(&entry_hdr);
        pos += TLV_HEADER_LEN;

        let val_end = pos + tlv.value.len();
        let Some(val_dst) = out.get_mut(pos..val_end) else {
            return Err(EncodeError::BufferTooSmall {
                required: total_len,
                available: out.len(),
            });
        };
        val_dst.copy_from_slice(tlv.value);
        pos = val_end;
    }

    let payload_end = pos + spec.payload.len();
    let Some(pay_dst) = out.get_mut(pos..payload_end) else {
        return Err(EncodeError::BufferTooSmall {
            required: total_len,
            available: out.len(),
        });
    };
    pay_dst.copy_from_slice(spec.payload);

    let Some(signed_region) = out.get(..body_len) else {
        return Err(EncodeError::BufferTooSmall {
            required: total_len,
            available: out.len(),
        });
    };
    let crc = crc32_ieee(signed_region);

    let Some(crc_dst) = out.get_mut(body_len..total_len) else {
        return Err(EncodeError::BufferTooSmall {
            required: total_len,
            available: out.len(),
        });
    };
    crc_dst.copy_from_slice(&crc.to_be_bytes());

    match out.get(..total_len) {
        Some(frame) => Ok(frame),
        None => Err(EncodeError::BufferTooSmall {
            required: total_len,
            available: out.len(),
        }),
    }
}

/// Appends an encoded frame into `out` starting at `*cursor`, advancing `*cursor` on success.
pub fn encode_into_stream(
    spec: &PacketSpec<'_>,
    out: &mut [u8],
    cursor: &mut usize,
) -> Result<usize, EncodeError> {
    let available = out.len().saturating_sub(*cursor);
    let required = encoded_len(spec)?;
    let Some(slot) = out.get_mut(*cursor..) else {
        return Err(EncodeError::BufferTooSmall {
            required,
            available,
        });
    };
    let written = encode_packet(spec, slot)?.len();
    *cursor += written;
    Ok(written)
}

fn compute_tlv_block_len(tlvs: &[Tlv<'_>]) -> Result<usize, EncodeError> {
    let mut total = 0usize;
    for tlv in tlvs {
        if tlv.value.len() > usize::from(u16::MAX) {
            return Err(EncodeError::TlvValueTooLarge {
                len: tlv.value.len(),
                max: usize::from(u16::MAX),
            });
        }
        total = total.saturating_add(TLV_HEADER_LEN);
        total = total.saturating_add(tlv.value.len());
        if total > MAX_TLV_LEN {
            return Err(EncodeError::TlvTooLarge {
                len: total,
                max: MAX_TLV_LEN,
            });
        }
    }
    Ok(total)
}
