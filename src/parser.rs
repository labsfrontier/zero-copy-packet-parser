//! Zero-copy binary packet parser and borrowed frame view (`PacketView<'a>`).

use crate::checksum::crc32_ieee;
use crate::error::ParseError;
use crate::protocol::{
    PacketFlags, PacketHeader, PacketType, TlvIter, CHECKSUM_LEN, HEADER_LEN, MAGIC,
    MAX_PAYLOAD_LEN, MAX_TLV_LEN, PROTOCOL_VERSION,
};

/// Borrowed, validated view into a raw binary packet frame.
///
/// Every slice field (`raw`, `tlv_bytes`, `payload`) borrows directly from the original input
/// buffer `'a` with zero heap allocation and zero byte copying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketView<'a> {
    header: PacketHeader,
    raw: &'a [u8],
    tlv_bytes: &'a [u8],
    payload: &'a [u8],
    checksum: u32,
}

impl<'a> PacketView<'a> {
    /// Parses and validates a single packet frame that must occupy the entire `input` buffer.
    ///
    /// Returns [`ParseError::TrailingBytes`] if extra bytes remain after the trailing CRC32.
    /// Use [`PacketView::parse_prefix`] or [`crate::PacketStream`] to parse concatenated frames.
    #[inline]
    pub fn parse(input: &'a [u8]) -> Result<Self, ParseError> {
        let (packet, rest) = Self::parse_prefix(input)?;
        if !rest.is_empty() {
            return Err(ParseError::TrailingBytes {
                expected: packet.raw.len(),
                actual: input.len(),
            });
        }
        Ok(packet)
    }

    /// Parses and validates a single packet frame from the start of `input`, returning both the
    /// borrowed [`PacketView`] and the remaining unparsed tail slice.
    #[inline]
    pub fn parse_prefix(input: &'a [u8]) -> Result<(Self, &'a [u8]), ParseError> {
        let header = parse_header(input)?;

        let tlv_len = usize::from(header.tlv_len);
        let payload_len = usize::from(header.payload_len);

        let tlv_end = HEADER_LEN + tlv_len;
        if input.len() < tlv_end {
            return Err(ParseError::TruncatedTlv {
                expected: tlv_len,
                actual: input.len().saturating_sub(HEADER_LEN),
            });
        }

        let payload_end = tlv_end + payload_len;
        if input.len() < payload_end {
            return Err(ParseError::TruncatedPayload {
                expected: payload_len,
                actual: input.len().saturating_sub(tlv_end),
            });
        }

        let frame_end = payload_end + CHECKSUM_LEN;
        if input.len() < frame_end {
            return Err(ParseError::TruncatedChecksum {
                expected: CHECKSUM_LEN,
                actual: input.len().saturating_sub(payload_end),
            });
        }

        let Some(signed_region) = input.get(..payload_end) else {
            return Err(ParseError::TruncatedPayload {
                expected: payload_len,
                actual: input.len().saturating_sub(tlv_end),
            });
        };
        let Some(crc_slice) = input.get(payload_end..frame_end) else {
            return Err(ParseError::TruncatedChecksum {
                expected: CHECKSUM_LEN,
                actual: input.len().saturating_sub(payload_end),
            });
        };
        let Ok(crc_bytes): Result<[u8; CHECKSUM_LEN], _> = crc_slice.try_into() else {
            return Err(ParseError::TruncatedChecksum {
                expected: CHECKSUM_LEN,
                actual: crc_slice.len(),
            });
        };

        let wire_crc = u32::from_be_bytes(crc_bytes);
        let computed_crc = crc32_ieee(signed_region);
        if wire_crc != computed_crc {
            return Err(ParseError::ChecksumMismatch {
                expected: wire_crc,
                computed: computed_crc,
            });
        }

        let Some(tlv_bytes) = input.get(HEADER_LEN..tlv_end) else {
            return Err(ParseError::TruncatedTlv {
                expected: tlv_len,
                actual: input.len().saturating_sub(HEADER_LEN),
            });
        };
        if !tlv_bytes.is_empty() {
            TlvIter::validate_block(tlv_bytes)?;
        }

        let Some(payload) = input.get(tlv_end..payload_end) else {
            return Err(ParseError::TruncatedPayload {
                expected: payload_len,
                actual: input.len().saturating_sub(tlv_end),
            });
        };
        let Some(raw) = input.get(..frame_end) else {
            return Err(ParseError::TruncatedChecksum {
                expected: CHECKSUM_LEN,
                actual: input.len().saturating_sub(payload_end),
            });
        };
        let Some(rest) = input.get(frame_end..) else {
            return Err(ParseError::TruncatedChecksum {
                expected: CHECKSUM_LEN,
                actual: input.len().saturating_sub(payload_end),
            });
        };

        Ok((
            Self {
                header,
                raw,
                tlv_bytes,
                payload,
                checksum: wire_crc,
            },
            rest,
        ))
    }

    /// Returns the decoded fixed packet header.
    #[inline]
    #[must_use]
    pub const fn header(&self) -> &PacketHeader {
        &self.header
    }

    /// Returns the packet type discriminant.
    #[inline]
    #[must_use]
    pub const fn packet_type(&self) -> PacketType {
        self.header.packet_type
    }

    /// Returns the QoS priority byte.
    #[inline]
    #[must_use]
    pub const fn priority(&self) -> u8 {
        self.header.priority
    }

    /// Returns the 16-bit flags bitmask.
    #[inline]
    #[must_use]
    pub const fn flags(&self) -> PacketFlags {
        self.header.flags
    }

    /// Returns the source endpoint identifier.
    #[inline]
    #[must_use]
    pub const fn source_id(&self) -> u32 {
        self.header.source_id
    }

    /// Returns the destination endpoint identifier.
    #[inline]
    #[must_use]
    pub const fn dest_id(&self) -> u32 {
        self.header.dest_id
    }

    /// Returns the flow sequence number.
    #[inline]
    #[must_use]
    pub const fn sequence_num(&self) -> u32 {
        self.header.sequence_num
    }

    /// Returns the raw borrowed TLV extension section bytes.
    #[inline]
    #[must_use]
    pub const fn tlv_bytes(&self) -> &'a [u8] {
        self.tlv_bytes
    }

    /// Returns a zero-copy iterator over all validated TLV extensions in this packet.
    #[inline]
    #[must_use]
    pub const fn tlvs(&self) -> TlvIter<'a> {
        TlvIter::new_unchecked(self.tlv_bytes)
    }

    /// Searches the TLV extensions in wire order and returns the first value matching `kind`.
    #[inline]
    #[must_use]
    pub fn find_tlv(&self, kind: u8) -> Option<&'a [u8]> {
        for tlv in self.tlvs() {
            if tlv.kind == kind {
                return Some(tlv.value);
            }
        }
        None
    }

    /// Returns the zero-copy borrowed payload slice.
    #[inline]
    #[must_use]
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// Returns the validated IEEE 802.3 CRC32 checksum from the wire trailer.
    #[inline]
    #[must_use]
    pub const fn checksum(&self) -> u32 {
        self.checksum
    }

    /// Returns the exact raw wire frame slice borrowed from the original input buffer.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.raw
    }

    /// Returns the exact total wire length of this packet frame in bytes.
    #[inline]
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        self.raw.len()
    }
}

/// Parses and validates only the fixed 24-byte packet header without inspecting body or CRC32.
///
/// Useful for streaming transports that peek the frame length before buffering the full packet.
#[inline]
pub fn parse_header(input: &[u8]) -> Result<PacketHeader, ParseError> {
    if input.is_empty() {
        return Err(ParseError::EmptyBuffer);
    }

    let Some(hdr_slice) = input.get(..HEADER_LEN) else {
        return Err(ParseError::TruncatedHeader {
            actual: input.len(),
            expected: HEADER_LEN,
        });
    };
    let Ok(hdr): Result<&[u8; HEADER_LEN], _> = hdr_slice.try_into() else {
        return Err(ParseError::TruncatedHeader {
            actual: hdr_slice.len(),
            expected: HEADER_LEN,
        });
    };

    let magic = [hdr[0], hdr[1]];
    if magic != MAGIC {
        return Err(ParseError::InvalidMagic { found: magic });
    }

    let version = hdr[2];
    if version != PROTOCOL_VERSION {
        return Err(ParseError::UnsupportedVersion { version });
    }

    let packet_type = PacketType::try_from(hdr[3])?;
    let priority = hdr[4];
    let reserved = hdr[5];
    let flags = PacketFlags::from_bits(u16::from_be_bytes([hdr[6], hdr[7]]));
    let source_id = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let dest_id = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
    let sequence_num = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let tlv_len = u16::from_be_bytes([hdr[20], hdr[21]]);
    let payload_len = u16::from_be_bytes([hdr[22], hdr[23]]);

    let tlv_len_usize = usize::from(tlv_len);
    if tlv_len_usize > MAX_TLV_LEN {
        return Err(ParseError::TlvTooLarge {
            len: tlv_len_usize,
            max: MAX_TLV_LEN,
        });
    }

    let payload_len_usize = usize::from(payload_len);
    if payload_len_usize > MAX_PAYLOAD_LEN {
        return Err(ParseError::PayloadTooLarge {
            len: payload_len_usize,
            max: MAX_PAYLOAD_LEN,
        });
    }

    Ok(PacketHeader {
        version,
        packet_type,
        priority,
        reserved,
        flags,
        source_id,
        dest_id,
        sequence_num,
        tlv_len,
        payload_len,
    })
}
