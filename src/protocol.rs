//! Wire protocol constants, header types, bitflags, and zero-copy TLV extension iterators.

use core::iter::FusedIterator;
use core::ops::{BitAnd, BitOr};

use crate::error::ParseError;

/// Two-byte protocol framing magic (`"ZC"`).
pub const MAGIC: [u8; 2] = [0x5A, 0x43];

/// Current wire protocol version supported by this library.
pub const PROTOCOL_VERSION: u8 = 1;

/// Fixed wire size of the packet header in bytes.
pub const HEADER_LEN: usize = 24;

/// Fixed wire size of the trailing IEEE 802.3 CRC32 checksum in bytes.
pub const CHECKSUM_LEN: usize = 4;

/// Minimum possible valid wire frame size (header + CRC32, empty TLVs and payload).
pub const MIN_PACKET_LEN: usize = HEADER_LEN + CHECKSUM_LEN;

/// Fixed wire size of a single TLV entry header (`kind: u8` + `length: u16`).
pub const TLV_HEADER_LEN: usize = 3;

/// Maximum permitted byte length of the TLV extension block.
pub const MAX_TLV_LEN: usize = 4_096;

/// Maximum permitted byte length of the packet payload.
pub const MAX_PAYLOAD_LEN: usize = 16_384;

/// Maximum possible valid wire frame size in bytes.
pub const MAX_PACKET_LEN: usize = HEADER_LEN + MAX_TLV_LEN + MAX_PAYLOAD_LEN + CHECKSUM_LEN;

/// Well-known TLV extension type discriminants.
pub mod tlv_kind {
    /// 64-bit big-endian Unix timestamp in microseconds (8 bytes).
    pub const TIMESTAMP_US: u8 = 0x01;
    /// Distributed tracing identifier (typically 8 or 16 bytes).
    pub const TRACE_ID: u8 = 0x02;
    /// UTF-8 or opaque tenant/service tag.
    pub const TENANT_TAG: u8 = 0x03;
    /// Upstream routing hint or shard key.
    pub const ROUTING_HINT: u8 = 0x04;
    /// Key identifier for payload authentication or encryption.
    pub const AUTH_KEY_ID: u8 = 0x05;
}

/// Discriminated packet classification encoded at header byte offset 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    /// Application or bulk data frame.
    Data = 0x01,
    /// Control-plane signaling and session management frame.
    Control = 0x02,
    /// Periodic metrics, sensor, or observability telemetry frame.
    Telemetry = 0x03,
    /// Liveness / keepalive heartbeat frame.
    Heartbeat = 0x04,
    /// High-priority anomaly or security alert frame.
    Alert = 0x05,
}

impl PacketType {
    /// Returns the wire discriminant byte for this packet type.
    #[inline]
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for PacketType {
    type Error = ParseError;

    #[inline]
    fn try_from(raw: u8) -> Result<Self, Self::Error> {
        match raw {
            0x01 => Ok(Self::Data),
            0x02 => Ok(Self::Control),
            0x03 => Ok(Self::Telemetry),
            0x04 => Ok(Self::Heartbeat),
            0x05 => Ok(Self::Alert),
            _ => Err(ParseError::InvalidPacketType { raw }),
        }
    }
}

/// 16-bit bitmask of per-packet handling flags encoded at header bytes `6..8`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct PacketFlags(u16);

impl PacketFlags {
    /// No flags set.
    pub const NONE: Self = Self(0x0000);
    /// Payload bytes are encrypted end-to-end.
    pub const ENCRYPTED: Self = Self(0x0001);
    /// Payload bytes are compressed.
    pub const COMPRESSED: Self = Self(0x0002);
    /// Packet is a fragment of a larger logical message.
    pub const FRAGMENT: Self = Self(0x0004);
    /// Receiver must acknowledge receipt of this sequence number.
    pub const ACK_REQUIRED: Self = Self(0x0008);
    /// Expedited low-latency forwarding requested.
    pub const URGENT: Self = Self(0x0010);
    /// Packet should be sampled or mirrored for diagnostics.
    pub const TRACED: Self = Self(0x0020);
    /// Packet targets a broadcast or multicast group.
    pub const BROADCAST: Self = Self(0x0040);
    /// Packet originated inside a trusted internal network segment.
    pub const INTERNAL: Self = Self(0x0080);

    /// Wraps raw wire flag bits into a [`PacketFlags`] value.
    #[inline]
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    /// Returns the raw 16-bit wire bitmask.
    #[inline]
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` if no flag bits are set.
    #[inline]
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[inline]
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if any bit in `other` is set in `self`.
    #[inline]
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Returns the bitwise union (`self | other`) of two flag sets.
    #[inline]
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns the bitwise intersection (`self & other`) of two flag sets.
    #[inline]
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

impl BitOr for PacketFlags {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitAnd for PacketFlags {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

/// Decoded fixed-size 24-byte wire header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketHeader {
    /// Wire protocol version (must equal [`PROTOCOL_VERSION`]).
    pub version: u8,
    /// Discriminated packet type.
    pub packet_type: PacketType,
    /// QoS priority level (`0` = lowest, `255` = highest).
    pub priority: u8,
    /// Reserved alignment byte preserved from the wire header.
    pub reserved: u8,
    /// 16-bit handling flags bitmask.
    pub flags: PacketFlags,
    /// Logical source endpoint or node identifier.
    pub source_id: u32,
    /// Logical destination endpoint or node identifier.
    pub dest_id: u32,
    /// Per-flow sequence number.
    pub sequence_num: u32,
    /// Byte length of the TLV extension section.
    pub tlv_len: u16,
    /// Byte length of the payload section.
    pub payload_len: u16,
}

impl PacketHeader {
    /// Returns the total byte length of the complete frame described by this header.
    #[inline]
    #[must_use]
    pub const fn total_frame_len(&self) -> usize {
        HEADER_LEN + (self.tlv_len as usize) + (self.payload_len as usize) + CHECKSUM_LEN
    }
}

/// Zero-copy Type-Length-Value extension entry borrowing directly from the packet buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// Extension type discriminant.
    pub kind: u8,
    /// Borrowed extension value bytes.
    pub value: &'a [u8],
}

impl<'a> Tlv<'a> {
    /// Constructs a new borrowed TLV entry.
    #[inline]
    #[must_use]
    pub const fn new(kind: u8, value: &'a [u8]) -> Self {
        Self { kind, value }
    }

    /// Returns the wire byte length of this TLV entry (3-byte header + value bytes).
    #[inline]
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        TLV_HEADER_LEN + self.value.len()
    }
}

/// Zero-copy iterator over pre-validated TLV entries borrowed from a packet slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlvIter<'a> {
    remaining: &'a [u8],
}

impl<'a> TlvIter<'a> {
    /// Creates an iterator over an already-validated TLV byte block.
    #[inline]
    #[must_use]
    pub(crate) const fn new_unchecked(block: &'a [u8]) -> Self {
        Self { remaining: block }
    }

    /// Validates a raw TLV block and returns an iterator if all TLV boundaries are well-formed.
    pub fn from_bytes(block: &'a [u8]) -> Result<Self, ParseError> {
        Self::validate_block(block)?;
        Ok(Self { remaining: block })
    }

    /// Validates that every TLV entry fits cleanly within `block` and returns the entry count.
    pub fn validate_block(block: &[u8]) -> Result<usize, ParseError> {
        let mut cursor = block;
        let mut offset = 0usize;
        let mut count = 0usize;

        while !cursor.is_empty() {
            let Some(hdr) = cursor.get(..TLV_HEADER_LEN) else {
                return Err(ParseError::MalformedTlv { offset });
            };
            let Ok([_, len_hi, len_lo]): Result<[u8; TLV_HEADER_LEN], _> = hdr.try_into() else {
                return Err(ParseError::MalformedTlv { offset });
            };
            let value_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
            let entry_len = TLV_HEADER_LEN + value_len;

            let Some(next) = cursor.get(entry_len..) else {
                return Err(ParseError::MalformedTlv { offset });
            };
            cursor = next;
            offset += entry_len;
            count += 1;
        }

        Ok(count)
    }

    /// Returns the remaining unparsed TLV bytes.
    #[inline]
    #[must_use]
    pub const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = Tlv<'a>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining.is_empty() {
            return None;
        }

        let Some(hdr) = self.remaining.get(..TLV_HEADER_LEN) else {
            self.remaining = &[];
            return None;
        };
        let Ok([kind, len_hi, len_lo]): Result<[u8; TLV_HEADER_LEN], _> = hdr.try_into() else {
            self.remaining = &[];
            return None;
        };
        let value_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        let Some(rest) = self.remaining.get(TLV_HEADER_LEN..) else {
            self.remaining = &[];
            return None;
        };
        let Some(value) = rest.get(..value_len) else {
            self.remaining = &[];
            return None;
        };
        let Some(tail) = rest.get(value_len..) else {
            self.remaining = &[];
            return None;
        };

        self.remaining = tail;
        Some(Tlv { kind, value })
    }
}

impl FusedIterator for TlvIter<'_> {}

#[cfg(test)]
mod tests {
    use super::{
        PacketFlags, PacketHeader, PacketType, TlvIter, CHECKSUM_LEN, HEADER_LEN, PROTOCOL_VERSION,
    };
    use crate::error::ParseError;

    #[test]
    fn packet_flags_bitwise_operations() {
        let combined = PacketFlags::ENCRYPTED | PacketFlags::URGENT;
        assert!(!combined.is_empty());
        assert!(combined.contains(PacketFlags::ENCRYPTED));
        assert!(combined.contains(PacketFlags::URGENT));
        assert!(!combined.contains(PacketFlags::TRACED));
        assert!(combined.intersects(PacketFlags::URGENT | PacketFlags::BROADCAST));
        assert!(!combined.intersects(PacketFlags::TRACED | PacketFlags::INTERNAL));
        assert_eq!(combined & PacketFlags::ENCRYPTED, PacketFlags::ENCRYPTED);
        assert!(PacketFlags::NONE.is_empty());
    }

    #[test]
    fn packet_type_roundtrip_and_header_len() {
        let all = [
            PacketType::Data,
            PacketType::Control,
            PacketType::Telemetry,
            PacketType::Heartbeat,
            PacketType::Alert,
        ];
        for kind in all {
            assert_eq!(PacketType::try_from(kind.as_u8()), Ok(kind));
        }
        assert_eq!(
            PacketType::try_from(0x00),
            Err(ParseError::InvalidPacketType { raw: 0x00 })
        );

        let hdr = PacketHeader {
            version: PROTOCOL_VERSION,
            packet_type: PacketType::Data,
            priority: 3,
            reserved: 0,
            flags: PacketFlags::NONE,
            source_id: 1,
            dest_id: 2,
            sequence_num: 3,
            tlv_len: 12,
            payload_len: 64,
        };
        assert_eq!(hdr.total_frame_len(), HEADER_LEN + 12 + 64 + CHECKSUM_LEN);
    }

    #[test]
    fn tlv_iter_from_bytes_validates_and_iterates() {
        let valid = [0x01u8, 0x00, 0x02, 0xAA, 0xBB, 0x02, 0x00, 0x00];
        let iter = TlvIter::from_bytes(&valid);
        assert!(iter.is_ok());
        if let Ok(mut it) = iter {
            let first = it.next();
            assert!(matches!(first, Some(t) if t.kind == 0x01 && t.value == [0xAA, 0xBB]));
            let second = it.next();
            assert!(matches!(second, Some(t) if t.kind == 0x02 && t.value.is_empty()));
            assert_eq!(it.next(), None);
            assert!(it.remaining().is_empty());
        }

        let overrun = [0x01u8, 0x00, 0x05, 0xAA, 0xBB];
        assert_eq!(
            TlvIter::from_bytes(&overrun),
            Err(ParseError::MalformedTlv { offset: 0 })
        );
    }
}
