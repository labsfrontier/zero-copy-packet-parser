//! Error types for parsing, stream framing, and packet encoding.

use thiserror::Error;

/// Errors produced when parsing or validating a single binary packet frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ParseError {
    /// The supplied input slice is empty.
    #[error("input buffer is empty")]
    EmptyBuffer,

    /// The input slice ended before the fixed-size header was complete.
    #[error("truncated header: got {actual} bytes, need at least {expected}")]
    TruncatedHeader {
        /// Number of bytes available in the input buffer.
        actual: usize,
        /// Minimum header length required.
        expected: usize,
    },

    /// The first two bytes did not match the protocol magic (`0x5A, 0x43`).
    #[error("invalid packet magic bytes: {found:02x?}")]
    InvalidMagic {
        /// The two bytes found at the start of the buffer.
        found: [u8; 2],
    },

    /// The wire header declared a protocol version not supported by this parser.
    #[error("unsupported protocol version: {version}")]
    UnsupportedVersion {
        /// Wire version byte encountered.
        version: u8,
    },

    /// The packet type byte did not map to a known [`crate::PacketType`].
    #[error("unknown packet type discriminant: {raw:#04x}")]
    InvalidPacketType {
        /// Raw discriminant byte found in the header.
        raw: u8,
    },

    /// The declared TLV block length exceeded [`crate::MAX_TLV_LEN`].
    #[error("TLV block length {len} exceeds maximum {max}")]
    TlvTooLarge {
        /// Declared TLV block length in bytes.
        len: usize,
        /// Maximum permitted TLV block length.
        max: usize,
    },

    /// The declared payload length exceeded [`crate::MAX_PAYLOAD_LEN`].
    #[error("payload length {len} exceeds maximum {max}")]
    PayloadTooLarge {
        /// Declared payload length in bytes.
        len: usize,
        /// Maximum permitted payload length.
        max: usize,
    },

    /// The buffer ended before the declared TLV extension block finished.
    #[error("truncated TLV section: expected {expected} bytes, got {actual}")]
    TruncatedTlv {
        /// Declared TLV section length in bytes.
        expected: usize,
        /// Available bytes after the header.
        actual: usize,
    },

    /// The buffer ended before the declared payload finished.
    #[error("truncated payload: expected {expected} bytes, got {actual}")]
    TruncatedPayload {
        /// Declared payload length in bytes.
        expected: usize,
        /// Available bytes after the TLV section.
        actual: usize,
    },

    /// The buffer ended before the trailing 4-byte CRC32 checksum finished.
    #[error("truncated CRC32 trailer: expected {expected} bytes, got {actual}")]
    TruncatedChecksum {
        /// Required checksum length in bytes.
        expected: usize,
        /// Available bytes after the payload.
        actual: usize,
    },

    /// The trailing IEEE 802.3 CRC32 checksum did not match the computed value.
    #[error("CRC32 mismatch: wire={expected:#010x}, computed={computed:#010x}")]
    ChecksumMismatch {
        /// Checksum read from the wire frame.
        expected: u32,
        /// Checksum computed over the header, TLV block, and payload.
        computed: u32,
    },

    /// A TLV entry header was truncated or its declared value overran the TLV block.
    #[error("malformed TLV entry at byte offset {offset} within TLV block")]
    MalformedTlv {
        /// Byte offset within the TLV block where the invalid entry started.
        offset: usize,
    },

    /// Extra unparsed bytes remained after a complete packet in strict single-frame mode.
    #[error("unexpected trailing bytes: frame is {expected} bytes, buffer is {actual} bytes")]
    TrailingBytes {
        /// Exact wire length of the parsed packet frame.
        expected: usize,
        /// Total length of the supplied buffer.
        actual: usize,
    },
}

/// Error yielded by [`crate::PacketStream`] with the exact byte offset in the stream buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("stream parse error at byte offset {offset}: {source}")]
pub struct StreamError {
    /// Zero-based byte offset in the stream buffer where the malformed frame started.
    pub offset: usize,
    /// Underlying packet parsing failure.
    #[source]
    pub source: ParseError,
}

/// Errors produced when encoding a packet into a caller-supplied mutable byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EncodeError {
    /// The caller-provided output buffer is smaller than the encoded wire frame.
    #[error("output buffer too small: need {required} bytes, have {available}")]
    BufferTooSmall {
        /// Exact number of bytes required for the encoded frame.
        required: usize,
        /// Length of the supplied output buffer.
        available: usize,
    },

    /// The combined TLV section size exceeded [`crate::MAX_TLV_LEN`].
    #[error("encoded TLV block length {len} exceeds maximum {max}")]
    TlvTooLarge {
        /// Combined TLV block size in bytes.
        len: usize,
        /// Maximum permitted TLV block size.
        max: usize,
    },

    /// A single TLV entry's value exceeded the 16-bit wire length limit.
    #[error("single TLV value length {len} exceeds maximum {max}")]
    TlvValueTooLarge {
        /// Byte length of the offending TLV value.
        len: usize,
        /// Maximum representable TLV value length (`u16::MAX`).
        max: usize,
    },

    /// The payload size exceeded [`crate::MAX_PAYLOAD_LEN`].
    #[error("payload length {len} exceeds maximum {max}")]
    PayloadTooLarge {
        /// Byte length of the payload.
        len: usize,
        /// Maximum permitted payload length.
        max: usize,
    },
}
