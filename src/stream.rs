//! Zero-copy stream framer/iterator over concatenated wire packets in a contiguous buffer.

use core::iter::FusedIterator;

use crate::error::StreamError;
use crate::parser::PacketView;

/// Zero-copy iterator that parses back-to-back wire frames directly from a contiguous byte slice.
///
/// On the first framing or checksum failure, `PacketStream` yields `Some(Err(StreamError))`
/// carrying the exact starting byte offset of the invalid frame and then terminates (`None`).
#[derive(Debug, Clone)]
pub struct PacketStream<'a> {
    remaining: &'a [u8],
    offset: usize,
    failed: bool,
}

impl<'a> PacketStream<'a> {
    /// Creates a new zero-copy stream parser over `buffer`.
    #[inline]
    #[must_use]
    pub const fn new(buffer: &'a [u8]) -> Self {
        Self {
            remaining: buffer,
            offset: 0,
            failed: false,
        }
    }

    /// Returns the total number of bytes consumed by successfully parsed frames so far.
    #[inline]
    #[must_use]
    pub const fn bytes_consumed(&self) -> usize {
        self.offset
    }

    /// Returns the unparsed tail slice of the input buffer.
    #[inline]
    #[must_use]
    pub const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }

    /// Returns `true` if a framing error was encountered and iteration has stopped.
    #[inline]
    #[must_use]
    pub const fn has_failed(&self) -> bool {
        self.failed
    }
}

impl<'a> Iterator for PacketStream<'a> {
    type Item = Result<PacketView<'a>, StreamError>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.remaining.is_empty() {
            return None;
        }

        let start_offset = self.offset;
        match PacketView::parse_prefix(self.remaining) {
            Ok((packet, rest)) => {
                self.offset += packet.wire_len();
                self.remaining = rest;
                Some(Ok(packet))
            }
            Err(source) => {
                self.failed = true;
                Some(Err(StreamError {
                    offset: start_offset,
                    source,
                }))
            }
        }
    }
}

impl FusedIterator for PacketStream<'_> {}
