//! Strict `#![no_std]`, zero-allocation, zero-copy binary packet parser, validator, stream
//! framer, and routing/filtering engine.
//!
//! Every parsed [`PacketView`], TLV extension ([`Tlv`]), and payload slice borrows directly from
//! the input buffer `&'a [u8]` using explicit lifetimes. The core library forbids `unsafe` code,
//! does not link `std` or `alloc`, and never panics or unwraps on untrusted wire input.
//!
//! # Example
//!
//! ```
//! use zero_copy_packet_parser::{
//!     encode_packet, tlv_kind, PacketFlags, PacketSpec, PacketType, PacketView, RouteAction,
//!     Router, Rule, Tlv,
//! };
//!
//! const RULES: &[Rule<'static>] = &[
//!     Rule::new("forward-telemetry", RouteAction::Forward { interface_id: 2 })
//!         .with_packet_type(PacketType::Telemetry)
//!         .with_payload_prefix(b"TEMP:"),
//! ];
//!
//! let mut buf = [0u8; 128];
//! let tlvs = [Tlv::new(tlv_kind::TENANT_TAG, b"edge-01")];
//! let spec = PacketSpec {
//!     packet_type: PacketType::Telemetry,
//!     priority: 5,
//!     flags: PacketFlags::INTERNAL,
//!     source_id: 0x0A00_0001,
//!     dest_id: 0x0A00_0002,
//!     sequence_num: 1,
//!     tlvs: &tlvs,
//!     payload: b"TEMP:23.5C",
//! };
//!
//! let frame = encode_packet(&spec, &mut buf);
//! assert!(frame.is_ok());
//! if let Ok(wire) = frame {
//!     let parsed = PacketView::parse(wire);
//!     assert!(parsed.is_ok());
//!     if let Ok(packet) = parsed {
//!         let router = Router::with_default_drop(RULES);
//!         assert_eq!(packet.payload(), b"TEMP:23.5C");
//!         assert_eq!(
//!             packet.find_tlv(tlv_kind::TENANT_TAG),
//!             Some(b"edge-01".as_slice())
//!         );
//!         assert_eq!(
//!             router.route(&packet),
//!             RouteAction::Forward { interface_id: 2 }
//!         );
//!     }
//! }
//! ```

#![no_std]
#![forbid(unsafe_code)]

pub mod checksum;
pub mod encoder;
pub mod error;
pub mod parser;
pub mod protocol;
pub mod router;
pub mod stream;

pub use checksum::crc32_ieee;
pub use encoder::{encode_into_stream, encode_packet, encoded_len, PacketSpec};
pub use error::{EncodeError, ParseError, StreamError};
pub use parser::{parse_header, PacketView};
pub use protocol::{tlv_kind, PacketFlags, PacketHeader, PacketType, Tlv, TlvIter};
pub use protocol::{
    CHECKSUM_LEN, HEADER_LEN, MAGIC, MAX_PACKET_LEN, MAX_PAYLOAD_LEN, MAX_TLV_LEN, MIN_PACKET_LEN,
    PROTOCOL_VERSION, TLV_HEADER_LEN,
};
pub use router::{DropReason, IdMatcher, RouteAction, RouteDecision, Router, Rule};
pub use stream::PacketStream;
