//! Comprehensive integration tests for zero-copy packet parsing, framing, encoding, and routing.

use zero_copy_packet_parser::{
    crc32_ieee, encode_into_stream, encode_packet, encoded_len, parse_header, tlv_kind, DropReason,
    EncodeError, IdMatcher, PacketFlags, PacketSpec, PacketStream, PacketType, PacketView,
    ParseError, RouteAction, RouteDecision, Router, Rule, Tlv, CHECKSUM_LEN, HEADER_LEN, MAGIC,
    MAX_PAYLOAD_LEN, MAX_TLV_LEN, MIN_PACKET_LEN, PROTOCOL_VERSION, TLV_HEADER_LEN,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn sample_spec<'a>(tlvs: &'a [Tlv<'a>], payload: &'a [u8]) -> PacketSpec<'a> {
    PacketSpec {
        packet_type: PacketType::Telemetry,
        priority: 5,
        flags: PacketFlags::ENCRYPTED | PacketFlags::TRACED | PacketFlags::INTERNAL,
        source_id: 0x0A00_0105,
        dest_id: 0x0A00_FF01,
        sequence_num: 42_001,
        tlvs,
        payload,
    }
}

#[test]
fn valid_packet_and_tlv_roundtrip_with_zero_copy_borrowing() -> TestResult {
    let ts_bytes = 1_734_100_000_123_456u64.to_be_bytes();
    let trace_id = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
    let tlvs = [
        Tlv::new(tlv_kind::TIMESTAMP_US, &ts_bytes),
        Tlv::new(tlv_kind::TRACE_ID, &trace_id),
        Tlv::new(tlv_kind::TENANT_TAG, b"edge-eu-west"),
    ];
    let payload = b"TEMP=24.6C;HUM=48.1%;PRESS=1013.2hPa";
    let spec = sample_spec(&tlvs, payload);

    let mut wire = [0u8; 512];
    let frame = encode_packet(&spec, &mut wire)?;
    assert_eq!(frame.len(), encoded_len(&spec)?);

    let packet = PacketView::parse(frame)?;
    assert_eq!(packet.header().version, PROTOCOL_VERSION);
    assert_eq!(packet.packet_type(), PacketType::Telemetry);
    assert_eq!(packet.priority(), 5);
    assert_eq!(
        packet.flags(),
        PacketFlags::ENCRYPTED | PacketFlags::TRACED | PacketFlags::INTERNAL
    );
    assert_eq!(packet.source_id(), 0x0A00_0105);
    assert_eq!(packet.dest_id(), 0x0A00_FF01);
    assert_eq!(packet.sequence_num(), 42_001);
    assert_eq!(packet.payload(), payload);
    assert_eq!(packet.as_bytes(), frame);

    let parsed_tlvs: Vec<Tlv<'_>> = packet.tlvs().collect();
    assert_eq!(parsed_tlvs.as_slice(), &tlvs);
    assert_eq!(
        packet.find_tlv(tlv_kind::TENANT_TAG),
        Some(b"edge-eu-west".as_slice())
    );
    assert_eq!(packet.find_tlv(tlv_kind::AUTH_KEY_ID), None);

    // Prove zero-copy pointer provenance: every borrowed slice points directly inside `frame`.
    let base = frame.as_ptr() as usize;
    let end = base + frame.len();
    let payload_ptr = packet.payload().as_ptr() as usize;
    assert!(payload_ptr >= base && payload_ptr + packet.payload().len() <= end);
    for tlv in packet.tlvs() {
        let ptr = tlv.value.as_ptr() as usize;
        assert!(ptr >= base && ptr + tlv.value.len() <= end);
    }

    Ok(())
}

#[test]
fn empty_buffer_rejected() {
    assert_eq!(PacketView::parse(&[]), Err(ParseError::EmptyBuffer));
    assert_eq!(parse_header(&[]), Err(ParseError::EmptyBuffer));
}

#[test]
fn truncated_header_rejected() {
    let partial = [MAGIC[0], MAGIC[1], PROTOCOL_VERSION, 0x01, 0x02];
    assert_eq!(
        PacketView::parse(&partial),
        Err(ParseError::TruncatedHeader {
            actual: 5,
            expected: HEADER_LEN,
        })
    );
}

#[test]
fn bad_magic_rejected() -> TestResult {
    let spec = sample_spec(&[], b"hello");
    let mut wire = [0u8; 64];
    let len = encode_packet(&spec, &mut wire)?.len();
    wire[0] = 0xFF;
    wire[1] = 0x00;

    assert_eq!(
        PacketView::parse(&wire[..len]),
        Err(ParseError::InvalidMagic {
            found: [0xFF, 0x00],
        })
    );
    Ok(())
}

#[test]
fn unsupported_version_rejected() -> TestResult {
    let spec = sample_spec(&[], b"hello");
    let mut wire = [0u8; 64];
    let len = encode_packet(&spec, &mut wire)?.len();
    wire[2] = 99;

    assert_eq!(
        PacketView::parse(&wire[..len]),
        Err(ParseError::UnsupportedVersion { version: 99 })
    );
    Ok(())
}

#[test]
fn invalid_packet_type_rejected() -> TestResult {
    let spec = sample_spec(&[], b"hello");
    let mut wire = [0u8; 64];
    let len = encode_packet(&spec, &mut wire)?.len();
    wire[3] = 0x7F;

    assert_eq!(
        PacketView::parse(&wire[..len]),
        Err(ParseError::InvalidPacketType { raw: 0x7F })
    );
    Ok(())
}

#[test]
fn truncated_tlv_section_rejected() -> TestResult {
    let tlvs = [Tlv::new(tlv_kind::TENANT_TAG, b"production-cluster")];
    let spec = sample_spec(&tlvs, b"body");
    let mut wire = [0u8; 128];
    let _len = encode_packet(&spec, &mut wire)?.len();
    let expected_tlv_len = TLV_HEADER_LEN + b"production-cluster".len();

    let cut = HEADER_LEN + 4;
    assert_eq!(
        PacketView::parse(&wire[..cut]),
        Err(ParseError::TruncatedTlv {
            expected: expected_tlv_len,
            actual: 4,
        })
    );
    Ok(())
}

#[test]
fn truncated_payload_rejected() -> TestResult {
    let tlvs = [Tlv::new(tlv_kind::ROUTING_HINT, b"shard-3")];
    let payload = b"0123456789abcdef";
    let spec = sample_spec(&tlvs, payload);
    let mut wire = [0u8; 128];
    let _len = encode_packet(&spec, &mut wire)?.len();

    let tlv_len = TLV_HEADER_LEN + b"shard-3".len();
    let cut = HEADER_LEN + tlv_len + 6;
    assert_eq!(
        PacketView::parse(&wire[..cut]),
        Err(ParseError::TruncatedPayload {
            expected: payload.len(),
            actual: 6,
        })
    );
    Ok(())
}

#[test]
fn truncated_crc_trailer_rejected() -> TestResult {
    let spec = sample_spec(&[], b"payload");
    let mut wire = [0u8; 64];
    let len = encode_packet(&spec, &mut wire)?.len();

    let cut = len - 2;
    assert_eq!(
        PacketView::parse(&wire[..cut]),
        Err(ParseError::TruncatedChecksum {
            expected: CHECKSUM_LEN,
            actual: 2,
        })
    );
    Ok(())
}

#[test]
fn corrupted_crc32_detected() -> TestResult {
    let spec = sample_spec(&[], b"critical telemetry");
    let mut wire = [0u8; 128];
    let len = encode_packet(&spec, &mut wire)?.len();

    let original_crc = u32::from_be_bytes([
        wire[len - 4],
        wire[len - 3],
        wire[len - 2],
        wire[len - 1],
    ]);

    // Flip one bit in the payload without updating the CRC trailer.
    wire[HEADER_LEN] ^= 0x01;
    let computed_crc = crc32_ieee(&wire[..len - CHECKSUM_LEN]);
    assert_ne!(original_crc, computed_crc);

    assert_eq!(
        PacketView::parse(&wire[..len]),
        Err(ParseError::ChecksumMismatch {
            expected: original_crc,
            computed: computed_crc,
        })
    );
    Ok(())
}

#[test]
fn malformed_tlv_overrun_rejected_with_exact_offset() -> TestResult {
    // Construct a valid frame with 1 valid TLV (5 bytes) + 1 malformed TLV claiming length 20
    // when only 2 value bytes remain inside the TLV section, with a valid CRC32 over the frame.
    let tlv_block: [u8; 10] = [
        tlv_kind::AUTH_KEY_ID,
        0x00,
        0x02,
        0xAA,
        0xBB, // valid 5-byte TLV at offset 0
        tlv_kind::TRACE_ID,
        0x00,
        0x14, // declares 20 bytes, but only 2 bytes left!
        0xCC,
        0xDD,
    ];
    let payload = b"ok";
    let mut wire = [0u8; HEADER_LEN + 10 + 2 + CHECKSUM_LEN];

    wire[0..2].copy_from_slice(&MAGIC);
    wire[2] = PROTOCOL_VERSION;
    wire[3] = PacketType::Data.as_u8();
    wire[4] = 1;
    wire[20..22].copy_from_slice(&(tlv_block.len() as u16).to_be_bytes());
    wire[22..24].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    wire[HEADER_LEN..HEADER_LEN + tlv_block.len()].copy_from_slice(&tlv_block);
    let payload_start = HEADER_LEN + tlv_block.len();
    wire[payload_start..payload_start + payload.len()].copy_from_slice(payload);

    let body_len = payload_start + payload.len();
    let crc = crc32_ieee(&wire[..body_len]);
    wire[body_len..body_len + CHECKSUM_LEN].copy_from_slice(&crc.to_be_bytes());

    assert_eq!(
        PacketView::parse(&wire),
        Err(ParseError::MalformedTlv { offset: 5 })
    );
    Ok(())
}

#[test]
fn malformed_tlv_truncated_entry_header_rejected() -> TestResult {
    // TLV block of length 2 cannot even hold a single 3-byte TLV header.
    let mut wire = [0u8; HEADER_LEN + 2 + CHECKSUM_LEN];
    wire[0..2].copy_from_slice(&MAGIC);
    wire[2] = PROTOCOL_VERSION;
    wire[3] = PacketType::Control.as_u8();
    wire[20..22].copy_from_slice(&2u16.to_be_bytes());
    wire[HEADER_LEN] = tlv_kind::TIMESTAMP_US;
    wire[HEADER_LEN + 1] = 0x00;

    let body_len = HEADER_LEN + 2;
    let crc = crc32_ieee(&wire[..body_len]);
    wire[body_len..body_len + CHECKSUM_LEN].copy_from_slice(&crc.to_be_bytes());

    assert_eq!(
        PacketView::parse(&wire),
        Err(ParseError::MalformedTlv { offset: 0 })
    );
    Ok(())
}

#[test]
fn zero_length_payload_and_empty_tlvs_valid() -> TestResult {
    let spec = PacketSpec {
        packet_type: PacketType::Heartbeat,
        priority: 0,
        flags: PacketFlags::NONE,
        source_id: 1,
        dest_id: 2,
        sequence_num: 0,
        tlvs: &[],
        payload: &[],
    };

    let mut wire = [0u8; MIN_PACKET_LEN];
    let frame = encode_packet(&spec, &mut wire)?;
    assert_eq!(frame.len(), MIN_PACKET_LEN);

    let packet = PacketView::parse(frame)?;
    assert_eq!(packet.packet_type(), PacketType::Heartbeat);
    assert!(packet.payload().is_empty());
    assert_eq!(packet.tlvs().count(), 0);
    Ok(())
}

#[test]
fn max_payload_boundary_accepted_and_over_limit_rejected() -> TestResult {
    let max_payload = vec![0x5Au8; MAX_PAYLOAD_LEN];
    let spec = sample_spec(&[], &max_payload);

    let mut wire = vec![0u8; HEADER_LEN + MAX_PAYLOAD_LEN + CHECKSUM_LEN];
    let frame = encode_packet(&spec, &mut wire)?;
    let packet = PacketView::parse(frame)?;
    assert_eq!(packet.payload().len(), MAX_PAYLOAD_LEN);
    assert_eq!(packet.payload(), max_payload.as_slice());

    // Encoder rejects payload of MAX_PAYLOAD_LEN + 1.
    let oversized_payload = vec![0xA5u8; MAX_PAYLOAD_LEN + 1];
    let oversized_spec = sample_spec(&[], &oversized_payload);
    assert_eq!(
        encoded_len(&oversized_spec),
        Err(EncodeError::PayloadTooLarge {
            len: MAX_PAYLOAD_LEN + 1,
            max: MAX_PAYLOAD_LEN,
        })
    );

    // Parser rejects wire headers declaring payload_len = MAX_PAYLOAD_LEN + 1.
    let mut bad_header = [0u8; HEADER_LEN];
    bad_header[0..2].copy_from_slice(&MAGIC);
    bad_header[2] = PROTOCOL_VERSION;
    bad_header[3] = PacketType::Data.as_u8();
    bad_header[22..24].copy_from_slice(&((MAX_PAYLOAD_LEN + 1) as u16).to_be_bytes());
    assert_eq!(
        PacketView::parse(&bad_header),
        Err(ParseError::PayloadTooLarge {
            len: MAX_PAYLOAD_LEN + 1,
            max: MAX_PAYLOAD_LEN,
        })
    );
    Ok(())
}

#[test]
fn max_tlv_boundary_rejected_when_exceeded() {
    let mut bad_header = [0u8; HEADER_LEN];
    bad_header[0..2].copy_from_slice(&MAGIC);
    bad_header[2] = PROTOCOL_VERSION;
    bad_header[3] = PacketType::Data.as_u8();
    bad_header[20..22].copy_from_slice(&((MAX_TLV_LEN + 1) as u16).to_be_bytes());

    assert_eq!(
        PacketView::parse(&bad_header),
        Err(ParseError::TlvTooLarge {
            len: MAX_TLV_LEN + 1,
            max: MAX_TLV_LEN,
        })
    );
}

#[test]
fn trailing_bytes_rejected_in_parse_and_returned_in_parse_prefix() -> TestResult {
    let spec = sample_spec(&[], b"exact-frame");
    let mut wire = [0u8; 128];
    let frame_len = encode_packet(&spec, &mut wire)?.len();
    wire[frame_len..frame_len + 4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    let extended = &wire[..frame_len + 4];

    assert_eq!(
        PacketView::parse(extended),
        Err(ParseError::TrailingBytes {
            expected: frame_len,
            actual: frame_len + 4,
        })
    );

    let (packet, tail) = PacketView::parse_prefix(extended)?;
    assert_eq!(packet.payload(), b"exact-frame");
    assert_eq!(tail, &[0xDE, 0xAD, 0xBE, 0xEF]);
    Ok(())
}

#[test]
fn multi_packet_stream_parsing_and_exact_error_offset() -> TestResult {
    let mut stream_buf = [0u8; 512];
    let mut cursor = 0usize;

    let p1 = PacketSpec {
        packet_type: PacketType::Heartbeat,
        priority: 1,
        flags: PacketFlags::NONE,
        source_id: 100,
        dest_id: 200,
        sequence_num: 1,
        tlvs: &[],
        payload: b"ping",
    };
    let p2 = PacketSpec {
        packet_type: PacketType::Data,
        priority: 4,
        flags: PacketFlags::ACK_REQUIRED,
        source_id: 100,
        dest_id: 200,
        sequence_num: 2,
        tlvs: &[Tlv::new(tlv_kind::ROUTING_HINT, b"eu")],
        payload: b"chunk-two",
    };
    let p3 = PacketSpec {
        packet_type: PacketType::Alert,
        priority: 9,
        flags: PacketFlags::URGENT,
        source_id: 100,
        dest_id: 200,
        sequence_num: 3,
        tlvs: &[],
        payload: b"overtemp",
    };

    let len1 = encode_into_stream(&p1, &mut stream_buf, &mut cursor)?;
    let len2 = encode_into_stream(&p2, &mut stream_buf, &mut cursor)?;
    let len3 = encode_into_stream(&p3, &mut stream_buf, &mut cursor)?;

    // First verify clean 3-packet stream.
    let mut stream = PacketStream::new(&stream_buf[..cursor]);
    let mut seqs = Vec::new();
    for item in &mut stream {
        let pkt = item?;
        seqs.push(pkt.sequence_num());
    }
    assert_eq!(seqs, vec![1, 2, 3]);
    assert_eq!(stream.bytes_consumed(), len1 + len2 + len3);
    assert!(stream.remaining().is_empty());
    assert!(!stream.has_failed());

    // Now corrupt the 3rd packet's payload so its CRC32 fails, and verify exact offset.
    let p3_offset = len1 + len2;
    stream_buf[p3_offset + HEADER_LEN] ^= 0xFF;

    let mut failing_stream = PacketStream::new(&stream_buf[..cursor]);
    let first = failing_stream.next();
    assert!(matches!(first, Some(Ok(pkt)) if pkt.sequence_num() == 1));
    let second = failing_stream.next();
    assert!(matches!(second, Some(Ok(pkt)) if pkt.sequence_num() == 2));

    let third = failing_stream.next();
    assert!(matches!(
        third,
        Some(Err(err))
            if err.offset == p3_offset && matches!(err.source, ParseError::ChecksumMismatch { .. })
    ));
    assert!(failing_stream.has_failed());
    assert_eq!(failing_stream.bytes_consumed(), p3_offset);
    // FusedIterator contract: subsequent calls yield None.
    assert_eq!(failing_stream.next(), None);
    Ok(())
}

#[test]
fn encoder_rejects_insufficient_output_buffer() {
    let spec = sample_spec(&[], b"some payload");
    let mut tiny = [0u8; 10];
    assert_eq!(
        encode_packet(&spec, &mut tiny),
        Err(EncodeError::BufferTooSmall {
            required: HEADER_LEN + 12 + CHECKSUM_LEN,
            available: 10,
        })
    );
}

#[test]
fn routing_rule_precedence_masks_flags_and_payload_prefix() -> TestResult {
    const DROP_FRAG: RouteAction = RouteAction::Drop {
        reason: DropReason::BlockedFlag,
    };
    const INSPECT_9: RouteAction = RouteAction::Inspect { mirror_port: 9 };
    const FWD_2: RouteAction = RouteAction::Forward { interface_id: 2 };
    const FWD_1: RouteAction = RouteAction::Forward { interface_id: 1 };

    const RULES: &[Rule<'static>] = &[
        Rule::new("drop-untrusted-fragments", DROP_FRAG)
            .with_required_flags(PacketFlags::FRAGMENT)
            .with_forbidden_flags(PacketFlags::INTERNAL),
        Rule::new("inspect-traced-alerts", INSPECT_9)
            .with_packet_type(PacketType::Alert)
            .with_min_priority(7)
            .with_required_flags(PacketFlags::TRACED),
        Rule::new("forward-telemetry-subnet", FWD_2)
            .with_packet_type(PacketType::Telemetry)
            .with_source(IdMatcher::Masked {
                value: 0x0A10_0000,
                mask: 0xFFFF_0000,
            })
            .with_dest(IdMatcher::Range {
                start: 1_000,
                end: 2_000,
            })
            .with_payload_prefix(b"METRIC:")
            .with_required_tlv(tlv_kind::TIMESTAMP_US),
        Rule::new("forward-control-exact", FWD_1)
            .with_packet_type(PacketType::Control)
            .with_dest(IdMatcher::Exact(42)),
    ];

    let router = Router::with_default_drop(RULES);
    let mut buf = [0u8; 256];

    // 1. Untrusted fragment matches rule 0 (Drop::BlockedFlag).
    let frag_spec = PacketSpec {
        packet_type: PacketType::Alert,
        priority: 10,
        flags: PacketFlags::FRAGMENT | PacketFlags::TRACED,
        source_id: 1,
        dest_id: 2,
        sequence_num: 1,
        tlvs: &[],
        payload: b"frag",
    };
    let frag_pkt = PacketView::parse(encode_packet(&frag_spec, &mut buf)?)?;
    assert_eq!(
        router.evaluate(&frag_pkt),
        RouteDecision {
            action: RouteAction::Drop {
                reason: DropReason::BlockedFlag,
            },
            matched_rule_index: Some(0),
            matched_rule_name: Some("drop-untrusted-fragments"),
        }
    );

    // 2. Internal traced alert skips rule 0 (forbidden INTERNAL) and hits rule 1 (Inspect).
    let alert_spec = PacketSpec {
        packet_type: PacketType::Alert,
        priority: 8,
        flags: PacketFlags::FRAGMENT | PacketFlags::INTERNAL | PacketFlags::TRACED,
        source_id: 1,
        dest_id: 2,
        sequence_num: 2,
        tlvs: &[],
        payload: b"intrusion",
    };
    let alert_pkt = PacketView::parse(encode_packet(&alert_spec, &mut buf)?)?;
    assert_eq!(
        router.route(&alert_pkt),
        RouteAction::Inspect { mirror_port: 9 }
    );

    // 3. Telemetry matching source mask, dest range, prefix, and TLV -> Forward(2).
    let ts = 12345u64.to_be_bytes();
    let tlvs = [Tlv::new(tlv_kind::TIMESTAMP_US, &ts)];
    let telem_spec = PacketSpec {
        packet_type: PacketType::Telemetry,
        priority: 3,
        flags: PacketFlags::NONE,
        source_id: 0x0A10_42AB,
        dest_id: 1_500,
        sequence_num: 3,
        tlvs: &tlvs,
        payload: b"METRIC:cpu=12%",
    };
    let telem_pkt = PacketView::parse(encode_packet(&telem_spec, &mut buf)?)?;
    assert_eq!(
        router.route(&telem_pkt),
        RouteAction::Forward { interface_id: 2 }
    );

    // 4. Same telemetry with non-matching payload prefix falls through to DefaultPolicy drop.
    let wrong_prefix_spec = PacketSpec {
        payload: b"OTHER:cpu=12%",
        ..telem_spec
    };
    let wrong_prefix_pkt = PacketView::parse(encode_packet(&wrong_prefix_spec, &mut buf)?)?;
    assert_eq!(
        router.evaluate(&wrong_prefix_pkt),
        RouteDecision {
            action: RouteAction::Drop {
                reason: DropReason::DefaultPolicy,
            },
            matched_rule_index: None,
            matched_rule_name: None,
        }
    );

    // 5. Control packet to exact dest 42 -> Forward(1).
    let ctrl_spec = PacketSpec {
        packet_type: PacketType::Control,
        priority: 1,
        flags: PacketFlags::ACK_REQUIRED,
        source_id: 99,
        dest_id: 42,
        sequence_num: 4,
        tlvs: &[],
        payload: b"SYNC",
    };
    let ctrl_pkt = PacketView::parse(encode_packet(&ctrl_spec, &mut buf)?)?;
    assert_eq!(
        router.route(&ctrl_pkt),
        RouteAction::Forward { interface_id: 1 }
    );

    Ok(())
}

#[test]
fn route_stream_processes_batch_in_single_pass() -> TestResult {
    const FWD_7: RouteAction = RouteAction::Forward { interface_id: 7 };
    const INSPECT_3: RouteAction = RouteAction::Inspect { mirror_port: 3 };
    const RULES: &[Rule<'static>] = &[
        Rule::new("forward-data", FWD_7).with_packet_type(PacketType::Data),
        Rule::new("inspect-alerts", INSPECT_3).with_packet_type(PacketType::Alert),
    ];
    let router = Router::with_default_drop(RULES);

    let mut wire = [0u8; 512];
    let mut cursor = 0usize;

    let specs = [
        PacketSpec {
            packet_type: PacketType::Data,
            priority: 2,
            flags: PacketFlags::NONE,
            source_id: 1,
            dest_id: 2,
            sequence_num: 10,
            tlvs: &[],
            payload: b"alpha",
        },
        PacketSpec {
            packet_type: PacketType::Alert,
            priority: 9,
            flags: PacketFlags::URGENT,
            source_id: 1,
            dest_id: 2,
            sequence_num: 11,
            tlvs: &[],
            payload: b"beta",
        },
        PacketSpec {
            packet_type: PacketType::Heartbeat,
            priority: 0,
            flags: PacketFlags::NONE,
            source_id: 1,
            dest_id: 2,
            sequence_num: 12,
            tlvs: &[],
            payload: b"",
        },
    ];

    for spec in &specs {
        let _written = encode_into_stream(spec, &mut wire, &mut cursor)?;
    }

    let mut actions = Vec::new();
    let count = router.route_stream(&wire[..cursor], |pkt, action| {
        actions.push((pkt.sequence_num(), action));
    })?;

    assert_eq!(count, 3);
    assert_eq!(
        actions,
        vec![
            (10, RouteAction::Forward { interface_id: 7 }),
            (11, RouteAction::Inspect { mirror_port: 3 }),
            (
                12,
                RouteAction::Drop {
                    reason: DropReason::DefaultPolicy,
                }
            ),
        ]
    );
    Ok(())
}

#[test]
fn empty_stream_and_error_display_messages() {
    let mut empty = PacketStream::new(&[]);
    assert_eq!(empty.next(), None);
    assert_eq!(empty.bytes_consumed(), 0);
    assert!(!empty.has_failed());

    let err = ParseError::InvalidMagic {
        found: [0x12, 0x34],
    };
    let msg = format!("{err}");
    assert!(msg.contains("12"));
    assert!(msg.contains("34"));

    let enc_msg = format!(
        "{}",
        EncodeError::BufferTooSmall {
            required: 64,
            available: 12,
        }
    );
    assert!(enc_msg.contains("64"));
    assert!(enc_msg.contains("12"));
}
