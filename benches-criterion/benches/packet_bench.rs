//! Criterion benchmarks for `zero-copy-packet-parser`.
//!
//! Run with:
//! `cargo bench --manifest-path benches-criterion/Cargo.toml`

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use zero_copy_packet_parser::{
    encode_into_stream, encode_packet, parse_header, tlv_kind, DropReason, IdMatcher, PacketFlags,
    PacketSpec, PacketType, PacketView, RouteAction, Router, Rule, Tlv, CHECKSUM_LEN, HEADER_LEN,
    TLV_HEADER_LEN,
};

const DROP_FRAG: RouteAction = RouteAction::Drop {
    reason: DropReason::BlockedFlag,
};
const DROP_ACCESS: RouteAction = RouteAction::Drop {
    reason: DropReason::AccessDenied,
};
const INSPECT_9: RouteAction = RouteAction::Inspect { mirror_port: 9 };
const FWD_1: RouteAction = RouteAction::Forward { interface_id: 1 };
const FWD_2: RouteAction = RouteAction::Forward { interface_id: 2 };
const FWD_3: RouteAction = RouteAction::Forward { interface_id: 3 };
const FWD_4: RouteAction = RouteAction::Forward { interface_id: 4 };
const FWD_5: RouteAction = RouteAction::Forward { interface_id: 5 };

const BENCH_RULES: &[Rule<'static>] = &[
    Rule::new("drop-untrusted-fragments", DROP_FRAG)
        .with_required_flags(PacketFlags::FRAGMENT)
        .with_forbidden_flags(PacketFlags::INTERNAL),
    Rule::new("inspect-traced-alerts", INSPECT_9)
        .with_packet_type(PacketType::Alert)
        .with_min_priority(7)
        .with_required_flags(PacketFlags::TRACED),
    Rule::new("forward-control-mesh", FWD_1)
        .with_packet_type(PacketType::Control)
        .with_dest(IdMatcher::Exact(0x0A00_0001)),
    Rule::new("forward-heartbeat", FWD_2).with_packet_type(PacketType::Heartbeat),
    Rule::new("drop-blocked-source", DROP_ACCESS).with_source(IdMatcher::Range {
        start: 0xFFFF_0000,
        end: 0xFFFF_FFFF,
    }),
    Rule::new("forward-urgent-data", FWD_3)
        .with_packet_type(PacketType::Data)
        .with_required_flags(PacketFlags::URGENT),
    Rule::new("forward-telemetry-subnet", FWD_4)
        .with_packet_type(PacketType::Telemetry)
        .with_source(IdMatcher::Masked {
            value: 0x0A00_0000,
            mask: 0xFF00_0000,
        })
        .with_min_priority(3)
        .with_payload_prefix(b"METRIC:")
        .with_required_tlv(tlv_kind::TIMESTAMP_US),
    Rule::new("forward-fallback-data", FWD_5).with_packet_type(PacketType::Data),
];

fn build_frame(target_wire_bytes: usize, with_tlvs: bool) -> Option<Vec<u8>> {
    let ts = 1_734_100_000_123_456u64.to_be_bytes();
    let trace = [0xDE, 0xAD, 0xBE, 0xEF, 0x10, 0x20, 0x30, 0x40];
    let tlv_slice: &[Tlv<'_>] = if with_tlvs {
        &[
            Tlv::new(tlv_kind::TIMESTAMP_US, &ts),
            Tlv::new(tlv_kind::TRACE_ID, &trace),
            Tlv::new(tlv_kind::TENANT_TAG, b"edge-gw"),
        ]
    } else {
        &[]
    };

    let tlv_bytes: usize = tlv_slice
        .iter()
        .map(|t| TLV_HEADER_LEN + t.value.len())
        .sum();
    let overhead = HEADER_LEN + tlv_bytes + CHECKSUM_LEN;
    let payload_len = target_wire_bytes.checked_sub(overhead)?;

    let mut payload = vec![0x42u8; payload_len];
    let prefix = b"METRIC:";
    if payload.len() >= prefix.len() {
        payload[..prefix.len()].copy_from_slice(prefix);
    }

    let spec = PacketSpec {
        packet_type: PacketType::Telemetry,
        priority: 5,
        flags: PacketFlags::ENCRYPTED | PacketFlags::INTERNAL,
        source_id: 0x0A01_0042,
        dest_id: 0x0A02_0001,
        sequence_num: 1_000,
        tlvs: tlv_slice,
        payload: &payload,
    };

    let mut out = vec![0u8; target_wire_bytes];
    let written_len = encode_packet(&spec, &mut out).ok()?.len();
    out.truncate(written_len);
    Some(out)
}

fn bench_parse_and_crc(c: &mut Criterion) {
    let mut group = c.benchmark_group("parse_and_crc");
    for (size, with_tlvs) in [(64, false), (256, true), (1024, true), (4096, true)] {
        let Some(frame) = build_frame(size, with_tlvs) else {
            continue;
        };
        group.throughput(Throughput::Bytes(frame.len() as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &frame, |b, data| {
            b.iter(|| PacketView::parse(black_box(data)));
        });
    }
    group.finish();

    if let Some(frame64) = build_frame(64, false) {
        c.bench_function("parse_header_only_64b", |b| {
            b.iter(|| parse_header(black_box(&frame64)));
        });
    }
}

fn bench_parse_and_route(c: &mut Criterion) {
    let router = Router::with_default_drop(BENCH_RULES);
    let Some(frame256) = build_frame(256, true) else {
        return;
    };

    let mut group = c.benchmark_group("parse_and_route");
    group.throughput(Throughput::Bytes(frame256.len() as u64));
    group.bench_function("256b_8_rules", |b| {
        b.iter(|| {
            let parsed = PacketView::parse(black_box(&frame256));
            parsed.map(|pkt| router.route(&pkt))
        });
    });
    group.finish();
}

fn bench_stream_batch(c: &mut Criterion) {
    let router = Router::with_default_drop(BENCH_RULES);
    let batch_count = 64usize;
    let ts = 1_734_100_000_123_456u64.to_be_bytes();
    let trace = [0xDE, 0xAD, 0xBE, 0xEF, 0x10, 0x20, 0x30, 0x40];
    let tlvs = [
        Tlv::new(tlv_kind::TIMESTAMP_US, &ts),
        Tlv::new(tlv_kind::TRACE_ID, &trace),
        Tlv::new(tlv_kind::TENANT_TAG, b"edge-gw"),
    ];
    let tlv_wire_len: usize = tlvs.iter().map(Tlv::encoded_len).sum();
    let payload_len = 256 - HEADER_LEN - tlv_wire_len - CHECKSUM_LEN;
    let mut payload = vec![0x33u8; payload_len];
    payload[..7].copy_from_slice(b"METRIC:");

    let mut stream_buf = vec![0u8; batch_count * 256];
    let mut cursor = 0usize;
    for seq in 0..batch_count {
        let spec = PacketSpec {
            packet_type: PacketType::Telemetry,
            priority: 5,
            flags: PacketFlags::ENCRYPTED | PacketFlags::INTERNAL,
            source_id: 0x0A01_0042,
            dest_id: 0x0A02_0001,
            sequence_num: seq as u32,
            tlvs: &tlvs,
            payload: &payload,
        };
        if encode_into_stream(&spec, &mut stream_buf, &mut cursor).is_err() {
            return;
        }
    }
    stream_buf.truncate(cursor);

    let mut group = c.benchmark_group("route_stream_batch");
    group.throughput(Throughput::Elements(batch_count as u64));
    group.bench_function("64_packets_256b", |b| {
        b.iter(|| {
            let mut forwarded = 0usize;
            let res = router.route_stream(black_box(&stream_buf), |_pkt, action| {
                if matches!(action, RouteAction::Forward { .. }) {
                    forwarded += 1;
                }
            });
            (res, forwarded)
        });
    });
    group.finish();
}

fn bench_encode(c: &mut Criterion) {
    let ts = 1_734_100_000_123_456u64.to_be_bytes();
    let trace = [0xDE, 0xAD, 0xBE, 0xEF, 0x10, 0x20, 0x30, 0x40];
    let tlvs = [
        Tlv::new(tlv_kind::TIMESTAMP_US, &ts),
        Tlv::new(tlv_kind::TRACE_ID, &trace),
        Tlv::new(tlv_kind::TENANT_TAG, b"edge-gw"),
    ];
    let tlv_wire_len: usize = tlvs.iter().map(Tlv::encoded_len).sum();
    let payload_len = 256 - HEADER_LEN - tlv_wire_len - CHECKSUM_LEN;
    let mut payload = vec![0x33u8; payload_len];
    payload[..7].copy_from_slice(b"METRIC:");

    let spec = PacketSpec {
        packet_type: PacketType::Telemetry,
        priority: 5,
        flags: PacketFlags::ENCRYPTED | PacketFlags::INTERNAL,
        source_id: 0x0A01_0042,
        dest_id: 0x0A02_0001,
        sequence_num: 7,
        tlvs: &tlvs,
        payload: &payload,
    };
    let mut scratch = [0u8; 256];

    let mut group = c.benchmark_group("encode_packet");
    group.throughput(Throughput::Bytes(256));
    group.bench_function("256b_3_tlvs", |b| {
        b.iter(|| {
            let encoded = encode_packet(black_box(&spec), black_box(&mut scratch));
            encoded.map(<[u8]>::len)
        });
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_parse_and_crc,
    bench_parse_and_route,
    bench_stream_batch,
    bench_encode
);
criterion_main!(benches);
