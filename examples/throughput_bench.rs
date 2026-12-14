//! Zero-dependency `--release` throughput and latency benchmark harness.
//!
//! Run with:
//! `cargo run --release --example throughput_bench`

use std::hint::black_box;
use std::time::Instant;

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

struct BenchResult {
    name: &'static str,
    frame_bytes: usize,
    ns_per_pkt: f64,
    mpps: f64,
    gib_per_sec: f64,
}

fn measure<F>(
    name: &'static str,
    frame_bytes: usize,
    packets_per_call: usize,
    iterations: usize,
    rounds: usize,
    mut op: F,
) -> BenchResult
where
    F: FnMut() -> usize,
{
    // Warm up branch predictors and instruction/CRC lookup caches.
    let warmup_iters = (iterations / 10).max(1_000);
    let mut sink = 0usize;
    for _ in 0..warmup_iters {
        sink = sink.wrapping_add(op());
    }
    let _ = black_box(sink);

    let mut samples_ns = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        let mut acc = 0usize;
        for _ in 0..iterations {
            acc = acc.wrapping_add(op());
        }
        let elapsed = start.elapsed();
        let _ = black_box(acc);

        let total_packets = (iterations * packets_per_call) as f64;
        let ns_per_pkt = (elapsed.as_secs_f64() * 1e9) / total_packets;
        samples_ns.push(ns_per_pkt);
    }

    samples_ns.sort_by(f64::total_cmp);
    let median_ns = samples_ns[samples_ns.len() / 2];
    let mpps = 1_000.0 / median_ns;
    let bytes_per_sec = (frame_bytes as f64) * (1e9 / median_ns);
    let gib_per_sec = bytes_per_sec / (1024.0 * 1024.0 * 1024.0);

    BenchResult {
        name,
        frame_bytes,
        ns_per_pkt: median_ns,
        mpps,
        gib_per_sec,
    }
}

fn build_frame(target_wire_bytes: usize, with_tlvs: bool) -> Result<Vec<u8>, &'static str> {
    let ts = 1_734_100_000_123_456u64.to_be_bytes();
    let trace = [0xDE, 0xAD, 0xBE, 0xEF, 0x10, 0x20, 0x30, 0x40];
    let tag = b"edge-gw";
    let tlv_slice: &[Tlv<'_>] = if with_tlvs {
        &[
            Tlv::new(tlv_kind::TIMESTAMP_US, &ts),
            Tlv::new(tlv_kind::TRACE_ID, &trace),
            Tlv::new(tlv_kind::TENANT_TAG, tag),
        ]
    } else {
        &[]
    };

    let tlv_bytes: usize = tlv_slice
        .iter()
        .map(|t| TLV_HEADER_LEN + t.value.len())
        .sum();
    let overhead = HEADER_LEN + tlv_bytes + CHECKSUM_LEN;
    if target_wire_bytes < overhead {
        return Err("target_wire_bytes smaller than header + TLVs + CRC32");
    }

    let payload_len = target_wire_bytes - overhead;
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
    let Ok(written) = encode_packet(&spec, &mut out) else {
        return Err("encode_packet failed");
    };
    let written_len = written.len();
    out.truncate(written_len);
    Ok(out)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let router = Router::with_default_drop(BENCH_RULES);

    let f64 = build_frame(64, false)?;
    let f256 = build_frame(256, true)?;
    let f1024 = build_frame(1024, true)?;
    let f4096 = build_frame(4096, true)?;

    // Build a 64-packet contiguous stream buffer of 256-byte frames (16 KiB total).
    let batch_count = 64usize;
    let mut stream_buf = vec![0u8; batch_count * 256];
    let mut cursor = 0usize;
    let ts = 1_734_100_000_123_456u64.to_be_bytes();
    let trace = [0xDE, 0xAD, 0xBE, 0xEF, 0x10, 0x20, 0x30, 0x40];
    let tlvs = [
        Tlv::new(tlv_kind::TIMESTAMP_US, &ts),
        Tlv::new(tlv_kind::TRACE_ID, &trace),
        Tlv::new(tlv_kind::TENANT_TAG, b"edge-gw"),
    ];
    let tlv_wire_len: usize = tlvs.iter().map(Tlv::encoded_len).sum();
    let batch_payload_len = 256 - HEADER_LEN - tlv_wire_len - CHECKSUM_LEN;
    let mut batch_payload = vec![0x33u8; batch_payload_len];
    batch_payload[..7].copy_from_slice(b"METRIC:");

    for seq in 0..batch_count {
        let spec = PacketSpec {
            packet_type: PacketType::Telemetry,
            priority: 5,
            flags: PacketFlags::ENCRYPTED | PacketFlags::INTERNAL,
            source_id: 0x0A01_0042,
            dest_id: 0x0A02_0001,
            sequence_num: seq as u32,
            tlvs: &tlvs,
            payload: &batch_payload,
        };
        let _ = encode_into_stream(&spec, &mut stream_buf, &mut cursor)?;
    }
    stream_buf.truncate(cursor);

    let encode_spec = PacketSpec {
        packet_type: PacketType::Telemetry,
        priority: 5,
        flags: PacketFlags::ENCRYPTED | PacketFlags::INTERNAL,
        source_id: 0x0A01_0042,
        dest_id: 0x0A02_0001,
        sequence_num: 7,
        tlvs: &tlvs,
        payload: &batch_payload,
    };
    let mut encode_scratch = [0u8; 256];

    let rounds = 7;
    let results = [
        measure(
            "parse_header (header peek only)",
            64,
            1,
            2_000_000,
            rounds,
            || match parse_header(black_box(&f64)) {
                Ok(h) => usize::from(h.payload_len),
                Err(_) => 0,
            },
        ),
        measure(
            "parse + CRC32 (64 B frame)",
            64,
            1,
            1_000_000,
            rounds,
            || match PacketView::parse(black_box(&f64)) {
                Ok(p) => p.payload().len(),
                Err(_) => 0,
            },
        ),
        measure(
            "parse + CRC32 + 3 TLVs (256 B frame)",
            256,
            1,
            500_000,
            rounds,
            || match PacketView::parse(black_box(&f256)) {
                Ok(p) => p.payload().len(),
                Err(_) => 0,
            },
        ),
        measure(
            "parse + CRC32 + 3 TLVs (1024 B frame)",
            1024,
            1,
            200_000,
            rounds,
            || match PacketView::parse(black_box(&f1024)) {
                Ok(p) => p.payload().len(),
                Err(_) => 0,
            },
        ),
        measure(
            "parse + CRC32 + 3 TLVs (4096 B frame)",
            4096,
            1,
            100_000,
            rounds,
            || match PacketView::parse(black_box(&f4096)) {
                Ok(p) => p.payload().len(),
                Err(_) => 0,
            },
        ),
        measure(
            "parse + CRC32 + TLV + 8-rule Router (256 B)",
            256,
            1,
            500_000,
            rounds,
            || match PacketView::parse(black_box(&f256)) {
                Ok(p) => match router.route(&p) {
                    RouteAction::Forward { interface_id } => usize::from(interface_id),
                    RouteAction::Inspect { mirror_port } => usize::from(mirror_port),
                    RouteAction::Drop { .. } => 0,
                },
                Err(_) => 0,
            },
        ),
        measure(
            "route_stream 64-pkt batch (256 B/pkt)",
            256,
            batch_count,
            10_000,
            rounds,
            || {
                let mut forwarded = 0usize;
                let _ = router.route_stream(black_box(&stream_buf), |_pkt, action| {
                    if matches!(action, RouteAction::Forward { .. }) {
                        forwarded += 1;
                    }
                });
                forwarded
            },
        ),
        measure(
            "encode_packet + CRC32 (256 B, 3 TLVs)",
            256,
            1,
            500_000,
            rounds,
            || match encode_packet(black_box(&encode_spec), black_box(&mut encode_scratch)) {
                Ok(frame) => frame.len(),
                Err(_) => 0,
            },
        ),
    ];

    println!(
        "| Benchmark | Frame Size | Latency (ns/pkt) | Throughput (Mpps) | Bandwidth (GiB/s) |"
    );
    println!("| --- | ---: | ---: | ---: | ---: |");
    for r in &results {
        println!(
            "| {} | {} B | {:.1} ns | {:.2} Mpps | {:.2} GiB/s |",
            r.name, r.frame_bytes, r.ns_per_pkt, r.mpps, r.gib_per_sec
        );
    }

    Ok(())
}
