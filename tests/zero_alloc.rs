//! Integration test proving strictly ZERO dynamic heap allocations across the entire pipeline.
//!
//! A custom `#[global_allocator]` intercepts every `alloc` and `realloc` call in this test binary
//! and counts allocations using lock-free atomics. Because this binary contains a single test
//! entry point, no concurrent test threads can perturb the global allocation counters.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};

use zero_copy_packet_parser::{
    crc32_ieee, encode_into_stream, encode_packet, parse_header, tlv_kind, IdMatcher, PacketFlags,
    PacketSpec, PacketStream, PacketType, PacketView, RouteAction, Router, Rule, Tlv,
};

struct CountingAllocator;

static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static GLOBAL_ALLOC: CountingAllocator = CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_CALLS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

fn snapshot_allocs() -> (usize, usize) {
    (
        ALLOC_CALLS.load(Ordering::SeqCst),
        ALLOC_BYTES.load(Ordering::SeqCst),
    )
}

#[test]
fn strictly_zero_heap_allocations_across_full_pipeline() -> Result<(), &'static str> {
    const INSPECT_4: RouteAction = RouteAction::Inspect { mirror_port: 4 };
    const FWD_2: RouteAction = RouteAction::Forward { interface_id: 2 };
    const FWD_1: RouteAction = RouteAction::Forward { interface_id: 1 };

    const RULES: &[Rule<'static>] = &[
        Rule::new("inspect-traced", INSPECT_4).with_required_flags(PacketFlags::TRACED),
        Rule::new("forward-telemetry", FWD_2)
            .with_packet_type(PacketType::Telemetry)
            .with_source(IdMatcher::Masked {
                value: 0x0A00_0000,
                mask: 0xFF00_0000,
            })
            .with_min_priority(3)
            .with_payload_prefix(b"SENSOR:")
            .with_required_tlv(tlv_kind::TIMESTAMP_US),
        Rule::new("forward-data", FWD_1)
            .with_packet_type(PacketType::Data)
            .with_dest(IdMatcher::Range {
                start: 100,
                end: 999,
            }),
    ];
    let router = Router::with_default_drop(RULES);

    let ts = 1_734_100_000_000_000u64.to_be_bytes();
    let trace = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let tlvs = [
        Tlv::new(tlv_kind::TIMESTAMP_US, &ts),
        Tlv::new(tlv_kind::TRACE_ID, &trace),
        Tlv::new(tlv_kind::TENANT_TAG, b"core-router-01"),
    ];
    let spec = PacketSpec {
        packet_type: PacketType::Telemetry,
        priority: 6,
        flags: PacketFlags::ENCRYPTED | PacketFlags::INTERNAL,
        source_id: 0x0A01_0007,
        dest_id: 500,
        sequence_num: 9_001,
        tlvs: &tlvs,
        payload: b"SENSOR:temp=41.2;voltage=3.31;status=ok",
    };

    let mut single_buf = [0u8; 512];
    let mut stream_buf = [0u8; 4096];

    // Begin strictly zero-allocation measurement window.
    let (calls_before, bytes_before) = snapshot_allocs();

    // 1. Encode single packet into stack buffer.
    let Ok(frame) = encode_packet(&spec, &mut single_buf) else {
        return Err("encode_packet failed");
    };

    // 2. Peek header + compute CRC32 directly.
    let Ok(header) = parse_header(frame) else {
        return Err("parse_header failed");
    };
    let _crc = black_box(crc32_ieee(frame));
    assert_eq!(header.sequence_num, 9_001);

    // 3. Parse single packet + iterate all TLVs + lookup TLV + route.
    let Ok(packet) = PacketView::parse(frame) else {
        return Err("PacketView::parse failed");
    };
    let mut tlv_count = 0usize;
    let mut tlv_total_bytes = 0usize;
    for tlv in packet.tlvs() {
        tlv_count += 1;
        tlv_total_bytes += tlv.value.len();
    }
    assert_eq!(tlv_count, 3);
    let expected_tlv_bytes = ts.len() + trace.len() + b"core-router-01".len();
    assert_eq!(tlv_total_bytes, expected_tlv_bytes);
    assert_eq!(
        packet.find_tlv(tlv_kind::TENANT_TAG),
        Some(b"core-router-01".as_slice())
    );
    assert_eq!(
        router.route(&packet),
        RouteAction::Forward { interface_id: 2 }
    );

    // 4. Encode a 16-packet stream, iterate with PacketStream, and route with route_stream.
    let mut cursor = 0usize;
    for seq in 0..16u32 {
        let item_spec = PacketSpec {
            sequence_num: seq,
            flags: if seq % 4 == 0 {
                PacketFlags::TRACED
            } else {
                PacketFlags::INTERNAL
            },
            ..spec
        };
        if encode_into_stream(&item_spec, &mut stream_buf, &mut cursor).is_err() {
            return Err("encode_into_stream failed");
        }
    }

    let mut streamed_count = 0usize;
    for item in PacketStream::new(&stream_buf[..cursor]) {
        let Ok(pkt) = item else {
            return Err("PacketStream yielded error on valid stream");
        };
        let _ = black_box(pkt.payload());
        streamed_count += 1;
    }
    assert_eq!(streamed_count, 16);

    let mut inspected = 0usize;
    let mut forwarded = 0usize;
    let mut dropped = 0usize;
    let stream_slice = &stream_buf[..cursor];
    let routed_res = router.route_stream(stream_slice, |_pkt, action| match action {
        RouteAction::Inspect { .. } => inspected += 1,
        RouteAction::Forward { .. } => forwarded += 1,
        RouteAction::Drop { .. } => dropped += 1,
    });
    let Ok(routed_count) = routed_res else {
        return Err("route_stream failed");
    };

    assert_eq!(routed_count, 16);
    assert_eq!(inspected, 4);
    assert_eq!(forwarded, 12);
    assert_eq!(dropped, 0);

    let (calls_after, bytes_after) = snapshot_allocs();
    assert_eq!(
        calls_after - calls_before,
        0,
        "expected strictly 0 heap allocations during parse/TLV/CRC/stream/route pipeline"
    );
    assert_eq!(
        bytes_after - bytes_before,
        0,
        "expected strictly 0 heap bytes allocated during pipeline"
    );

    // Sanity check: confirm CountingAllocator observes a real heap allocation afterwards.
    let (check_before, _) = snapshot_allocs();
    let probe = black_box(Box::new([0xAAu8; 64]));
    let (check_after, _) = snapshot_allocs();
    drop(probe);
    assert!(
        check_after > check_before,
        "CountingAllocator self-check failed to record Box::new allocation"
    );

    Ok(())
}
