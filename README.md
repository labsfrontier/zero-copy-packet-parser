<p align="center">
  <img src="assets/emblem.jpg" alt="ZERO-COPY PACKET PARSER — by LIMITLESS (Barbu Mario-Mihael)" width="100%" />
</p>

# zero-copy-packet-parser

**Author:** LIMITLESS (Barbu Mario-Mihael)

A strict `#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation binary packet parser, validator, stream framer, encoder, and packet routing/filtering engine written in Rust.

Every parsed frame (`PacketView<'a>`), TLV extension (`Tlv<'a>`), and payload slice borrows directly from the caller's input buffer `&'a [u8]` using explicit lifetimes. No `std`, no `alloc`, no `Vec`, no `String`, no `Box`, and zero `.unwrap()` / `.expect()` / `panic!()` paths anywhere in the library.

## Key Properties

- **Strict `no_std` + Zero Heap Allocations**: Verified with `cargo check --no-default-features` and proven dynamically via a custom counting `#[global_allocator]` integration test ([`tests/zero_alloc.rs`](tests/zero_alloc.rs)) asserting **0 allocations / 0 heap bytes** across encoding, parsing, IEEE 802.3 CRC32 verification, TLV iteration, stream framing, and routing.
- **Zero `unsafe` Code**: Enforced crate-wide via `#![forbid(unsafe_code)]` in [`src/lib.rs`](src/lib.rs) while sustaining **26.75 Mpps** (64 B frames with full CRC32) and **2.87 GiB/s** (4096 B frames) on a single laptop core.
- **Zero Panics on Untrusted Input**: `[lints.clippy]` denies `unwrap_used`, `expect_used`, `panic`, `todo`, and `unimplemented`. All truncation, overrun, magic/version/type, trailing-byte, and checksum failures return typed `thiserror` errors (`ParseError`, `StreamError`, `EncodeError`).
- **ROM-Friendly Const Routing Tables**: `Rule<'r>` and `Router<'r>` are `const`-constructible so full L3/L4-style filtering and routing tables can live directly in `.rodata` / flash memory with zero RAM setup cost.

## Binary Wire Layout & Zero-Copy Borrowing Architecture

All multi-byte header, TLV length, and CRC32 fields are encoded in network byte order (big-endian).

```text
Wire Frame Layout (28 bytes minimum, 20,508 bytes maximum)
====================================================================================
Byte Offset   0               1               2               3
             +---------------+---------------+---------------+---------------+
0..4         |       Magic (0x5A, 0x43)      |  Version (1)  |  PacketType   |
             +---------------+---------------+---------------+---------------+
4..8         |   Priority    |   Reserved    |         Flags (u16)           |
             +---------------+---------------+---------------+---------------+
8..12        |                        Source ID (u32)                        |
             +---------------+---------------+---------------+---------------+
12..16       |                         Dest ID (u32)                         |
             +---------------+---------------+---------------+---------------+
16..20       |                      Sequence Num (u32)                       |
             +---------------+---------------+---------------+---------------+
20..24       |         TLV Len (u16)         |       Payload Len (u16)       |
             +---------------+---------------+---------------+---------------+
24..24+T     |  TLV Extension Block (repeated: kind:u8 | len:u16 | val[len]) |
             +---------------+---------------+---------------+---------------+
24+T..24+T+P |                   Payload Bytes (&'a [u8])                    |
             +---------------+---------------+---------------+---------------+
24+T+P..+4   |             IEEE 802.3 CRC32 Checksum (u32, BE)               |
             +---------------+---------------+---------------+---------------+

Zero-Copy Borrowing Model (input buffer: &'a [u8])
====================================================================================
input: &'a [u8]  [ Header (24B) | TLV 0 | TLV 1 | ... | Payload (P B) | CRC32 (4B) ]
                 ^              ^                     ^                            ^
                 |              |                     |                            |
PacketView<'a>:  +--- raw ------|---------------------|----------------------------+
                                +--- tlv_bytes -------+
                                |    (TlvIter<'a> yields Tlv<'a> { kind, value })
                                                      +--- payload ----------------+
                                                           (zero copies, zero heap)
```

## Measured Performance Benchmarks

Measured on a single core of **Intel(R) Core(TM) i7-8665U CPU @ 1.90GHz** (Linux x86_64, `rustc 1.96.1`, `--release`, median of 7 timed rounds after cache/branch warmup) running `cargo run --release --example throughput_bench`:

| Benchmark | Frame Size | Latency (ns/pkt) | Throughput (Mpps) | Bandwidth (GiB/s) |
| --- | ---: | ---: | ---: | ---: |
| `parse_header` (header peek only) | 64 B | 2.0 ns | 498.33 Mpps | 29.70 GiB/s |
| `parse` + CRC32 (no TLVs) | 64 B | 37.4 ns | 26.75 Mpps | 1.59 GiB/s |
| `parse` + CRC32 + 3 TLVs | 256 B | 94.0 ns | 10.63 Mpps | 2.54 GiB/s |
| `parse` + CRC32 + 3 TLVs | 1024 B | 342.6 ns | 2.92 Mpps | 2.78 GiB/s |
| `parse` + CRC32 + 3 TLVs | 4096 B | 1330.9 ns | 0.75 Mpps | 2.87 GiB/s |
| `parse` + CRC32 + TLV + 8-rule `Router` | 256 B | 120.4 ns | 8.30 Mpps | 1.98 GiB/s |
| `route_stream` 64-pkt batch | 256 B | 112.9 ns | 8.86 Mpps | 2.11 GiB/s |
| `encode_packet` + CRC32 (3 TLVs) | 256 B | 111.4 ns | 8.98 Mpps | 2.14 GiB/s |

Notes:
- Checksumming uses compile-time slice-by-16 IEEE 802.3 CRC32 lookup tables (`crc::Table<16>`, 16 KiB in `.rodata`, fitting cleanly in L1d cache with `#![forbid(unsafe_code)]`).
- A standalone Criterion 0.5 benchmark suite is also provided in [`benches-criterion/`](benches-criterion/Cargo.toml) (`cargo bench --manifest-path benches-criterion/Cargo.toml`) so the core crate remains lean and 100% offline-testable while CI validates Criterion benchmarks cleanly.

## Zero-Allocation Proof

[`tests/zero_alloc.rs`](tests/zero_alloc.rs) installs a lock-free `CountingAllocator` as `#[global_allocator]` and executes the complete library pipeline inside a single-threaded measurement window:

1. `encode_packet` into a stack buffer `[u8; 512]`
2. `parse_header` + `crc32_ieee`
3. `PacketView::parse` + `TlvIter` traversal + `find_tlv` + `Router::route`
4. `encode_into_stream` (16 concatenated frames) + `PacketStream` iteration + `Router::route_stream`

It asserts `alloc_calls_delta == 0` and `alloc_bytes_delta == 0`, followed by a self-check allocating a `Box<[u8; 64]>` to prove the instrumentation catches real heap allocations.

## Usage Example

```rust
use zero_copy_packet_parser::{
    tlv_kind, DropReason, IdMatcher, PacketFlags, PacketType, PacketView, RouteAction, Router,
    Rule,
};

const DROP_FRAG: RouteAction = RouteAction::Drop {
    reason: DropReason::BlockedFlag,
};
const FWD_TELEMETRY: RouteAction = RouteAction::Forward { interface_id: 2 };

const RULES: &[Rule<'static>] = &[
    Rule::new("drop-untrusted-fragments", DROP_FRAG)
        .with_required_flags(PacketFlags::FRAGMENT)
        .with_forbidden_flags(PacketFlags::INTERNAL),
    Rule::new("forward-telemetry-subnet", FWD_TELEMETRY)
        .with_packet_type(PacketType::Telemetry)
        .with_source(IdMatcher::Masked {
            value: 0x0A00_0000,
            mask: 0xFF00_0000,
        })
        .with_min_priority(3)
        .with_payload_prefix(b"TEMP:")
        .with_required_tlv(tlv_kind::TIMESTAMP_US),
];

fn handle_frame(wire_buf: &[u8]) -> Result<RouteAction, zero_copy_packet_parser::ParseError> {
    let packet = PacketView::parse(wire_buf)?;
    let router = Router::with_default_drop(RULES);
    Ok(router.route(&packet))
}
```

## Repository Structure

```text
zero-copy-packet-parser/
├── Cargo.toml                         # Strict no_std crate & Clippy deny lints
├── src/
│   ├── lib.rs                         # #![no_std], #![forbid(unsafe_code)], public re-exports
│   ├── protocol.rs                    # Header, PacketType, PacketFlags, Tlv, TlvIter
│   ├── parser.rs                      # PacketView<'a>, parse, parse_prefix, parse_header
│   ├── stream.rs                      # PacketStream<'a> zero-copy stream framer
│   ├── encoder.rs                     # encode_packet, encode_into_stream into &mut [u8]
│   ├── router.rs                      # Const-constructible Rule<'r>, IdMatcher, Router<'r>
│   ├── checksum.rs                    # Slice-by-16 no_std IEEE 802.3 CRC32
│   └── error.rs                       # thiserror no_std ParseError, StreamError, EncodeError
├── tests/
│   ├── packet_tests.rs                # 21 edge-case & pointer-provenance integration tests
│   └── zero_alloc.rs                  # Custom #[global_allocator] zero-allocation proof
├── examples/
│   └── throughput_bench.rs            # Zero-dependency --release throughput & latency harness
├── benches-criterion/                 # Standalone Criterion 0.5 benchmark suite
│   ├── Cargo.toml
│   ├── src/lib.rs
│   └── benches/packet_bench.rs
├── .github/workflows/ci.yml           # fmt, clippy, no_std, tests, bench compile checks
├── LICENSE                            # Proprietary Source-Available Security License (All Rights Reserved)
└── README.md
```

## Build, Test, and Benchmark Commands

```bash
# Verify strict no_std compilation with warnings denied
RUSTFLAGS="-D warnings" cargo check --no-default-features

# Run all unit, integration, doc, and zero-allocation proof tests
RUSTFLAGS="-D warnings" cargo test

# Run the zero-dependency release throughput benchmark
cargo run --release --example throughput_bench

# Run the standalone Criterion 0.5 benchmark suite (requires crates.io access)
cargo bench --manifest-path benches-criterion/Cargo.toml
```

## License

**Proprietary Source-Available License — Strict Security & Evaluation Only (All Rights Reserved).** Copyright (c) 2026 **LIMITLESS (Barbu Mario-Mihael)**. Strictly for authorized technical/security evaluation; modification, redistribution, commercial use, or resale without prior explicit written consent of the author is prohibited. See [LICENSE](LICENSE).