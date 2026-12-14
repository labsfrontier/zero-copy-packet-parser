//! High-speed `no_std` IEEE 802.3 CRC32 calculation using compile-time slice-by-16 tables.

use crc::{Crc, Table, CRC_32_ISO_HDLC};

/// Compile-time slice-by-16 IEEE 802.3 CRC32 lookup table (16 KiB in `.rodata`, zero heap).
const CRC32_ENGINE: Crc<u32, Table<16>> = Crc::<u32, Table<16>>::new(&CRC_32_ISO_HDLC);

/// Computes the IEEE 802.3 (`CRC-32/ISO-HDLC`) checksum over `data` without heap allocation.
#[inline]
#[must_use]
pub const fn crc32_ieee(data: &[u8]) -> u32 {
    CRC32_ENGINE.checksum(data)
}

#[cfg(test)]
mod tests {
    use super::crc32_ieee;

    #[test]
    fn ieee_standard_check_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }
}
