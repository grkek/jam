//! Fast CRC32C (Castagnoli) checksums for Mule metadata and extents.

/// Reversed polynomial for CRC32C (Castagnoli).
const CRC32C_POLYNOMIAL: u32 = 0x82f6_3b78;

#[allow(clippy::cast_possible_truncation, clippy::indexing_slicing)]
const fn build_table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut byte_index = 0_usize;
    // `byte_index` is strictly bounded to 0..256, matching `table.len()` and fitting in `u32`.
    while byte_index < 256 {
        let mut value = byte_index as u32;
        let mut bit_index = 0_u32;
        while bit_index < 8 {
            if value & 1 == 1 {
                value = (value >> 1) ^ CRC32C_POLYNOMIAL;
            } else {
                value >>= 1;
            }
            bit_index += 1;
        }
        table[byte_index] = value;
        byte_index += 1;
    }
    table
}

static CRC32C_TABLE: [u32; 256] = build_table();

/// Computes the CRC32C checksum over `bytes`.
#[must_use]
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut state = !0_u32;
    for &byte in bytes {
        let table_index = usize::from((state.to_le_bytes().first().copied().unwrap_or(0)) ^ byte);
        let entry = CRC32C_TABLE.get(table_index).copied().unwrap_or(0);
        state = (state >> 8) ^ entry;
    }
    !state
}

#[cfg(test)]
mod tests {
    use super::crc32c;

    #[test]
    fn matches_standard_castagnoli_vector() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    }

    #[test]
    fn empty_slice_is_zero() {
        assert_eq!(crc32c(&[]), 0);
    }
}
