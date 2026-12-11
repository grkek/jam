//! Converting the machine's counter into the units actors see.
//!
//! The kernel reads an architected counter that ticks at a boot-measured frequency. Actors see
//! nanoseconds. The conversion lives here, without hardware access, so it can be tested on the host.

/// Nanoseconds in one second.
pub const NANOSECONDS_PER_SECOND: u64 = 1_000_000_000;

/// Converts `ticks` of a counter running at `frequency` hertz into nanoseconds.
///
/// The product is computed in 128 bits, so a long uptime cannot overflow the intermediate value.
/// A result that does not fit saturates at `u64::MAX`, which is about 584 years. A frequency of
/// zero, which only an unconfigured counter reports, converts everything to zero rather than
/// dividing by it.
#[must_use]
pub const fn ticks_to_nanoseconds(ticks: u64, frequency: u64) -> u64 {
    if frequency == 0 {
        return 0;
    }
    let nanoseconds = (ticks as u128 * NANOSECONDS_PER_SECOND as u128) / frequency as u128;
    if nanoseconds > u64::MAX as u128 {
        u64::MAX
    } else {
        // The check above guarantees the value fits.
        #[allow(clippy::cast_possible_truncation)]
        {
            nanoseconds as u64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The frequency QEMU's `virt` board reports.
    const QEMU_FREQUENCY: u64 = 62_500_000;

    #[test]
    fn one_second_of_ticks_is_one_billion_nanoseconds() {
        assert_eq!(
            ticks_to_nanoseconds(QEMU_FREQUENCY, QEMU_FREQUENCY),
            NANOSECONDS_PER_SECOND
        );
    }

    #[test]
    fn a_single_tick_is_sixteen_nanoseconds_at_the_qemu_frequency() {
        assert_eq!(ticks_to_nanoseconds(1, QEMU_FREQUENCY), 16);
    }

    #[test]
    fn zero_ticks_is_zero_nanoseconds() {
        assert_eq!(ticks_to_nanoseconds(0, QEMU_FREQUENCY), 0);
    }

    #[test]
    fn conversion_never_goes_backwards() {
        let mut previous = 0;
        for ticks in (0..10_000_000_u64).step_by(7_919) {
            let now = ticks_to_nanoseconds(ticks, QEMU_FREQUENCY);
            assert!(now >= previous);
            previous = now;
        }
    }

    #[test]
    fn a_year_of_uptime_converts_without_overflow() {
        let year_of_ticks = 365 * 24 * 3600 * QEMU_FREQUENCY;
        assert_eq!(
            ticks_to_nanoseconds(year_of_ticks, QEMU_FREQUENCY),
            365 * 24 * 3600 * NANOSECONDS_PER_SECOND
        );
    }

    #[test]
    fn a_result_too_large_to_hold_saturates() {
        assert_eq!(ticks_to_nanoseconds(u64::MAX, 1), u64::MAX);
    }

    #[test]
    fn a_zero_frequency_does_not_divide_by_zero() {
        assert_eq!(ticks_to_nanoseconds(12_345, 0), 0);
    }

    #[test]
    fn a_faster_counter_gives_finer_resolution() {
        assert_eq!(ticks_to_nanoseconds(1, 1_000_000_000), 1);
        assert_eq!(ticks_to_nanoseconds(54, 54_000_000), 1_000);
    }
}
