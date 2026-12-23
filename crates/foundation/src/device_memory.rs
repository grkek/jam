//! Device-memory grants: which register pages an actor may map, and where.
//!
//! An actor names a grant by index and never a physical address. Each grant has one fixed
//! virtual window, so repeated mapping reuses the same page tables.

use crate::page_table_entry::PAGE_BYTE_COUNT;

/// Most grants one actor can hold.
pub const DEVICE_GRANT_MAXIMUM_PER_ACTOR: usize = 4;
/// Start of the lower-half range used for device mappings.
pub const DEVICE_WINDOW_ADDRESS: usize = 0x0000_0050_0000_0000;
/// Distance between grant windows, which also bounds the size of one grant.
pub const DEVICE_WINDOW_STRIDE: usize = 2 * 1024 * 1024;

/// One region of device registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRegion {
    /// Page-aligned physical address of the first register page.
    pub physical_address: usize,
    /// Number of pages.
    pub page_count: usize,
}

#[derive(Clone, Copy, Debug)]
struct Grant {
    region: DeviceRegion,
    mapped: bool,
}

/// The grants held by one actor.
#[derive(Clone, Copy, Debug)]
pub struct DeviceGrants {
    grants: [Option<Grant>; DEVICE_GRANT_MAXIMUM_PER_ACTOR],
}

impl DeviceGrants {
    /// No authority over any device.
    pub const NONE: Self = Self {
        grants: [None; DEVICE_GRANT_MAXIMUM_PER_ACTOR],
    };

    /// Adds a grant and returns its index, or `None` if the region is invalid or the table full.
    pub fn grant(&mut self, region: DeviceRegion) -> Option<usize> {
        if region.physical_address % PAGE_BYTE_COUNT != 0
            || region.page_count == 0
            || region.page_count > DEVICE_WINDOW_STRIDE / PAGE_BYTE_COUNT
        {
            return None;
        }
        let (index, slot) = self
            .grants
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())?;
        *slot = Some(Grant {
            region,
            mapped: false,
        });
        Some(index)
    }

    /// The region and virtual address to map for `index`, if granted and not already mapped.
    #[must_use]
    pub fn unmapped(&self, index: usize) -> Option<(DeviceRegion, usize)> {
        let grant = (*self.grants.get(index)?)?;
        (!grant.mapped).then(|| (grant.region, window(index)))
    }

    /// The grant mapped at exactly `address`, with its region.
    #[must_use]
    pub fn mapped_at(&self, address: usize) -> Option<(usize, DeviceRegion)> {
        self.grants.iter().enumerate().find_map(|(index, slot)| {
            let grant = (*slot)?;
            (grant.mapped && window(index) == address).then_some((index, grant.region))
        })
    }

    /// Records whether the grant at `index` is mapped.
    pub fn set_mapped(&mut self, index: usize, mapped: bool) {
        if let Some(Some(grant)) = self.grants.get_mut(index) {
            grant.mapped = mapped;
        }
    }
}

const fn window(index: usize) -> usize {
    DEVICE_WINDOW_ADDRESS + index * DEVICE_WINDOW_STRIDE
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGION: DeviceRegion = DeviceRegion {
        physical_address: 0x0901_0000,
        page_count: 1,
    };

    #[test]
    fn only_granted_indexes_can_be_mapped_once() {
        let mut grants = DeviceGrants::NONE;
        assert_eq!(grants.unmapped(0), None);
        assert_eq!(grants.grant(REGION), Some(0));
        assert_eq!(grants.unmapped(0), Some((REGION, DEVICE_WINDOW_ADDRESS)));
        grants.set_mapped(0, true);
        assert_eq!(grants.unmapped(0), None);
        assert_eq!(grants.mapped_at(DEVICE_WINDOW_ADDRESS), Some((0, REGION)));
        assert_eq!(grants.mapped_at(DEVICE_WINDOW_ADDRESS + 8), None);
        grants.set_mapped(0, false);
        assert_eq!(grants.mapped_at(DEVICE_WINDOW_ADDRESS), None);
    }

    #[test]
    fn invalid_regions_and_a_full_table_are_refused() {
        let mut grants = DeviceGrants::NONE;
        for bad in [
            DeviceRegion {
                physical_address: 1,
                page_count: 1,
            },
            DeviceRegion {
                page_count: 0,
                ..REGION
            },
            DeviceRegion {
                page_count: 513,
                ..REGION
            },
        ] {
            assert_eq!(grants.grant(bad), None);
        }
        for index in 0..DEVICE_GRANT_MAXIMUM_PER_ACTOR {
            assert_eq!(grants.grant(REGION), Some(index));
        }
        assert_eq!(grants.grant(REGION), None);
    }
}
