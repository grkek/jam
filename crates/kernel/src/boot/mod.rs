//! Entry, device tree parsing, and secondary core bring-up.

pub mod device_tree;
pub mod entry;
pub mod secondary_cores;

#[cfg(feature = "residency")]
pub mod residency;

#[cfg(all(feature = "stress", not(feature = "residency")))]
pub mod stress;

#[cfg(feature = "benchmark")]
pub(crate) mod benchmark;
