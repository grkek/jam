//! Mule — a copy-on-write, compress-by-default, deduplicating, self-maintaining filesystem
//! core for JAM.
//!
//! All metadata updates (including snapshots) commit atomically via ping-pong superblocks,
//! every extent is checksummed with CRC32C and compressed with LZ4 by default (falling back
//! to raw storage when data is incompressible), identical chunks deduplicate automatically
//! via refcounted content-addressable extents, and idle maintenance supports incremental
//! segment compaction, full-volume bit-rot scrubbing, and swarm manifest sync.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod checksum;
pub mod compression;
pub mod device;
pub mod store;
pub mod superblock;
pub mod swarm;

pub use compression::{Codec, CompressionPolicy};
pub use device::{BlockDevice, Memory, StorageError};
pub use store::{
    CompactReport, CorruptExtent, FileInfo, Mule, MuleConfiguration, ScrubReport, WriteStats,
    normalize_path,
};
pub use swarm::{ManifestDifference, ManifestEntry, diff_manifests};

#[cfg(test)]
mod tests {
    use super::{Memory, Mule, MuleConfiguration, StorageError, diff_manifests, normalize_path};

    fn test_config() -> MuleConfiguration {
        MuleConfiguration {
            segment_blocks: 8,
            chunk_size: 1024,
            compression_policy: super::CompressionPolicy::CompressDefault,
        }
    }

    #[test]
    fn formats_commits_remounts_and_compresses_by_default() {
        let disk = Memory::new(512, 2 + 8 * 8).unwrap();
        let mut mule = Mule::format(disk, test_config()).unwrap();

        let text = b"Mule carries compressed cargo safely across crashes. ".repeat(40);
        let stats = mule.write_file("logs/2026/notes.txt", &text).unwrap();
        assert!(stats.compressed_extents > 0);
        assert!(stats.stored_bytes < stats.logical_bytes);

        let generation = mule.commit().unwrap();
        assert_eq!(generation, 2);

        let mounted = Mule::mount(mule.into_device()).unwrap();
        assert_eq!(mounted.generation(), 2);
        assert_eq!(
            mounted.list_prefix("logs/"),
            alloc::vec!["logs/2026/notes.txt"]
        );
        assert_eq!(mounted.read_file("logs/2026/notes.txt").unwrap(), text);
    }

    #[test]
    fn rejects_invalid_hierarchical_paths() {
        assert!(normalize_path("").is_err());
        assert!(normalize_path("/abs").is_err());
        assert!(normalize_path("dir/").is_err());
        assert!(normalize_path("dir/../escape").is_err());
        assert!(normalize_path("./local").is_err());
        assert_eq!(normalize_path("a/b/c.txt").unwrap(), "a/b/c.txt");
    }

    #[test]
    fn deduplicates_identical_extents_across_files() {
        let disk = Memory::new(512, 2 + 8 * 8).unwrap();
        let mut mule = Mule::format(disk, test_config()).unwrap();
        let payload = b"shared block data across replicas! ".repeat(20);

        let first = mule.write_file("a.bin", &payload).unwrap();
        assert_eq!(first.deduplicated_extents, 0);
        let blocks_after_first = mule.unique_live_blocks();

        let second = mule.write_file("b.bin", &payload).unwrap();
        assert_eq!(second.deduplicated_extents, second.extent_count);
        assert_eq!(mule.unique_live_blocks(), blocks_after_first);

        mule.delete_file("a.bin").unwrap();
        assert_eq!(mule.unique_live_blocks(), blocks_after_first);
        assert_eq!(mule.read_file("b.bin").unwrap(), payload);

        mule.delete_file("b.bin").unwrap();
        assert_eq!(mule.unique_live_blocks(), 0);
    }

    #[test]
    fn snapshots_survive_commit_remount_and_restore() {
        let disk = Memory::new(512, 2 + 8 * 10).unwrap();
        let mut mule = Mule::format(disk, test_config()).unwrap();

        mule.write_file("cfg.toml", b"version = 1").unwrap();
        mule.create_snapshot("v1").unwrap();
        let blocks_with_snap = mule.unique_live_blocks();

        mule.write_file("cfg.toml", b"version = 2").unwrap();
        mule.commit().unwrap();
        assert!(mule.unique_live_blocks() >= blocks_with_snap);

        let mut mounted = Mule::mount(mule.into_device()).unwrap();
        assert_eq!(mounted.list_snapshots(), alloc::vec!["v1"]);
        assert_eq!(mounted.read_file("cfg.toml").unwrap(), b"version = 2");

        mounted.restore_snapshot("v1").unwrap();
        assert_eq!(mounted.read_file("cfg.toml").unwrap(), b"version = 1");
        mounted.delete_snapshot("v1").unwrap();
        assert_eq!(mounted.list_snapshots(), [] as [alloc::string::String; 0]);
    }

    #[test]
    fn rolls_back_cleanly_after_simulated_power_loss() {
        let disk = Memory::new(512, 2 + 8 * 8).unwrap();
        let mut mule = Mule::format(disk, test_config()).unwrap();
        mule.write_file("state.bin", b"committed-v1").unwrap();
        mule.commit().unwrap();

        mule.write_file("state.bin", b"uncommitted-v2").unwrap();
        mule.write_file("ghost.bin", b"never-synced").unwrap();
        let mut crashed_disk = mule.into_device();
        crashed_disk.simulate_power_loss();

        let recovered = Mule::mount(crashed_disk).unwrap();
        assert_eq!(recovered.read_file("state.bin").unwrap(), b"committed-v1");
        assert_eq!(
            recovered.read_file("ghost.bin"),
            Err(StorageError::NotFound)
        );
    }

    #[test]
    fn compacts_fragmented_segments_and_discards_old_blocks() {
        let disk = Memory::new(512, 2 + 8 * 10).unwrap();
        let mut mule = Mule::format(disk, test_config()).unwrap();
        let payload_a = b"alpha ".repeat(120);
        let payload_b = b"beta ".repeat(120);

        mule.write_file("keep.txt", &payload_a).unwrap();
        mule.write_file("drop1.txt", &payload_b).unwrap();
        mule.write_file("drop2.txt", &payload_b).unwrap();
        mule.commit().unwrap();

        mule.delete_file("drop1.txt").unwrap();
        mule.delete_file("drop2.txt").unwrap();
        mule.commit().unwrap();

        let report = mule.compact_step(80).unwrap();
        assert!(report.reclaimed_segment.is_some());
        assert!(report.relocated_extents > 0);
        assert!(report.discarded_blocks > 0);
        assert_ne!(mule.device().discarded_blocks(), []);
        assert_eq!(mule.read_file("keep.txt").unwrap(), payload_a);
    }

    #[test]
    fn scrub_detects_bit_rot_and_repairs_from_swarm_peer() {
        let disk_a = Memory::new(512, 2 + 8 * 8).unwrap();
        let mut node_a = Mule::format(disk_a, test_config()).unwrap();
        let disk_b = Memory::new(512, 2 + 8 * 8).unwrap();
        let mut node_b = Mule::format(disk_b, test_config()).unwrap();

        let data = b"term=1,votedFor=2,entry=ok";
        node_a.write_file("raft.log", data).unwrap();
        node_a.commit().unwrap();
        node_b.write_file("raft.log", data).unwrap();
        node_b.write_file("peer_only.txt", b"hello swarm").unwrap();
        node_b.commit().unwrap();

        let diff = diff_manifests(&node_a.export_manifest(), &node_b.export_manifest());
        assert_eq!(diff.in_sync, alloc::vec!["raft.log"]);
        assert_eq!(diff.pull, alloc::vec!["peer_only.txt"]);
        assert_eq!(diff.push, [] as [alloc::string::String; 0]);

        node_a.device_mut().inject_bit_flip(2, 20, 0x04).unwrap();
        let after = node_a.scrub();
        assert_eq!(after.corrupt_extents.len(), 1);
        assert_eq!(
            after.corrupt_extents[0].error,
            StorageError::CorruptChecksum
        );

        let healthy = node_b.read_file("raft.log").unwrap();
        node_a
            .repair_extent_from_bytes("raft.log", 0, &healthy)
            .unwrap();
        assert_eq!(node_a.scrub().corrupt_extents.len(), 0);
        assert_eq!(node_a.read_file("raft.log").unwrap(), data);
    }
}
