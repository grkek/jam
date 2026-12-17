//! Swarm manifest generation, diffing, and self-healing helpers for Mule replication.

use alloc::{string::String, vec::Vec};

/// Compact per-file fingerprint exchanged between Mule peers in a JAM mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Normalized file path.
    pub file_name: String,
    /// Checksum summarizing the file's ordered extent payloads and sizes.
    pub digest: u32,
    /// Total uncompressed byte length of the file.
    pub logical_bytes: u64,
    /// Total stored payload bytes on disk after compression.
    pub stored_bytes: u64,
    /// Number of extents backing the file.
    pub extent_count: u32,
}

/// Difference between a local Mule manifest and a remote peer's manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestDifference {
    /// Files present on the remote peer or differing from local (pull from peer).
    pub pull: Vec<String>,
    /// Files present locally or differing from the remote peer (push to peer).
    pub push: Vec<String>,
    /// Files identical on both nodes.
    pub in_sync: Vec<String>,
}

/// Computes the deterministic sync diff between `local` and `remote` manifests.
///
/// Both slices are compared by `file_name` and `(digest, logical_bytes)`.
#[must_use]
pub fn diff_manifests(local: &[ManifestEntry], remote: &[ManifestEntry]) -> ManifestDifference {
    let mut pull = Vec::new();
    let mut push = Vec::new();
    let mut in_sync = Vec::new();

    for local_entry in local {
        match remote
            .iter()
            .find(|entry| entry.file_name == local_entry.file_name)
        {
            Some(remote_entry)
                if remote_entry.digest == local_entry.digest
                    && remote_entry.logical_bytes == local_entry.logical_bytes =>
            {
                in_sync.push(local_entry.file_name.clone());
            }
            Some(_) => {
                pull.push(local_entry.file_name.clone());
                push.push(local_entry.file_name.clone());
            }
            None => {
                push.push(local_entry.file_name.clone());
            }
        }
    }

    for remote_entry in remote {
        if !local
            .iter()
            .any(|entry| entry.file_name == remote_entry.file_name)
        {
            pull.push(remote_entry.file_name.clone());
        }
    }

    ManifestDifference {
        pull,
        push,
        in_sync,
    }
}
