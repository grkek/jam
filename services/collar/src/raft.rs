//! Helpers for persisting Raft voter state inside [`mule`].
//!
//! Each node stores its serialized Raft image under `raft/node-<id>.bin`.
//! Writes performed through [`persist_image`] commit immediately so the updated
//! term and vote survive restarts before a caller acknowledges persistence.

use alloc::{format, string::String, vec::Vec};

use mule::{BlockDevice, Mule, StorageError};

/// Directory prefix used for persisted Raft state images inside Mule.
pub const RAFT_DIRECTORY: &str = "raft";

/// Returns the normalized Mule path for `node_id`'s Raft state image.
#[must_use]
pub fn node_path(node_id: u8) -> String {
    format!("{RAFT_DIRECTORY}/node-{node_id}.bin")
}

/// Encodes a Mule `WRITE` actor-message payload for `node_id`'s Raft state image.
///
/// The resulting payload uses the standard Mule `WRITE` wire format:
/// `[name_len: u8][path bytes][image bytes]`.
#[must_use]
pub fn encode_persist_request(node_id: u8, image: &[u8]) -> Option<Vec<u8>> {
    let path = node_path(node_id);
    let path_len = u8::try_from(path.len()).ok()?;
    let mut payload = Vec::with_capacity(1 + path.len() + image.len());
    payload.push(path_len);
    payload.extend_from_slice(path.as_bytes());
    payload.extend_from_slice(image);
    Some(payload)
}

/// Encodes a Mule `READ` actor-message payload for `node_id`'s Raft state image.
#[must_use]
pub fn encode_load_request(node_id: u8) -> Vec<u8> {
    node_path(node_id).into_bytes()
}

/// Writes `image` to `raft/node-<id>.bin` and immediately commits a new generation.
///
/// Committing synchronously ensures the persisted term, vote, and log state hit
/// the underlying [`BlockDevice`] before the caller sends a persistence receipt.
///
/// # Errors
///
/// Returns any [`StorageError`] produced by writing or committing the image.
pub fn persist_image<Device: BlockDevice>(
    store: &mut Mule<Device>,
    node_id: u8,
    image: &[u8],
) -> Result<u64, StorageError> {
    let path = node_path(node_id);
    let _stats = store.write_file(&path, image)?;
    store.commit()
}

/// Reads back the persisted Raft state image for `node_id`.
///
/// # Errors
///
/// Returns [`StorageError::NotFound`] if no state has been written for `node_id`,
/// or any underlying storage/checksum error.
pub fn restore_image<Device: BlockDevice>(
    store: &Mule<Device>,
    node_id: u8,
) -> Result<Vec<u8>, StorageError> {
    let path = node_path(node_id);
    store.read_file(&path)
}

#[cfg(test)]
mod tests {
    use super::{
        encode_load_request, encode_persist_request, node_path, persist_image, restore_image,
    };
    use mule::{CompressionPolicy, Memory, Mule, MuleConfig};

    #[test]
    fn wire_request_encoding_matches_mule_protocol() {
        let path = node_path(7);
        assert_eq!(path, "raft/node-7.bin");

        let image = b"raft-state-image";
        let write_payload = encode_persist_request(7, image).unwrap();
        let name_len = usize::from(write_payload[0]);
        assert_eq!(&write_payload[1..=name_len], path.as_bytes());
        assert_eq!(&write_payload[1 + name_len..], image.as_slice());

        let read_payload = encode_load_request(7);
        assert_eq!(read_payload, path.as_bytes());
    }

    #[test]
    fn persist_and_restore_survive_remount() {
        let total_blocks = 2 + 16 * 8;
        let disk = Memory::new(512, total_blocks).unwrap();
        let mut store = Mule::format(
            disk,
            MuleConfig {
                segment_blocks: 16,
                chunk_size: 2048,
                compression_policy: CompressionPolicy::CompressDefault,
            },
        )
        .unwrap();

        let image = b"term=3;vote=1;log=abc".repeat(4);
        let generation = persist_image(&mut store, 1, &image).unwrap();
        assert_eq!(generation, 2);

        let disk = store.into_device();
        let remounted = Mule::mount(disk).unwrap();
        let restored = restore_image(&remounted, 1).unwrap();
        assert_eq!(restored, image);
    }
}
