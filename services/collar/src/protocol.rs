//! Wire protocol tags and status codes for the supervised Mule storage service.

use foundation::tag::Tag;
use mule::StorageError;

/// Protocol namespace (`"MU"` in ASCII) for Mule IPC messages.
pub const PROTOCOL: u16 = 0x4d55;

/// Write or replace a file: `[name_len: u8][name bytes][data bytes]`.
pub const WRITE: Tag = Tag::new(PROTOCOL, 0x01);
/// Read a file by name: `[name bytes]`.
pub const READ: Tag = Tag::new(PROTOCOL, 0x02);
/// Delete a file by name: `[name bytes]`.
pub const DELETE: Tag = Tag::new(PROTOCOL, 0x03);
/// Query metadata for a file by name: `[name bytes]`.
pub const STAT: Tag = Tag::new(PROTOCOL, 0x04);
/// List all live file names (empty payload).
pub const LIST: Tag = Tag::new(PROTOCOL, 0x05);
/// Atomically commit staged metadata and flip the ping-pong superblock.
pub const COMMIT: Tag = Tag::new(PROTOCOL, 0x06);
/// Verify checksums and decompression across every live extent.
pub const SCRUB: Tag = Tag::new(PROTOCOL, 0x07);
/// Run one incremental compaction step: optional `[threshold_percent: u8]` (default 50).
pub const COMPACT: Tag = Tag::new(PROTOCOL, 0x08);
/// Create a copy-on-write snapshot: `[snapshot_name bytes]`.
pub const SNAPSHOT: Tag = Tag::new(PROTOCOL, 0x09);
/// List all existing snapshots (empty payload).
pub const LIST_SNAPSHOTS: Tag = Tag::new(PROTOCOL, 0x0a);
/// Restore the active namespace to a snapshot: `[snapshot_name bytes]`.
pub const RESTORE_SNAPSHOT: Tag = Tag::new(PROTOCOL, 0x0b);
/// Delete a snapshot by name: `[snapshot_name bytes]`.
pub const DELETE_SNAPSHOT: Tag = Tag::new(PROTOCOL, 0x0c);
/// Export a compact swarm manifest of live files (empty payload).
pub const MANIFEST: Tag = Tag::new(PROTOCOL, 0x0d);
/// List live file names matching a prefix (virtual directory listing): `[prefix bytes]`.
pub const LIST_PREFIX: Tag = Tag::new(PROTOCOL, 0x0e);

/// Generic status reply for `WRITE`, `DELETE`, `COMMIT`, and snapshot mutations.
pub const RESULT: Tag = Tag::new(PROTOCOL, 0x81);
/// Payload reply for `READ`: `[status: u8][data bytes]`.
pub const DATA: Tag = Tag::new(PROTOCOL, 0x82);
/// Metadata reply for `STAT`.
pub const INFO: Tag = Tag::new(PROTOCOL, 0x83);
/// File or snapshot listing reply for `LIST`, `LIST_PREFIX`, and `LIST_SNAPSHOTS`.
pub const LIST_RESULT: Tag = Tag::new(PROTOCOL, 0x84);
/// Scrub summary reply for `SCRUB`.
pub const SCRUB_RESULT: Tag = Tag::new(PROTOCOL, 0x85);
/// Compaction summary reply for `COMPACT`.
pub const COMPACT_RESULT: Tag = Tag::new(PROTOCOL, 0x86);
/// Swarm manifest reply for `MANIFEST`.
pub const MANIFEST_RESULT: Tag = Tag::new(PROTOCOL, 0x87);

/// Operation succeeded.
pub const STATUS_OKAY: u8 = 0;
/// Request payload was malformed or exceeded supported limits.
pub const STATUS_INVALID_REQUEST: u8 = 1;
/// Requested file or snapshot was not found.
pub const STATUS_NOT_FOUND: u8 = 2;
/// No free segment space remains.
pub const STATUS_NO_SPACE: u8 = 3;
/// Data checksum or format verification failed.
pub const STATUS_CORRUPT: u8 = 4;
/// Response payload exceeded the IPC record limit.
pub const STATUS_TOO_LARGE: u8 = 5;
/// Underlying block backend or unexpected storage failure.
pub const STATUS_IO_ERROR: u8 = 6;

/// Maps a [`StorageError`] to its single-byte IPC status code.
#[must_use]
pub const fn status_from_error(error: StorageError) -> u8 {
    match error {
        StorageError::NotFound => STATUS_NOT_FOUND,
        StorageError::NoSpace => STATUS_NO_SPACE,
        StorageError::CorruptChecksum | StorageError::CorruptFormat => STATUS_CORRUPT,
        StorageError::InvalidName
        | StorageError::InvalidBufferSize
        | StorageError::InvalidConfiguration => STATUS_INVALID_REQUEST,
        StorageError::OutOfBounds
        | StorageError::NoValidSuperblock
        | StorageError::Overflow
        | StorageError::InputOutputFailure => STATUS_IO_ERROR,
    }
}
