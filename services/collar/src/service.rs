//! Pure request handler for the Mule storage service, testable on the host without EL0 syscalls.

use alloc::{string::String, vec::Vec};

use foundation::{messaging::MAXIMUM_PAYLOAD_BYTE_COUNT, tag::Tag};
use mule::{BlockDevice, Mule};

use crate::protocol;

/// Default utilization threshold (percentage) used by incremental compaction.
pub const DEFAULT_COMPACT_THRESHOLD_PERCENT: u8 = 50;

/// Encoded reply produced by [`Service::handle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// Protocol tag for the reply message.
    pub tag: Tag,
    /// Wire-encoded reply payload.
    pub payload: Vec<u8>,
}

/// Stateful Mule service wrapper decoupled from IPC transport.
pub struct Service<Device: BlockDevice> {
    store: Mule<Device>,
    dirty_operations: usize,
}

impl<Device: BlockDevice> Service<Device> {
    /// Wraps an already formatted or mounted [`Mule`] instance.
    #[must_use]
    pub const fn new(store: Mule<Device>) -> Self {
        Self {
            store,
            dirty_operations: 0,
        }
    }

    /// Returns a shared reference to the underlying [`Mule`] instance.
    #[must_use]
    pub const fn store(&self) -> &Mule<Device> {
        &self.store
    }

    /// Returns the number of mutating operations performed since the last commit.
    #[must_use]
    pub const fn dirty_operations(&self) -> usize {
        self.dirty_operations
    }

    /// Dispatches one incoming Mule IPC request and returns its encoded [`Reply`].
    #[must_use]
    pub fn handle(&mut self, tag: Tag, payload: &[u8]) -> Reply {
        match tag {
            protocol::WRITE => self.handle_write(payload),
            protocol::READ => self.handle_read(payload),
            protocol::DELETE => self.handle_delete(payload),
            protocol::STAT => self.handle_stat(payload),
            protocol::LIST => encode_name_list(&self.store.list()),
            protocol::LIST_PREFIX => self.handle_list_prefix(payload),
            protocol::COMMIT => self.handle_commit(),
            protocol::SCRUB => self.handle_scrub(),
            protocol::COMPACT => self.handle_compact(payload),
            protocol::SNAPSHOT => self.handle_create_snapshot(payload),
            protocol::LIST_SNAPSHOTS => encode_name_list(&self.store.list_snapshots()),
            protocol::RESTORE_SNAPSHOT => self.handle_restore_snapshot(payload),
            protocol::DELETE_SNAPSHOT => self.handle_delete_snapshot(payload),
            protocol::MANIFEST => self.handle_manifest(),
            _ => status_reply(protocol::STATUS_INVALID_REQUEST),
        }
    }

    /// Performs one idle maintenance pass (compaction step + scrub verification).
    ///
    /// Commits first if there are uncommitted changes so maintenance always operates on
    /// durable generations.
    pub fn maintain_once(&mut self) -> (bool, usize, usize) {
        if self.dirty_operations > 0 && self.store.commit().is_ok() {
            self.dirty_operations = 0;
        }
        let reclaimed = self
            .store
            .compact_step(DEFAULT_COMPACT_THRESHOLD_PERCENT)
            .ok()
            .is_some_and(|report| report.reclaimed_segment.is_some());
        let scrub = self.store.scrub();
        (
            reclaimed,
            scrub.healthy_extents,
            scrub.corrupt_extents.len(),
        )
    }

    fn handle_write(&mut self, payload: &[u8]) -> Reply {
        let Some((&name_len_byte, rest)) = payload.split_first() else {
            return status_reply(protocol::STATUS_INVALID_REQUEST);
        };
        let name_len = usize::from(name_len_byte);
        let Some((name_bytes, data)) = rest.split_at_checked(name_len) else {
            return status_reply(protocol::STATUS_INVALID_REQUEST);
        };
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return status_reply(protocol::STATUS_INVALID_REQUEST);
        };

        let existed_same_size = self
            .store
            .stat(name)
            .is_ok_and(|meta| meta.logical_bytes == data.len() as u64);

        match self.store.write_file(name, data) {
            Ok(stats) => {
                let all_deduplicated = stats.extent_count == stats.deduplicated_extents;
                if !(existed_same_size && all_deduplicated) {
                    self.dirty_operations = self.dirty_operations.saturating_add(1);
                }
                let mut body = Vec::with_capacity(17);
                body.push(protocol::STATUS_OKAY);
                body.extend_from_slice(
                    &u32::try_from(stats.logical_bytes)
                        .unwrap_or(u32::MAX)
                        .to_le_bytes(),
                );
                body.extend_from_slice(
                    &u32::try_from(stats.stored_bytes)
                        .unwrap_or(u32::MAX)
                        .to_le_bytes(),
                );
                body.extend_from_slice(
                    &u32::try_from(stats.compressed_extents)
                        .unwrap_or(u32::MAX)
                        .to_le_bytes(),
                );
                body.extend_from_slice(
                    &u32::try_from(stats.deduplicated_extents)
                        .unwrap_or(u32::MAX)
                        .to_le_bytes(),
                );
                Reply {
                    tag: protocol::RESULT,
                    payload: body,
                }
            }
            Err(error) => status_reply(protocol::status_from_error(error)),
        }
    }

    fn handle_read(&self, payload: &[u8]) -> Reply {
        let Ok(name) = core::str::from_utf8(payload) else {
            return status_reply(protocol::STATUS_INVALID_REQUEST);
        };
        match self.store.read_file(name) {
            Ok(bytes) => {
                let max_data = MAXIMUM_PAYLOAD_BYTE_COUNT.saturating_sub(1);
                if bytes.len() > max_data {
                    return status_reply(protocol::STATUS_TOO_LARGE);
                }
                let mut body = Vec::with_capacity(bytes.len().saturating_add(1));
                body.push(protocol::STATUS_OKAY);
                body.extend_from_slice(&bytes);
                Reply {
                    tag: protocol::DATA,
                    payload: body,
                }
            }
            Err(error) => Reply {
                tag: protocol::DATA,
                payload: alloc::vec![protocol::status_from_error(error)],
            },
        }
    }

    fn handle_delete(&mut self, payload: &[u8]) -> Reply {
        let Ok(name) = core::str::from_utf8(payload) else {
            return status_reply(protocol::STATUS_INVALID_REQUEST);
        };
        match self.store.delete_file(name) {
            Ok(()) => {
                self.dirty_operations = self.dirty_operations.saturating_add(1);
                status_reply(protocol::STATUS_OKAY)
            }
            Err(error) => status_reply(protocol::status_from_error(error)),
        }
    }

    fn handle_stat(&self, payload: &[u8]) -> Reply {
        let Ok(name) = core::str::from_utf8(payload) else {
            return Reply {
                tag: protocol::INFO,
                payload: alloc::vec![protocol::STATUS_INVALID_REQUEST],
            };
        };
        match self.store.stat(name) {
            Ok(info) => {
                let mut body = Vec::with_capacity(29);
                body.push(protocol::STATUS_OKAY);
                body.extend_from_slice(&info.logical_bytes.to_le_bytes());
                body.extend_from_slice(&info.stored_bytes.to_le_bytes());
                body.extend_from_slice(
                    &u32::try_from(info.extent_count)
                        .unwrap_or(u32::MAX)
                        .to_le_bytes(),
                );
                body.extend_from_slice(
                    &u32::try_from(info.compressed_extents)
                        .unwrap_or(u32::MAX)
                        .to_le_bytes(),
                );
                body.extend_from_slice(
                    &u32::try_from(info.segment_span)
                        .unwrap_or(u32::MAX)
                        .to_le_bytes(),
                );
                Reply {
                    tag: protocol::INFO,
                    payload: body,
                }
            }
            Err(error) => Reply {
                tag: protocol::INFO,
                payload: alloc::vec![protocol::status_from_error(error)],
            },
        }
    }

    fn handle_list_prefix(&self, payload: &[u8]) -> Reply {
        let Ok(prefix) = core::str::from_utf8(payload) else {
            return status_reply(protocol::STATUS_INVALID_REQUEST);
        };
        encode_name_list(&self.store.list_prefix(prefix))
    }

    fn handle_create_snapshot(&mut self, payload: &[u8]) -> Reply {
        let Ok(name) = core::str::from_utf8(payload) else {
            return status_reply(protocol::STATUS_INVALID_REQUEST);
        };
        match self.store.create_snapshot(name) {
            Ok(file_count) => {
                self.dirty_operations = self.dirty_operations.saturating_add(1);
                let mut body = Vec::with_capacity(5);
                body.push(protocol::STATUS_OKAY);
                body.extend_from_slice(
                    &u32::try_from(file_count).unwrap_or(u32::MAX).to_le_bytes(),
                );
                Reply {
                    tag: protocol::RESULT,
                    payload: body,
                }
            }
            Err(error) => status_reply(protocol::status_from_error(error)),
        }
    }

    fn handle_restore_snapshot(&mut self, payload: &[u8]) -> Reply {
        let Ok(name) = core::str::from_utf8(payload) else {
            return status_reply(protocol::STATUS_INVALID_REQUEST);
        };
        match self.store.restore_snapshot(name) {
            Ok(()) => {
                self.dirty_operations = self.dirty_operations.saturating_add(1);
                status_reply(protocol::STATUS_OKAY)
            }
            Err(error) => status_reply(protocol::status_from_error(error)),
        }
    }

    fn handle_delete_snapshot(&mut self, payload: &[u8]) -> Reply {
        let Ok(name) = core::str::from_utf8(payload) else {
            return status_reply(protocol::STATUS_INVALID_REQUEST);
        };
        match self.store.delete_snapshot(name) {
            Ok(()) => {
                self.dirty_operations = self.dirty_operations.saturating_add(1);
                status_reply(protocol::STATUS_OKAY)
            }
            Err(error) => status_reply(protocol::status_from_error(error)),
        }
    }

    fn handle_manifest(&self) -> Reply {
        let entries = self.store.export_manifest();
        let mut body = Vec::new();
        body.push(protocol::STATUS_OKAY);
        body.extend_from_slice(
            &u32::try_from(entries.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for entry in entries {
            let name_bytes = entry.file_name.as_bytes();
            let entry_len = 1_usize.saturating_add(name_bytes.len()).saturating_add(24);
            if body.len().saturating_add(entry_len) > MAXIMUM_PAYLOAD_BYTE_COUNT {
                break;
            }
            body.push(u8::try_from(name_bytes.len()).unwrap_or(0));
            body.extend_from_slice(name_bytes);
            body.extend_from_slice(&entry.digest.to_le_bytes());
            body.extend_from_slice(&entry.logical_bytes.to_le_bytes());
            body.extend_from_slice(&entry.stored_bytes.to_le_bytes());
            body.extend_from_slice(&entry.extent_count.to_le_bytes());
        }
        Reply {
            tag: protocol::MANIFEST_RESULT,
            payload: body,
        }
    }

    fn handle_commit(&mut self) -> Reply {
        match self.store.commit() {
            Ok(generation) => {
                self.dirty_operations = 0;
                let mut body = Vec::with_capacity(9);
                body.push(protocol::STATUS_OKAY);
                body.extend_from_slice(&generation.to_le_bytes());
                Reply {
                    tag: protocol::RESULT,
                    payload: body,
                }
            }
            Err(error) => status_reply(protocol::status_from_error(error)),
        }
    }

    fn handle_scrub(&self) -> Reply {
        let report = self.store.scrub();
        let mut body = Vec::with_capacity(9);
        body.push(protocol::STATUS_OKAY);
        body.extend_from_slice(
            &u32::try_from(report.healthy_extents)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        body.extend_from_slice(
            &u32::try_from(report.corrupt_extents.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        Reply {
            tag: protocol::SCRUB_RESULT,
            payload: body,
        }
    }

    fn handle_compact(&mut self, payload: &[u8]) -> Reply {
        let threshold = match payload {
            [] => DEFAULT_COMPACT_THRESHOLD_PERCENT,
            [value] => (*value).min(100),
            _ => return status_reply(protocol::STATUS_INVALID_REQUEST),
        };
        match self.store.compact_step(threshold) {
            Ok(report) => {
                let mut body = Vec::with_capacity(18);
                body.push(protocol::STATUS_OKAY);
                if let Some(segment) = report.reclaimed_segment {
                    body.push(1);
                    body.extend_from_slice(&segment.to_le_bytes());
                } else {
                    body.push(0);
                    body.extend_from_slice(&0_u32.to_le_bytes());
                }
                body.extend_from_slice(
                    &u32::try_from(report.relocated_extents)
                        .unwrap_or(u32::MAX)
                        .to_le_bytes(),
                );
                body.extend_from_slice(&report.discarded_blocks.to_le_bytes());
                Reply {
                    tag: protocol::COMPACT_RESULT,
                    payload: body,
                }
            }
            Err(error) => status_reply(protocol::status_from_error(error)),
        }
    }
}

fn encode_name_list(names: &[String]) -> Reply {
    let mut body = Vec::new();
    body.push(protocol::STATUS_OKAY);
    body.extend_from_slice(&u32::try_from(names.len()).unwrap_or(u32::MAX).to_le_bytes());
    for name in names {
        let bytes = name.as_bytes();
        let entry_len = bytes.len().saturating_add(1);
        if body.len().saturating_add(entry_len) > MAXIMUM_PAYLOAD_BYTE_COUNT {
            break;
        }
        body.push(u8::try_from(bytes.len()).unwrap_or(0));
        body.extend_from_slice(bytes);
    }
    Reply {
        tag: protocol::LIST_RESULT,
        payload: body,
    }
}

fn status_reply(code: u8) -> Reply {
    Reply {
        tag: protocol::RESULT,
        payload: alloc::vec![code],
    }
}
