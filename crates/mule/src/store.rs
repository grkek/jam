//! Copy-on-write, log-structured extent store with compression, deduplication,
//! snapshots, compaction, scrubbing, and swarm sync primitives.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec,
    vec::Vec,
};

use crate::{
    checksum::crc32c,
    compression::{self, Codec, CompressionPolicy},
    device::{BlockDevice, StorageError},
    superblock::Superblock,
    swarm::ManifestEntry,
};

/// First block index after the two ping-pong superblock slots.
const DATA_START_BLOCK: u64 = 2;

/// Serialized byte size of one on-disk extent header:
/// `checksum (4) + codec (1) + logical_len (4) + stored_len (4)`.
const EXTENT_HEADER_LEN: usize = 13;

/// Maximum UTF-8 byte length allowed for a file or snapshot name.
pub const MAX_NAME_LEN: usize = 255;

/// Format tag appended to the `CoW` index snapshot header for v2 (with snapshots).
const INDEX_V2_MAGIC: [u8; 4] = *b"MIX2";

/// Configuration used when formatting a fresh Mule volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MuleConfiguration {
    /// Number of blocks per fixed-size log segment.
    pub segment_blocks: u32,
    /// Maximum logical byte size per compressed extent chunk.
    pub chunk_size: u32,
    /// Default compression policy applied to newly written extents.
    pub compression_policy: CompressionPolicy,
}

impl Default for MuleConfiguration {
    fn default() -> Self {
        Self {
            segment_blocks: 64,
            chunk_size: 4096,
            compression_policy: CompressionPolicy::CompressDefault,
        }
    }
}

/// Statistics returned by [`Mule::write_file`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteStats {
    /// Total uncompressed bytes written for the file.
    pub logical_bytes: u64,
    /// Total payload bytes stored on disk after compression.
    pub stored_bytes: u64,
    /// Number of extents produced.
    pub extent_count: usize,
    /// Number of extents compressed with [`Codec::Lz4`].
    pub compressed_extents: usize,
    /// Number of extents stored uncompressed with [`Codec::Raw`].
    pub raw_extents: usize,
    /// Number of extents satisfied via content-addressable deduplication (zero new blocks).
    pub deduplicated_extents: usize,
}

/// Metadata summary returned by [`Mule::stat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileInfo {
    /// Total uncompressed byte length of the file.
    pub logical_bytes: u64,
    /// Total stored payload byte length across all extents.
    pub stored_bytes: u64,
    /// Number of extents backing the file.
    pub extent_count: usize,
    /// Number of extents stored with [`Codec::Lz4`].
    pub compressed_extents: usize,
    /// Number of distinct segments containing this file's extents (fragmentation indicator).
    pub segment_span: usize,
}

/// Summary returned by [`Mule::compact_step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactReport {
    /// Segment index that was reclaimed, if any candidate met the threshold.
    pub reclaimed_segment: Option<u32>,
    /// Number of live extents relocated into a fresh segment.
    pub relocated_extents: usize,
    /// Number of blocks passed to [`BlockDevice::discard_block`].
    pub discarded_blocks: u64,
}

/// Details of one corrupted extent discovered during [`Mule::scrub`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorruptExtent {
    /// Name of the affected file.
    pub file_name: String,
    /// Zero-based extent index within that file.
    pub extent_index: usize,
    /// First block index of the corrupted extent.
    pub start_block: u64,
    /// Validation error encountered while checking the extent.
    pub error: StorageError,
}

/// Result returned by [`Mule::scrub`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrubReport {
    /// Number of live extents that passed header, checksum, and decompression checks.
    pub healthy_extents: usize,
    /// Live extents that failed verification.
    pub corrupt_extents: Vec<CorruptExtent>,
}

/// Content fingerprint used for extent deduplication and manifest generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ExtentKey {
    checksum: u32,
    logical_len: u32,
    stored_len: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExtentRef {
    segment: u32,
    start_block: u64,
    block_count: u32,
    codec: Codec,
    logical_len: u32,
    stored_len: u32,
    checksum: u32,
}

impl ExtentRef {
    const fn key(self) -> ExtentKey {
        ExtentKey {
            checksum: self.checksum,
            logical_len: self.logical_len,
            stored_len: self.stored_len,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ExtentHeader {
    checksum: u32,
    codec: Codec,
    logical_len: u32,
    stored_len: u32,
}

impl ExtentHeader {
    fn encode(self) -> [u8; EXTENT_HEADER_LEN] {
        let mut out = [0_u8; EXTENT_HEADER_LEN];
        let mut cursor = 0_usize;
        let _ = write_slice(&mut out, &mut cursor, &self.checksum.to_le_bytes());
        let _ = write_slice(&mut out, &mut cursor, &[self.codec.to_byte()]);
        let _ = write_slice(&mut out, &mut cursor, &self.logical_len.to_le_bytes());
        let _ = write_slice(&mut out, &mut cursor, &self.stored_len.to_le_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        let mut cursor = 0_usize;
        let checksum = u32::from_le_bytes(read_array::<4>(bytes, &mut cursor)?);
        let [codec_byte] = read_array::<1>(bytes, &mut cursor)?;
        let codec = Codec::from_byte(codec_byte).ok_or(StorageError::CorruptFormat)?;
        let logical_len = u32::from_le_bytes(read_array::<4>(bytes, &mut cursor)?);
        let stored_len = u32::from_le_bytes(read_array::<4>(bytes, &mut cursor)?);
        Ok(Self {
            checksum,
            codec,
            logical_len,
            stored_len,
        })
    }
}

type FileMap = BTreeMap<String, Vec<ExtentRef>>;

/// Normalizes a relative `/` path, rejecting empty segments, `.`, `..`, or leading/trailing `/`.
///
/// # Errors
/// Returns [`StorageError::InvalidName`] if the path is empty, too long, or malformed.
pub fn normalize_path(path: &str) -> Result<String, StorageError> {
    if path.is_empty() || path.len() > MAX_NAME_LEN {
        return Err(StorageError::InvalidName);
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(StorageError::InvalidName);
    }
    for segment in path.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(StorageError::InvalidName);
        }
    }
    Ok(String::from(path))
}

/// Copy-on-write, compress-by-default, deduplicating Mule filesystem instance.
pub struct Mule<Device: BlockDevice> {
    device: Device,
    superblock: Superblock,
    files: FileMap,
    snapshots: BTreeMap<String, FileMap>,
    /// Reference counts keyed by physical starting block index.
    block_refcounts: BTreeMap<u64, u32>,
    /// Content-addressable deduplication index mapping payload fingerprint to a live extent.
    dedup_index: BTreeMap<ExtentKey, ExtentRef>,
    /// Number of uniquely allocated live blocks per segment.
    live_blocks: Vec<u32>,
    active_segment: u32,
    active_cursor: u32,
    committed_index_segment: Option<u32>,
}

impl<Device: BlockDevice> Mule<Device> {
    /// Formats a block device with a fresh Mule volume and commits generation 1.
    ///
    /// # Errors
    /// Returns [`StorageError::InvalidConfiguration`] if the device is too small for the two
    /// superblocks and at least two segments, or backend I/O errors.
    pub fn format(mut device: Device, config: MuleConfiguration) -> Result<Self, StorageError> {
        let block_size = device.block_size();
        let block_size_u32 = u32::try_from(block_size).map_err(|_| StorageError::Overflow)?;
        if block_size < 64 || config.segment_blocks < 4 || config.chunk_size == 0 {
            return Err(StorageError::InvalidConfiguration);
        }
        let usable_blocks = device
            .block_count()
            .checked_sub(DATA_START_BLOCK)
            .ok_or(StorageError::InvalidConfiguration)?;
        let segment_count_u64 = usable_blocks / u64::from(config.segment_blocks);
        let segment_count = u32::try_from(segment_count_u64).map_err(|_| StorageError::Overflow)?;
        if segment_count < 2 {
            return Err(StorageError::InvalidConfiguration);
        }

        let superblock = Superblock {
            generation: 1,
            block_size: block_size_u32,
            segment_blocks: config.segment_blocks,
            segment_count,
            chunk_size: config.chunk_size,
            compression_policy: config.compression_policy,
            index_start_block: 0,
            index_block_count: 0,
            index_byte_len: 0,
            index_checksum: 0,
        };
        superblock.write_slot(&mut device)?;
        device.sync()?;

        let live_blocks =
            vec![0_u32; usize::try_from(segment_count).map_err(|_| StorageError::Overflow)?];
        Ok(Self {
            device,
            superblock,
            files: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            block_refcounts: BTreeMap::new(),
            dedup_index: BTreeMap::new(),
            live_blocks,
            active_segment: 0,
            active_cursor: 0,
            committed_index_segment: None,
        })
    }

    /// Mounts an existing Mule volume by selecting the newest valid ping-pong superblock.
    ///
    /// # Errors
    /// Returns [`StorageError::NoValidSuperblock`], [`StorageError::InvalidConfiguration`],
    /// [`StorageError::CorruptChecksum`], or [`StorageError::CorruptFormat`] on invalid media.
    pub fn mount(device: Device) -> Result<Self, StorageError> {
        let superblock = Superblock::load_latest(&device)?;
        if usize::try_from(superblock.block_size).map_err(|_| StorageError::Overflow)?
            != device.block_size()
        {
            return Err(StorageError::InvalidConfiguration);
        }
        let segment_count =
            usize::try_from(superblock.segment_count).map_err(|_| StorageError::Overflow)?;
        let mut live_blocks = vec![0_u32; segment_count];
        let mut files = BTreeMap::new();
        let mut snapshots = BTreeMap::new();
        let mut committed_index_segment = None;

        if superblock.index_byte_len > 0 {
            let byte_len =
                usize::try_from(superblock.index_byte_len).map_err(|_| StorageError::Overflow)?;
            let raw_blocks = read_contiguous_blocks(
                &device,
                superblock.index_start_block,
                superblock.index_block_count,
            )?;
            let index_bytes = raw_blocks
                .get(..byte_len)
                .ok_or(StorageError::CorruptFormat)?;
            if crc32c(index_bytes) != superblock.index_checksum {
                return Err(StorageError::CorruptChecksum);
            }
            let (decoded_files, decoded_snapshots) = decode_index(index_bytes)?;
            files = decoded_files;
            snapshots = decoded_snapshots;
            committed_index_segment =
                block_to_segment(&superblock, superblock.index_start_block).ok();
        }

        let mut block_refcounts: BTreeMap<u64, u32> = BTreeMap::new();
        let mut dedup_index: BTreeMap<ExtentKey, ExtentRef> = BTreeMap::new();

        let all_maps = core::iter::once(&files).chain(snapshots.values());
        for map in all_maps {
            for extents in map.values() {
                for extent in extents {
                    let entry = block_refcounts.entry(extent.start_block).or_insert(0);
                    if *entry == 0 {
                        let segment_index =
                            usize::try_from(extent.segment).map_err(|_| StorageError::Overflow)?;
                        let count = live_blocks
                            .get_mut(segment_index)
                            .ok_or(StorageError::CorruptFormat)?;
                        *count = count.saturating_add(extent.block_count);
                    }
                    *entry = entry.saturating_add(1);
                    if extent.checksum != 0 {
                        dedup_index.entry(extent.key()).or_insert(*extent);
                    }
                }
            }
        }

        // Start appending into the first completely free segment after mount.
        let mut active_segment = 0_u32;
        for segment_index in 0..superblock.segment_count {
            let is_index = committed_index_segment == Some(segment_index);
            let is_empty = live_blocks
                .get(usize::try_from(segment_index).unwrap_or(0))
                .copied()
                .unwrap_or(1)
                == 0;
            if is_empty && !is_index {
                active_segment = segment_index;
                break;
            }
        }

        Ok(Self {
            device,
            superblock,
            files,
            snapshots,
            block_refcounts,
            dedup_index,
            live_blocks,
            active_segment,
            active_cursor: 0,
            committed_index_segment,
        })
    }

    /// Returns the currently committed superblock generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.superblock.generation
    }

    /// Returns the number of uniquely referenced physical blocks across live files and snapshots.
    #[must_use]
    pub fn unique_live_blocks(&self) -> u64 {
        self.live_blocks
            .iter()
            .fold(0_u64, |acc, &count| acc.saturating_add(u64::from(count)))
    }

    /// Consumes this filesystem handle and returns the underlying block device.
    #[must_use]
    pub fn into_device(self) -> Device {
        self.device
    }

    /// Returns a shared reference to the underlying block device.
    #[must_use]
    pub const fn device(&self) -> &Device {
        &self.device
    }

    /// Returns a mutable reference to the underlying block device (useful in tests).
    #[must_use]
    pub const fn device_mut(&mut self) -> &mut Device {
        &mut self.device
    }

    /// Writes or replaces `name` using copy-on-write, compressed, deduplicated extents.
    ///
    /// Call [`Self::commit`] to persist metadata atomically to the inactive superblock slot.
    ///
    /// # Errors
    /// Returns [`StorageError::InvalidName`], [`StorageError::NoSpace`], or backend I/O errors.
    pub fn write_file(&mut self, name: &str, data: &[u8]) -> Result<WriteStats, StorageError> {
        let normalized = normalize_path(name)?;

        let chunk_size =
            usize::try_from(self.superblock.chunk_size).map_err(|_| StorageError::Overflow)?;
        let mut new_extents = Vec::new();
        let mut stored_bytes = 0_u64;
        let mut compressed_extents = 0_usize;
        let mut raw_extents = 0_usize;
        let mut deduplicated_extents = 0_usize;

        for chunk in data.chunks(chunk_size) {
            let (codec, payload) = compression::compress(chunk, self.superblock.compression_policy);
            match codec {
                Codec::Lz4 => compressed_extents += 1,
                Codec::Raw => raw_extents += 1,
            }
            stored_bytes = stored_bytes.saturating_add(payload.len() as u64);

            let checksum = crc32c(&payload);
            let key = ExtentKey {
                checksum,
                logical_len: u32::try_from(chunk.len()).map_err(|_| StorageError::Overflow)?,
                stored_len: u32::try_from(payload.len()).map_err(|_| StorageError::Overflow)?,
            };

            let extent = if let Some(existing) = self.find_matching_dedup_extent(key, &payload) {
                self.retain_extent(&existing);
                deduplicated_extents += 1;
                existing
            } else {
                self.append_extent(codec, chunk.len(), &payload, checksum)?
            };
            new_extents.push(extent);
        }

        if let Some(old_extents) = self.files.insert(normalized, new_extents) {
            self.release_extents(&old_extents);
        }

        Ok(WriteStats {
            logical_bytes: data.len() as u64,
            stored_bytes,
            extent_count: compressed_extents.saturating_add(raw_extents),
            compressed_extents,
            raw_extents,
            deduplicated_extents,
        })
    }

    /// Reads and verifies all extents of `name`, returning its decompressed bytes.
    ///
    /// # Errors
    /// Returns [`StorageError::NotFound`], [`StorageError::CorruptChecksum`],
    /// [`StorageError::CorruptFormat`], or backend I/O errors.
    pub fn read_file(&self, name: &str) -> Result<Vec<u8>, StorageError> {
        let extents = self.files.get(name).ok_or(StorageError::NotFound)?;
        let mut result = Vec::new();
        for extent in extents {
            let chunk = self.read_and_verify_extent(extent)?;
            result.extend_from_slice(&chunk);
        }
        Ok(result)
    }

    /// Deletes `name` from the active namespace, releasing any extents no longer referenced
    /// by other files or snapshots.
    ///
    /// # Errors
    /// Returns [`StorageError::NotFound`] if the file does not exist.
    pub fn delete_file(&mut self, name: &str) -> Result<(), StorageError> {
        let old_extents = self.files.remove(name).ok_or(StorageError::NotFound)?;
        self.release_extents(&old_extents);
        Ok(())
    }

    /// Returns metadata and compression statistics for `name`.
    ///
    /// # Errors
    /// Returns [`StorageError::NotFound`] if the file does not exist.
    pub fn stat(&self, name: &str) -> Result<FileInfo, StorageError> {
        let extents = self.files.get(name).ok_or(StorageError::NotFound)?;
        Ok(compute_file_info(extents))
    }

    /// Returns the sorted list of live file names in the active namespace.
    #[must_use]
    pub fn list(&self) -> Vec<String> {
        self.files.keys().cloned().collect()
    }

    /// Returns sorted live file names starting with `prefix` (virtual directory listing).
    #[must_use]
    pub fn list_prefix(&self, prefix: &str) -> Vec<String> {
        self.files
            .keys()
            .filter(|name| name.starts_with(prefix))
            .cloned()
            .collect()
    }

    /// Creates a copy-on-write snapshot of the current namespace sharing all existing extents.
    ///
    /// # Errors
    /// Returns [`StorageError::InvalidName`] if `snapshot_name` is invalid.
    pub fn create_snapshot(&mut self, snapshot_name: &str) -> Result<usize, StorageError> {
        let normalized = normalize_path(snapshot_name)?;
        let cloned = self.files.clone();
        let file_count = cloned.len();

        for extents in cloned.values() {
            for extent in extents {
                self.retain_extent(extent);
            }
        }
        if let Some(previous) = self.snapshots.insert(normalized, cloned) {
            for extents in previous.values() {
                self.release_extents(extents);
            }
        }
        Ok(file_count)
    }

    /// Returns the sorted list of existing snapshot names.
    #[must_use]
    pub fn list_snapshots(&self) -> Vec<String> {
        self.snapshots.keys().cloned().collect()
    }

    /// Restores the active namespace to match `snapshot_name` without duplicating data blocks.
    ///
    /// # Errors
    /// Returns [`StorageError::NotFound`] if the snapshot does not exist.
    pub fn restore_snapshot(&mut self, snapshot_name: &str) -> Result<(), StorageError> {
        let target = self
            .snapshots
            .get(snapshot_name)
            .cloned()
            .ok_or(StorageError::NotFound)?;

        for extents in target.values() {
            for extent in extents {
                self.retain_extent(extent);
            }
        }
        let old_files = core::mem::replace(&mut self.files, target);
        for extents in old_files.values() {
            self.release_extents(extents);
        }
        Ok(())
    }

    /// Deletes `snapshot_name` and releases any extents that are no longer referenced anywhere.
    ///
    /// # Errors
    /// Returns [`StorageError::NotFound`] if the snapshot does not exist.
    pub fn delete_snapshot(&mut self, snapshot_name: &str) -> Result<(), StorageError> {
        let old = self
            .snapshots
            .remove(snapshot_name)
            .ok_or(StorageError::NotFound)?;
        for extents in old.values() {
            self.release_extents(extents);
        }
        Ok(())
    }

    /// Exports a compact deterministic manifest of all live files for swarm sync.
    #[must_use]
    pub fn export_manifest(&self) -> Vec<ManifestEntry> {
        let mut entries = Vec::with_capacity(self.files.len());
        for (name, extents) in &self.files {
            let info = compute_file_info(extents);
            let mut digest_bytes = Vec::with_capacity(extents.len().saturating_mul(12));
            for extent in extents {
                digest_bytes.extend_from_slice(&extent.checksum.to_le_bytes());
                digest_bytes.extend_from_slice(&extent.logical_len.to_le_bytes());
                digest_bytes.extend_from_slice(&extent.stored_len.to_le_bytes());
            }
            entries.push(ManifestEntry {
                file_name: name.clone(),
                digest: crc32c(&digest_bytes),
                logical_bytes: info.logical_bytes,
                stored_bytes: info.stored_bytes,
                extent_count: u32::try_from(info.extent_count).unwrap_or(u32::MAX),
            });
        }
        entries
    }

    /// Repairs a single extent inside `file_name` using healthy raw bytes fetched from a peer.
    ///
    /// # Errors
    /// Returns [`StorageError::NotFound`] if the file or extent does not exist, or backend errors.
    pub fn repair_extent_from_bytes(
        &mut self,
        file_name: &str,
        extent_index: usize,
        healthy_bytes: &[u8],
    ) -> Result<(), StorageError> {
        let old_extent = self
            .files
            .get(file_name)
            .and_then(|extents| extents.get(extent_index))
            .copied()
            .ok_or(StorageError::NotFound)?;
        let (codec, payload) =
            compression::compress(healthy_bytes, self.superblock.compression_policy);
        let checksum = crc32c(&payload);
        let new_extent = self.append_extent(codec, healthy_bytes.len(), &payload, checksum)?;

        if let Some(extents) = self.files.get_mut(file_name) {
            if let Some(slot) = extents.get_mut(extent_index) {
                *slot = new_extent;
            }
        }
        self.release_extents(&[old_extent]);
        Ok(())
    }

    /// Returns the live block percentage (`0..=100`) of `segment`.
    #[must_use]
    pub fn segment_utilization_percent(&self, segment: u32) -> Option<u8> {
        let index = usize::try_from(segment).ok()?;
        let live = self.live_blocks.get(index).copied()?;
        let percent = u64::from(live)
            .saturating_mul(100)
            .checked_div(u64::from(self.superblock.segment_blocks))?;
        u8::try_from(percent.min(100)).ok()
    }

    /// Persists the current `CoW` index (files + snapshots) and flips the ping-pong superblock.
    ///
    /// # Errors
    /// Returns [`StorageError::NoSpace`] if no segment can hold the index snapshot, or I/O errors.
    pub fn commit(&mut self) -> Result<u64, StorageError> {
        let encoded_index = encode_index(&self.files, &self.snapshots)?;
        let block_size = self.device.block_size();
        let blocks_needed = encoded_index.len().div_ceil(block_size);
        let blocks_needed_u32 = u32::try_from(blocks_needed).map_err(|_| StorageError::Overflow)?;
        if blocks_needed_u32 > self.superblock.segment_blocks {
            return Err(StorageError::NoSpace);
        }

        let (index_segment, index_start_block) = self.reserve_blocks(blocks_needed_u32)?;
        write_padded_blocks(
            &mut self.device,
            index_start_block,
            blocks_needed_u32,
            &encoded_index,
        )?;
        self.device.sync()?;

        let next_generation = self
            .superblock
            .generation
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        let next_superblock = Superblock {
            generation: next_generation,
            index_start_block,
            index_block_count: blocks_needed_u32,
            index_byte_len: u32::try_from(encoded_index.len())
                .map_err(|_| StorageError::Overflow)?,
            index_checksum: crc32c(&encoded_index),
            ..self.superblock
        };
        next_superblock.write_slot(&mut self.device)?;
        self.device.sync()?;

        self.superblock = next_superblock;
        self.committed_index_segment = Some(index_segment);
        Ok(next_generation)
    }

    /// Runs one incremental compaction/defragmentation step.
    ///
    /// Relocates every surviving physical extent out of the least-utilized segment below
    /// `live_ratio_threshold_percent`, updates all file and snapshot references pointing to it,
    /// commits atomically, and discards the reclaimed segment's blocks.
    ///
    /// # Errors
    /// Returns [`StorageError::NoSpace`] if no destination space is available, or I/O errors.
    pub fn compact_step(
        &mut self,
        live_ratio_threshold_percent: u8,
    ) -> Result<CompactReport, StorageError> {
        let Some(victim_segment) = self.pick_compaction_victim(live_ratio_threshold_percent) else {
            return Ok(CompactReport {
                reclaimed_segment: None,
                relocated_extents: 0,
                discarded_blocks: 0,
            });
        };

        // Collect unique physical extents living inside `victim_segment`.
        let mut victim_extents: BTreeMap<u64, ExtentRef> = BTreeMap::new();
        for map in core::iter::once(&self.files).chain(self.snapshots.values()) {
            for extents in map.values() {
                for extent in extents {
                    if extent.segment == victim_segment {
                        victim_extents.entry(extent.start_block).or_insert(*extent);
                    }
                }
            }
        }

        let mut relocated_map: BTreeMap<u64, ExtentRef> = BTreeMap::new();
        for (old_start, old_extent) in victim_extents {
            let raw_data = self.read_and_verify_extent(&old_extent)?;
            let (codec, payload) =
                compression::compress(&raw_data, self.superblock.compression_policy);
            let checksum = crc32c(&payload);
            let new_extent = self.append_extent(codec, raw_data.len(), &payload, checksum)?;
            relocated_map.insert(old_start, new_extent);
        }

        let relocated_extents = relocated_map.len();
        let mut replacements = Vec::new();
        for map in core::iter::once(&mut self.files).chain(self.snapshots.values_mut()) {
            for extents in map.values_mut() {
                for slot in extents.iter_mut() {
                    if let Some(&new_extent) = relocated_map.get(&slot.start_block) {
                        let old = *slot;
                        *slot = new_extent;
                        replacements.push((old, new_extent));
                    }
                }
            }
        }

        // First allocation started at refcount 1; retain additional references before releasing old.
        let mut seen_new: BTreeSet<u64> = BTreeSet::new();
        for (old, new_extent) in replacements {
            if !seen_new.insert(new_extent.start_block) {
                self.retain_extent(&new_extent);
            }
            self.release_extents(&[old]);
        }

        let _ = self.commit()?;

        let start = segment_start_block(&self.superblock, victim_segment);
        let seg_blocks = u64::from(self.superblock.segment_blocks);
        for offset in 0..seg_blocks {
            self.device.discard_block(start.saturating_add(offset));
        }

        Ok(CompactReport {
            reclaimed_segment: Some(victim_segment),
            relocated_extents,
            discarded_blocks: seg_blocks,
        })
    }

    /// Reads and verifies every live extent in the active namespace without modifying state.
    #[must_use]
    pub fn scrub(&self) -> ScrubReport {
        let mut healthy_extents = 0_usize;
        let mut corrupt_extents = Vec::new();

        for (name, extents) in &self.files {
            for (extent_index, extent) in extents.iter().enumerate() {
                match self.read_and_verify_extent(extent) {
                    Ok(_) => healthy_extents += 1,
                    Err(error) => corrupt_extents.push(CorruptExtent {
                        file_name: name.clone(),
                        extent_index,
                        start_block: extent.start_block,
                        error,
                    }),
                }
            }
        }

        ScrubReport {
            healthy_extents,
            corrupt_extents,
        }
    }

    fn find_matching_dedup_extent(&self, key: ExtentKey, payload: &[u8]) -> Option<ExtentRef> {
        let candidate = self.dedup_index.get(&key).copied()?;
        let raw_blocks =
            read_contiguous_blocks(&self.device, candidate.start_block, candidate.block_count)
                .ok()?;
        let stored_len = usize::try_from(candidate.stored_len).ok()?;
        let payload_end = EXTENT_HEADER_LEN.checked_add(stored_len)?;
        let existing_payload = raw_blocks.get(EXTENT_HEADER_LEN..payload_end)?;
        if existing_payload == payload {
            Some(candidate)
        } else {
            None
        }
    }

    fn append_extent(
        &mut self,
        codec: Codec,
        logical_len: usize,
        payload: &[u8],
        checksum: u32,
    ) -> Result<ExtentRef, StorageError> {
        let logical_len_u32 = u32::try_from(logical_len).map_err(|_| StorageError::Overflow)?;
        let stored_len_u32 = u32::try_from(payload.len()).map_err(|_| StorageError::Overflow)?;
        let total_len = EXTENT_HEADER_LEN
            .checked_add(payload.len())
            .ok_or(StorageError::Overflow)?;
        let block_size = self.device.block_size();
        let blocks_needed_u32 =
            u32::try_from(total_len.div_ceil(block_size)).map_err(|_| StorageError::Overflow)?;

        let (segment, start_block) = self.reserve_blocks(blocks_needed_u32)?;
        let header = ExtentHeader {
            checksum,
            codec,
            logical_len: logical_len_u32,
            stored_len: stored_len_u32,
        };

        let mut record = Vec::with_capacity(total_len);
        record.extend_from_slice(&header.encode());
        record.extend_from_slice(payload);
        write_padded_blocks(&mut self.device, start_block, blocks_needed_u32, &record)?;

        let segment_index = usize::try_from(segment).map_err(|_| StorageError::Overflow)?;
        if let Some(count) = self.live_blocks.get_mut(segment_index) {
            *count = count.saturating_add(blocks_needed_u32);
        }

        let extent = ExtentRef {
            segment,
            start_block,
            block_count: blocks_needed_u32,
            codec,
            logical_len: logical_len_u32,
            stored_len: stored_len_u32,
            checksum,
        };
        self.block_refcounts.insert(start_block, 1);
        self.dedup_index.insert(extent.key(), extent);
        Ok(extent)
    }

    fn retain_extent(&mut self, extent: &ExtentRef) {
        let entry = self.block_refcounts.entry(extent.start_block).or_insert(0);
        *entry = entry.saturating_add(1);
    }

    fn release_extents(&mut self, extents: &[ExtentRef]) {
        for extent in extents {
            let mut freed = false;
            if let Some(count) = self.block_refcounts.get_mut(&extent.start_block) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    freed = true;
                }
            }
            if freed {
                self.block_refcounts.remove(&extent.start_block);
                if self.dedup_index.get(&extent.key()).copied() == Some(*extent) {
                    self.dedup_index.remove(&extent.key());
                }
                if let Ok(index) = usize::try_from(extent.segment) {
                    if let Some(live) = self.live_blocks.get_mut(index) {
                        *live = live.saturating_sub(extent.block_count);
                    }
                }
            }
        }
    }

    fn read_and_verify_extent(&self, extent: &ExtentRef) -> Result<Vec<u8>, StorageError> {
        let raw_blocks =
            read_contiguous_blocks(&self.device, extent.start_block, extent.block_count)?;
        let header_slice = raw_blocks
            .get(..EXTENT_HEADER_LEN)
            .ok_or(StorageError::CorruptFormat)?;
        let header = ExtentHeader::decode(header_slice)?;
        if header.codec != extent.codec
            || header.logical_len != extent.logical_len
            || header.stored_len != extent.stored_len
        {
            return Err(StorageError::CorruptFormat);
        }
        let stored_len = usize::try_from(header.stored_len).map_err(|_| StorageError::Overflow)?;
        let payload_end = EXTENT_HEADER_LEN
            .checked_add(stored_len)
            .ok_or(StorageError::Overflow)?;
        let payload = raw_blocks
            .get(EXTENT_HEADER_LEN..payload_end)
            .ok_or(StorageError::CorruptFormat)?;
        if crc32c(payload) != header.checksum {
            return Err(StorageError::CorruptChecksum);
        }
        let logical_len =
            usize::try_from(header.logical_len).map_err(|_| StorageError::Overflow)?;
        compression::decompress(header.codec, payload, logical_len)
    }

    fn reserve_blocks(&mut self, blocks_needed: u32) -> Result<(u32, u64), StorageError> {
        if blocks_needed == 0 || blocks_needed > self.superblock.segment_blocks {
            return Err(StorageError::NoSpace);
        }

        let remaining = self
            .superblock
            .segment_blocks
            .saturating_sub(self.active_cursor);
        let active_is_protected = self.committed_index_segment == Some(self.active_segment);
        if active_is_protected || remaining < blocks_needed {
            let next_segment = self.find_free_segment()?;
            self.active_segment = next_segment;
            self.active_cursor = 0;
        }

        let start_block = segment_start_block(&self.superblock, self.active_segment)
            .saturating_add(u64::from(self.active_cursor));
        self.active_cursor = self.active_cursor.saturating_add(blocks_needed);
        Ok((self.active_segment, start_block))
    }

    fn find_free_segment(&self) -> Result<u32, StorageError> {
        for offset in 1..=self.superblock.segment_count {
            let candidate =
                (self.active_segment.saturating_add(offset)) % self.superblock.segment_count;
            if self.committed_index_segment == Some(candidate) {
                continue;
            }
            let live = self
                .live_blocks
                .get(usize::try_from(candidate).map_err(|_| StorageError::Overflow)?)
                .copied()
                .unwrap_or(1);
            if live == 0 {
                return Ok(candidate);
            }
        }
        Err(StorageError::NoSpace)
    }

    fn pick_compaction_victim(&self, threshold_percent: u8) -> Option<u32> {
        let mut best: Option<(u32, u32)> = None;
        for segment in 0..self.superblock.segment_count {
            if segment == self.active_segment || self.committed_index_segment == Some(segment) {
                continue;
            }
            let live = self
                .live_blocks
                .get(usize::try_from(segment).ok()?)
                .copied()?;
            if live == 0 {
                continue;
            }
            let utilization = self.segment_utilization_percent(segment)?;
            if utilization < threshold_percent {
                match best {
                    None => best = Some((segment, live)),
                    Some((_, best_live)) if live < best_live => best = Some((segment, live)),
                    Some(_) => {}
                }
            }
        }
        best.map(|(segment, _)| segment)
    }
}

fn compute_file_info(extents: &[ExtentRef]) -> FileInfo {
    let mut logical_bytes = 0_u64;
    let mut stored_bytes = 0_u64;
    let mut compressed_extents = 0_usize;
    let mut segments = Vec::new();

    for extent in extents {
        logical_bytes = logical_bytes.saturating_add(u64::from(extent.logical_len));
        stored_bytes = stored_bytes.saturating_add(u64::from(extent.stored_len));
        if extent.codec == Codec::Lz4 {
            compressed_extents += 1;
        }
        if !segments.contains(&extent.segment) {
            segments.push(extent.segment);
        }
    }

    FileInfo {
        logical_bytes,
        stored_bytes,
        extent_count: extents.len(),
        compressed_extents,
        segment_span: segments.len(),
    }
}

fn segment_start_block(superblock: &Superblock, segment: u32) -> u64 {
    DATA_START_BLOCK
        .saturating_add(u64::from(segment).saturating_mul(u64::from(superblock.segment_blocks)))
}

fn block_to_segment(superblock: &Superblock, block_index: u64) -> Result<u32, StorageError> {
    let relative = block_index
        .checked_sub(DATA_START_BLOCK)
        .ok_or(StorageError::CorruptFormat)?;
    let segment = relative / u64::from(superblock.segment_blocks);
    u32::try_from(segment).map_err(|_| StorageError::CorruptFormat)
}

fn read_contiguous_blocks<Device: BlockDevice>(
    device: &Device,
    start_block: u64,
    block_count: u32,
) -> Result<Vec<u8>, StorageError> {
    let block_size = device.block_size();
    let count_usize = usize::try_from(block_count).map_err(|_| StorageError::Overflow)?;
    let total_bytes = block_size
        .checked_mul(count_usize)
        .ok_or(StorageError::Overflow)?;
    let mut output = vec![0_u8; total_bytes];
    for offset in 0..count_usize {
        let start = offset
            .checked_mul(block_size)
            .ok_or(StorageError::Overflow)?;
        let end = start
            .checked_add(block_size)
            .ok_or(StorageError::Overflow)?;
        let slice = output.get_mut(start..end).ok_or(StorageError::Overflow)?;
        device.read_block(start_block.saturating_add(offset as u64), slice)?;
    }
    Ok(output)
}

fn write_padded_blocks<Device: BlockDevice>(
    device: &mut Device,
    start_block: u64,
    block_count: u32,
    bytes: &[u8],
) -> Result<(), StorageError> {
    let block_size = device.block_size();
    let mut scratch = vec![0_u8; block_size];
    let count_usize = usize::try_from(block_count).map_err(|_| StorageError::Overflow)?;
    for offset in 0..count_usize {
        scratch.fill(0);
        let start = offset
            .checked_mul(block_size)
            .ok_or(StorageError::Overflow)?;
        if start < bytes.len() {
            let end = bytes.len().min(start.saturating_add(block_size));
            let chunk = bytes.get(start..end).ok_or(StorageError::Overflow)?;
            if let Some(target) = scratch.get_mut(..chunk.len()) {
                target.copy_from_slice(chunk);
            }
        }
        device.write_block(start_block.saturating_add(offset as u64), &scratch)?;
    }
    Ok(())
}

fn encode_file_map(out: &mut Vec<u8>, files: &FileMap) -> Result<(), StorageError> {
    let file_count = u32::try_from(files.len()).map_err(|_| StorageError::Overflow)?;
    out.extend_from_slice(&file_count.to_le_bytes());

    for (name, extents) in files {
        let name_bytes = name.as_bytes();
        let name_len = u8::try_from(name_bytes.len()).map_err(|_| StorageError::InvalidName)?;
        out.push(name_len);
        out.extend_from_slice(name_bytes);

        let extent_count = u32::try_from(extents.len()).map_err(|_| StorageError::Overflow)?;
        out.extend_from_slice(&extent_count.to_le_bytes());
        for extent in extents {
            out.extend_from_slice(&extent.segment.to_le_bytes());
            out.extend_from_slice(&extent.start_block.to_le_bytes());
            out.extend_from_slice(&extent.block_count.to_le_bytes());
            out.push(extent.codec.to_byte());
            out.extend_from_slice(&extent.logical_len.to_le_bytes());
            out.extend_from_slice(&extent.stored_len.to_le_bytes());
            out.extend_from_slice(&extent.checksum.to_le_bytes());
        }
    }
    Ok(())
}

fn encode_index(
    files: &FileMap,
    snapshots: &BTreeMap<String, FileMap>,
) -> Result<Vec<u8>, StorageError> {
    let mut out = Vec::new();
    out.extend_from_slice(&INDEX_V2_MAGIC);
    encode_file_map(&mut out, files)?;

    let snapshot_count = u32::try_from(snapshots.len()).map_err(|_| StorageError::Overflow)?;
    out.extend_from_slice(&snapshot_count.to_le_bytes());
    for (snap_name, snap_files) in snapshots {
        let name_bytes = snap_name.as_bytes();
        let name_len = u8::try_from(name_bytes.len()).map_err(|_| StorageError::InvalidName)?;
        out.push(name_len);
        out.extend_from_slice(name_bytes);
        encode_file_map(&mut out, snap_files)?;
    }
    Ok(out)
}

fn decode_file_map(bytes: &[u8], cursor: &mut usize) -> Result<FileMap, StorageError> {
    let file_count = u32::from_le_bytes(read_array::<4>(bytes, cursor)?);
    let mut files = BTreeMap::new();

    for _ in 0..file_count {
        let [name_len] = read_array::<1>(bytes, cursor)?;
        let name_end = cursor
            .checked_add(usize::from(name_len))
            .ok_or(StorageError::CorruptFormat)?;
        let name_slice = bytes
            .get(*cursor..name_end)
            .ok_or(StorageError::CorruptFormat)?;
        *cursor = name_end;
        let name = core::str::from_utf8(name_slice).map_err(|_| StorageError::CorruptFormat)?;

        let extent_count = u32::from_le_bytes(read_array::<4>(bytes, cursor)?);
        let mut extents =
            Vec::with_capacity(usize::try_from(extent_count).map_err(|_| StorageError::Overflow)?);
        for _ in 0..extent_count {
            let segment = u32::from_le_bytes(read_array::<4>(bytes, cursor)?);
            let start_block = u64::from_le_bytes(read_array::<8>(bytes, cursor)?);
            let block_count = u32::from_le_bytes(read_array::<4>(bytes, cursor)?);
            let [codec_byte] = read_array::<1>(bytes, cursor)?;
            let codec = Codec::from_byte(codec_byte).ok_or(StorageError::CorruptFormat)?;
            let logical_len = u32::from_le_bytes(read_array::<4>(bytes, cursor)?);
            let stored_len = u32::from_le_bytes(read_array::<4>(bytes, cursor)?);
            let checksum = u32::from_le_bytes(read_array::<4>(bytes, cursor)?);
            extents.push(ExtentRef {
                segment,
                start_block,
                block_count,
                codec,
                logical_len,
                stored_len,
                checksum,
            });
        }
        files.insert(String::from(name), extents);
    }
    Ok(files)
}

fn decode_index(bytes: &[u8]) -> Result<(FileMap, BTreeMap<String, FileMap>), StorageError> {
    let mut cursor = 0_usize;
    let magic = read_array::<4>(bytes, &mut cursor)?;
    if magic != INDEX_V2_MAGIC {
        return Err(StorageError::CorruptFormat);
    }

    let files = decode_file_map(bytes, &mut cursor)?;
    let snapshot_count = u32::from_le_bytes(read_array::<4>(bytes, &mut cursor)?);
    let mut snapshots = BTreeMap::new();
    for _ in 0..snapshot_count {
        let [name_len] = read_array::<1>(bytes, &mut cursor)?;
        let name_end = cursor
            .checked_add(usize::from(name_len))
            .ok_or(StorageError::CorruptFormat)?;
        let name_slice = bytes
            .get(cursor..name_end)
            .ok_or(StorageError::CorruptFormat)?;
        cursor = name_end;
        let name = core::str::from_utf8(name_slice).map_err(|_| StorageError::CorruptFormat)?;
        let snap_files = decode_file_map(bytes, &mut cursor)?;
        snapshots.insert(String::from(name), snap_files);
    }

    if cursor != bytes.len() {
        return Err(StorageError::CorruptFormat);
    }
    Ok((files, snapshots))
}

fn write_slice(target: &mut [u8], cursor: &mut usize, source: &[u8]) -> Result<(), StorageError> {
    let end = cursor
        .checked_add(source.len())
        .ok_or(StorageError::Overflow)?;
    let destination = target.get_mut(*cursor..end).ok_or(StorageError::Overflow)?;
    destination.copy_from_slice(source);
    *cursor = end;
    Ok(())
}

fn read_array<const N: usize>(source: &[u8], cursor: &mut usize) -> Result<[u8; N], StorageError> {
    let end = cursor.checked_add(N).ok_or(StorageError::Overflow)?;
    let slice = source
        .get(*cursor..end)
        .ok_or(StorageError::CorruptFormat)?;
    *cursor = end;
    slice.try_into().map_err(|_| StorageError::CorruptFormat)
}
