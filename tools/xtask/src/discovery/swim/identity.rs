//! Durable private state for the Unix QEMU launcher. Each committed epoch
//! is reserved before provisioning. Failed launches may leave a gap.
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

const ORIGINAL: usize = 6 * 32;
const SIZE: usize = distribution::swim::COUNT * 32;
pub(super) struct Identity {
    pub epoch: u32,
    pub seeds: [u8; SIZE],
}

impl Drop for Identity {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.seeds);
    }
}

pub(super) fn reserve() -> Result<Identity, String> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/state")))
        .ok_or("missing host state directory")?;
    reserve_in(&base.join("jam/swim")).map_err(|e| format!("SWIM identity storage: {e}"))
}

fn reserve_in(directory: &Path) -> io::Result<Identity> {
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(directory)?;
    let metadata = fs::symlink_metadata(directory)?;
    if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other("expected private state directory"));
    }
    let lock = File::open(directory)?;
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    // SAFETY: The open directory descriptor remains live through the rename
    // and fsync. Closing it releases the exclusive advisory lock.
    if unsafe { flock(lock.as_raw_fd(), 2) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let path = directory.join("stations");
    let mut identity = Identity {
        epoch: 0,
        seeds: [0; SIZE],
    };
    match fs::symlink_metadata(&path) {
        Ok(info) => {
            if !info.is_file()
                || info.permissions().mode() & 0o077 != 0
                || info.len() != (ORIGINAL + 4) as u64
            {
                return Err(io::Error::other("invalid or non-private station state"));
            }
            let mut file = File::open(&path)?;
            let mut epoch = [0; 4];
            file.read_exact(&mut epoch)?;
            identity.epoch = u32::from_le_bytes(epoch);
            file.read_exact(&mut identity.seeds[..ORIGINAL])?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            crate::entropy::fill(&mut identity.seeds[..ORIGINAL])?
        }
        Err(error) => return Err(error),
    }
    // Preserve the original epoch file byte for byte except its boot counter.
    // Older launchers can still reserve epochs without losing the extra roots.
    let extra = directory.join("stations.extra");
    let extension = &mut identity.seeds[ORIGINAL..];
    let previous = 10 * 32;
    let extend = match fs::symlink_metadata(&extra) {
        Ok(info) => {
            if !info.is_file()
                || info.permissions().mode() & 0o077 != 0
                || (info.len() != extension.len() as u64 && info.len() != previous as u64)
            {
                return Err(io::Error::other("invalid or non-private station extension"));
            }
            let length = usize::try_from(info.len()).map_err(io::Error::other)?;
            File::open(&extra)?.read_exact(&mut extension[..length])?;
            length
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    if extend < extension.len() {
        crate::entropy::fill(&mut extension[extend..])?;
        let staging = directory.join("stations.extra.next");
        if staging.try_exists()? {
            fs::remove_file(&staging)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging)?;
        file.write_all(extension)?;
        file.sync_all()?;
        fs::rename(staging, extra)?;
        lock.sync_all()?;
    }
    identity.epoch = identity
        .epoch
        .checked_add(1)
        .ok_or_else(|| io::Error::other("boot epoch exhausted"))?;
    let staging = directory.join("stations.next");
    if staging.try_exists()? {
        fs::remove_file(&staging)?;
    }
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&staging)?;
    file.write_all(&identity.epoch.to_le_bytes())?;
    file.write_all(&identity.seeds[..ORIGINAL])?;
    file.sync_all()?;
    fs::rename(&staging, path)?;
    lock.sync_all()?;
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_keys_monotonic_epoch_and_corruption_rejection() {
        let path = std::env::temp_dir().join(format!(
            "jam-state-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        let mut legacy = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join("stations"))
            .unwrap();
        legacy.write_all(&41u32.to_le_bytes()).unwrap();
        legacy.write_all(&[7; ORIGINAL]).unwrap();
        drop(legacy);
        let mut extra = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join("stations.extra"))
            .unwrap();
        extra.write_all(&[9; 320]).unwrap();
        drop(extra);
        let a = reserve_in(&path).unwrap();
        assert_eq!(&a.seeds[ORIGINAL..ORIGINAL + 320], &[9; 320]);
        assert_eq!(a.epoch, 42);
        assert_eq!(&a.seeds[..ORIGINAL], &[7; ORIGINAL]);
        let b = reserve_in(&path).unwrap();
        assert_eq!(b.epoch, a.epoch + 1);
        assert!(a.seeds == b.seeds);
        fs::write(path.join("stations"), b"short").unwrap();
        assert!(reserve_in(&path).is_err());
        fs::remove_dir_all(path).unwrap();
    }
}
