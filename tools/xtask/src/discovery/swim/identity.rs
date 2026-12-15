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
                || info.len() != (SIZE + 4) as u64
            {
                return Err(io::Error::other("invalid or non-private station state"));
            }
            let mut file = File::open(&path)?;
            let mut epoch = [0; 4];
            file.read_exact(&mut epoch)?;
            identity.epoch = u32::from_le_bytes(epoch);
            file.read_exact(&mut identity.seeds)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            crate::entropy::fill(&mut identity.seeds)?
        }
        Err(error) => return Err(error),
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
    file.write_all(&identity.seeds)?;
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
        let a = reserve_in(&path).unwrap();
        let b = reserve_in(&path).unwrap();
        assert_eq!(b.epoch, a.epoch + 1);
        assert!(a.seeds == b.seeds);
        fs::write(path.join("stations"), b"short").unwrap();
        assert!(reserve_in(&path).is_err());
        fs::remove_dir_all(path).unwrap();
    }
}
