// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! A durable [`PairingStore`] in one owner-only directory.
//!
//! Each pairing is one file, written atomically (temporary file, `fsync`,
//! rename) with mode `0600` inside a `0700` directory. The file holds the
//! [`persistence`](crate::persistence) encoding, which includes the pair's
//! private key; nothing here prints or logs it. A pairing's file goes when
//! its key does.
//!
//! The store lives beside, not inside, the directory earlier releases used:
//! those records belong to an older protocol revision and are left
//! untouched rather than misread. A record file of an earlier encoding
//! revision in this directory belongs to an earlier protocol version: it
//! is removed, and its pairing is made again.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use refineid_rapp::{DisplayName, RecordStoreError};
use zeroize::Zeroizing;

use crate::ids::PairId;
use crate::persistence::{decode_pairing_record, encode_pairing_record, is_superseded};
use crate::store::{PairingRecord, PairingStore, StoreError};

/// File extension of one stored pairing.
const RECORD_EXTENSION: &str = "pair";
/// File extension of a record being written.
const TEMPORARY_EXTENSION: &str = "tmp";
/// The Snap user-common directory variable.
const SNAP_USER_COMMON: &str = "SNAP_USER_COMMON";
/// The XDG base-directory configuration variable.
const XDG_CONFIG_HOME: &str = "XDG_CONFIG_HOME";
/// The home directory variable.
const HOME: &str = "HOME";
/// The configuration directory under a home directory.
const CONFIG_DIRECTORY: &str = ".config";
/// The application's directory under the configuration directory.
const APPLICATION_DIRECTORY: &str = "refineid";
/// The store's directory under the application's.
const STORE_DIRECTORY: &str = "rapp-pairs";
/// Owner-only directory permissions.
const DIRECTORY_MODE: u32 = 0o700;
/// Owner-only file permissions.
const FILE_MODE: u32 = 0o600;

/// What an opener does with the files of records it cannot use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sweep {
    /// Delete them; the owning program's open.
    Remove,
    /// Leave them; a reader beside the owner.
    Keep,
}

/// Pairings stored as files in one owner-only directory, each file
/// holding the whole record, its private key included.
#[derive(Debug)]
pub struct FilePairingStore {
    directory: PathBuf,
    /// Loaded records, oldest first, identifier order breaking
    /// timestamp ties.
    records: Vec<PairingRecord>,
}

impl FilePairingStore {
    /// The per-user directory: `$XDG_CONFIG_HOME/refineid/rapp-pairs`, or
    /// `$HOME/.config/refineid/rapp-pairs`. Under a Snap the user-common
    /// directory replaces the home directory. A variable that is unset,
    /// empty or relative does not count; `None` when none counts.
    #[must_use]
    pub fn default_directory() -> Option<PathBuf> {
        directory_from(|name| std::env::var_os(name))
    }

    /// Opens (creating if needed) the store in `directory` and loads every
    /// readable record. A record of an earlier encoding revision is
    /// removed: its pairing is made again. Any other file that does not
    /// decode is skipped, never rewritten.
    ///
    /// # Errors
    /// [`StoreError::WriteRefused`] when the directory cannot be created or
    /// read.
    pub fn open(directory: &Path) -> Result<Self, StoreError> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(DIRECTORY_MODE)
            .create(directory)
            .map_err(|_| StoreError::WriteRefused)?;
        Self::load(directory, Sweep::Remove)
    }

    /// Opens the store in `directory` and loads every usable record,
    /// leaving the files of other records in place: a program that reads
    /// the store beside the one that owns it opens it this way, and never
    /// deletes a record.
    /// A directory that does not exist is an empty store and is not created.
    ///
    /// # Errors
    /// [`StoreError::WriteRefused`] when the directory exists but cannot
    /// be read.
    pub fn open_without_sweep(directory: &Path) -> Result<Self, StoreError> {
        if fs::metadata(directory).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return Ok(Self {
                directory: directory.to_path_buf(),
                records: Vec::new(),
            });
        }
        Self::load(directory, Sweep::Keep)
    }

    fn load(directory: &Path, sweep: Sweep) -> Result<Self, StoreError> {
        let mut loaded = Vec::new();
        for entry in fs::read_dir(directory).map_err(|_| StoreError::WriteRefused)? {
            let Ok(entry) = entry else { continue };
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some(RECORD_EXTENSION) {
                continue;
            }
            let Ok(bytes) = fs::read(&path).map(Zeroizing::new) else {
                continue;
            };
            let Ok(record) = decode_pairing_record(&bytes) else {
                if sweep == Sweep::Remove && is_superseded(&bytes) {
                    // A pairing from an earlier protocol version: its
                    // holder pairs again, so the record goes.
                    let _ = fs::remove_file(&path);
                }
                continue;
            };
            let modified = entry
                .metadata()
                .and_then(|metadata| metadata.modified())
                .ok();
            loaded.push((modified, record));
        }
        loaded.sort_by_key(|(modified, record)| (*modified, record.pair_id()));
        Ok(Self {
            directory: directory.to_path_buf(),
            records: loaded.into_iter().map(|(_, record)| record).collect(),
        })
    }

    /// The directory holding the records.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Opens the store in [`Self::default_directory`].
    ///
    /// # Errors
    /// [`StoreError::NoUserDirectory`] when no per-user directory
    /// resolves; otherwise as [`Self::open`].
    pub fn open_default() -> Result<Self, StoreError> {
        Self::open(&Self::default_directory().ok_or(StoreError::NoUserDirectory)?)
    }
}

/// [`FilePairingStore::default_directory`] over the environment `variable`
/// reads.
fn directory_from(variable: impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    let absolute = |name: &str| {
        variable(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let config = absolute(SNAP_USER_COMMON)
        .map(|common| common.join(CONFIG_DIRECTORY))
        .or_else(|| absolute(XDG_CONFIG_HOME))
        .or_else(|| absolute(HOME).map(|home| home.join(CONFIG_DIRECTORY)))?;
    Some(config.join(APPLICATION_DIRECTORY).join(STORE_DIRECTORY))
}

/// The file of `pair_id`'s record: the identifier in lowercase hex.
pub(crate) fn path_for(directory: &Path, pair_id: PairId) -> PathBuf {
    let name: String = pair_id
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    directory.join(name).with_extension(RECORD_EXTENSION)
}

/// The record of `pair_id` as its file holds it now, if it reads: what
/// another program on this computer wrote since this store read it, or
/// nothing when the pairing is gone.
pub(crate) fn read_record(directory: &Path, pair_id: PairId) -> Option<PairingRecord> {
    let bytes = fs::read(path_for(directory, pair_id))
        .map(Zeroizing::new)
        .ok()?;
    decode_pairing_record(&bytes).ok()
}

/// Writes `record`'s file atomically.
///
/// # Errors
/// [`StoreError::WriteRefused`] when the record does not encode or the
/// file cannot be written.
fn write_record(directory: &Path, record: &PairingRecord) -> Result<(), StoreError> {
    let blob = encode_pairing_record(record).map_err(|_| StoreError::WriteRefused)?;
    write_blob(directory, record.pair_id(), &blob)
}

/// Maximum exclusive-create attempts when picking a unique temporary sibling path.
const MAX_TEMP_ATTEMPTS: usize = 8;

/// Atomically write `bytes` to `path` with owner-only `mode` using an
/// exclusive (`O_CREAT | O_EXCL | O_NOFOLLOW`), uniquely named sibling
/// temporary file and `rename(2)`.
///
/// Pre-existing files or symlinks at predicted temporary paths are never
/// followed, truncated, or unlinked.
///
/// # Errors
/// Returns any underlying I/O error from creating, writing, syncing, or
/// renaming the temporary file.
pub(crate) fn write_atomically(path: &Path, bytes: &[u8], mode: u32) -> std::io::Result<()> {
    write_atomically_with_suffix(path, bytes, mode, |_| {
        let mut nonce = [0_u8; 8];
        getrandom::fill(&mut nonce)
            .map_err(|_| std::io::Error::other("random temporary suffix unavailable"))?;
        let mut suffix = String::with_capacity(nonce.len().saturating_mul(2));
        for byte in nonce {
            use core::fmt::Write as _;
            let _ = write!(suffix, "{byte:02x}");
        }
        Ok(suffix)
    })
}

fn write_atomically_with_suffix(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    mut next_suffix: impl FnMut(usize) -> std::io::Result<String>,
) -> std::io::Result<()> {
    let Some(base_name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path has no UTF-8 file name",
        ));
    };
    let nofollow_flag = i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits())
        .map_err(|_| std::io::Error::other("O_NOFOLLOW flag exceeds i32"))?;
    let pid = std::process::id();

    let mut opened: Option<(PathBuf, File)> = None;
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let suffix = next_suffix(attempt)?;
        let candidate =
            path.with_file_name(format!(".{base_name}.{TEMPORARY_EXTENSION}.{pid}.{suffix}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(nofollow_flag)
            .open(&candidate)
        {
            Ok(file) => {
                opened = Some((candidate, file));
                break;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::AlreadyExists
                    || error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }

    let Some((temporary, mut file)) = opened else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "exhausted temporary file creation attempts",
        ));
    };

    let result = (|| {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Writes `blob`, the stored form of `pair_id`'s record, as its file,
/// atomically.
///
/// # Errors
/// [`StoreError::WriteRefused`] when the file cannot be written.
fn write_blob(directory: &Path, pair_id: PairId, blob: &[u8]) -> Result<(), StoreError> {
    let path = path_for(directory, pair_id);
    write_atomically(&path, blob, FILE_MODE).map_err(|_| StoreError::WriteRefused)
}

/// Deletes `pair_id`'s file, its key with it, any temporary a stopped write
/// left, and the addresses kept beside it.
///
/// # Errors
/// [`StoreError::WriteRefused`] when the file cannot be deleted.
fn delete_record(directory: &Path, pair_id: PairId) -> Result<(), StoreError> {
    let path = path_for(directory, pair_id);
    fs::remove_file(&path).map_err(|_| StoreError::WriteRefused)?;
    let _ = fs::remove_file(path.with_extension(TEMPORARY_EXTENSION));
    crate::addresses::forget(directory, pair_id);
    Ok(())
}

impl FilePairingStore {
    /// Applies `change` to `pair_id`'s record as the disk holds it now,
    /// handing it the writer of the whole record: another program may have
    /// rewritten the file since this store read it, and a record the disk
    /// no longer holds readably is gone.
    fn change_in_place<Outcome>(
        &mut self,
        pair_id: PairId,
        change: impl FnOnce(
            &mut PairingRecord,
            &dyn Fn(&[u8]) -> Result<(), StoreError>,
        ) -> Result<Outcome, RecordStoreError<StoreError>>,
    ) -> Result<Outcome, RecordStoreError<StoreError>> {
        let unknown = RecordStoreError::Store(StoreError::Unknown);
        let position = self
            .records
            .iter()
            .position(|entry| entry.pair_id() == pair_id)
            .ok_or(unknown)?;
        let Some(mut current) = read_record(&self.directory, pair_id) else {
            self.records.remove(position);
            return Err(unknown);
        };
        let directory = &self.directory;
        let outcome = change(&mut current, &|blob| write_blob(directory, pair_id, blob));
        // Changed or refused, `current` is what the disk holds.
        if let Some(entry) = self.records.get_mut(position) {
            *entry = current;
        }
        outcome
    }
}

impl PairingStore for FilePairingStore {
    fn insert(&mut self, record: PairingRecord) -> Result<(), StoreError> {
        write_record(&self.directory, &record)?;
        self.records
            .retain(|entry| entry.pair_id() != record.pair_id());
        self.records.push(record);
        Ok(())
    }

    fn get(&self, pair_id: PairId) -> Result<&PairingRecord, StoreError> {
        self.records
            .iter()
            .find(|entry| entry.pair_id() == pair_id)
            .ok_or(StoreError::Unknown)
    }

    fn update(
        &mut self,
        pair_id: PairId,
        change: &mut dyn FnMut(PairingRecord) -> Option<PairingRecord>,
    ) -> Result<(), StoreError> {
        let mut outcome = Err(StoreError::Unknown);
        let directory = &self.directory;
        self.records = core::mem::take(&mut self.records)
            .into_iter()
            .filter_map(|record| {
                if record.pair_id() != pair_id {
                    return Some(record);
                }
                // Another program may have rewritten or removed the file
                // since this store read it: the change applies to the
                // record as the disk holds it now, and a record the disk
                // no longer holds readably is gone.
                let current = read_record(directory, pair_id)?;
                let durable = match change(current) {
                    Some(next) => write_record(directory, &next).map(|()| Some(next)),
                    None => delete_record(directory, pair_id).map(|()| None),
                };
                match durable {
                    Ok(next) => {
                        outcome = Ok(());
                        next
                    }
                    // The change did not reach the disk: the store holds
                    // what the disk holds.
                    Err(error) => {
                        outcome = Err(error);
                        read_record(directory, pair_id)
                    }
                }
            })
            .collect();
        outcome
    }

    fn rename_peer(
        &mut self,
        pair_id: PairId,
        name: &DisplayName,
    ) -> Result<bool, RecordStoreError<StoreError>> {
        self.change_in_place(pair_id, |current, write| {
            current.rename_peer(name, |bytes| write(bytes.as_slice()))
        })
    }

    fn pair_ids(&self) -> Vec<PairId> {
        self.records
            .iter()
            .rev()
            .map(PairingRecord::pair_id)
            .collect()
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "test fixtures are constructed to be infallible"
)]
mod tests {
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime};

    use refineid_rapp::PairingState;

    use super::{
        APPLICATION_DIRECTORY, CONFIG_DIRECTORY, FilePairingStore, HOME, SNAP_USER_COMMON,
        STORE_DIRECTORY, TEMPORARY_EXTENSION, XDG_CONFIG_HOME, directory_from, path_for,
    };
    use crate::ids::PairId;
    use crate::store::{PairingStore, StoreError};
    use crate::test_fixtures::{PAIRING_BLOB_MAGIC, PAIRING_BLOB_VERSION, record};

    /// Synthetic pair identifiers.
    const FIRST: [u8; refineid_rapp::PAIR_ID_SIZE] = *b"synthetic-pair-1";
    const SECOND: [u8; refineid_rapp::PAIR_ID_SIZE] = *b"synthetic-pair-2";
    /// A revision before the one this build reads.
    const EARLIER_REVISION: u8 = PAIRING_BLOB_VERSION - 1;
    /// The body of a record of an earlier revision.
    const EARLIER_BODY: &[u8] = b"synthetic record of an earlier revision";
    /// The permission bits of a mode.
    const PERMISSION_BITS: u32 = 0o777;
    /// The mode of the store's directory.
    const DIRECTORY_MODE: u32 = 0o700;
    /// The mode of each record file.
    const FILE_MODE: u32 = 0o600;
    /// How far apart the recency test stamps its record files: wider
    /// than any filesystem timestamp tick.
    const STAMP_GAP_SECS: u64 = 3_600;

    /// Stamps `pair_id`'s record file in `directory` with `modified`.
    fn stamp(directory: &Path, pair_id: PairId, modified: SystemTime) {
        std::fs::File::options()
            .write(true)
            .open(path_for(directory, pair_id))
            .unwrap()
            .set_modified(modified)
            .unwrap();
    }

    fn scratch() -> PathBuf {
        let suffix = getrandom::u64().unwrap();
        std::env::temp_dir().join(format!("refineid-rapp-store-{suffix:x}"))
    }

    /// A file holding a record of an earlier encoding revision.
    fn earlier_blob() -> Vec<u8> {
        let mut blob = PAIRING_BLOB_MAGIC.to_vec();
        blob.push(EARLIER_REVISION);
        blob.extend_from_slice(EARLIER_BODY);
        blob
    }

    /// A synthetic home directory.
    const SYNTHETIC_HOME: &str = "/home/synthetic";
    /// A synthetic XDG configuration directory.
    const SYNTHETIC_CONFIG: &str = "/var/synthetic/config";
    /// A synthetic Snap user-common directory.
    const SYNTHETIC_SNAP: &str = "/var/synthetic/snap";
    /// A relative path, which no variable may name.
    const RELATIVE: &str = "synthetic";

    /// The directory resolved from the `(variable, value)` pairs.
    fn resolved(environment: &[(&str, &str)]) -> Option<PathBuf> {
        directory_from(|name| {
            environment
                .iter()
                .find(|(variable, _)| *variable == name)
                .map(|(_, value)| OsString::from(value))
        })
    }

    #[test]
    fn the_user_directory_resolves_from_absolute_variables_only() {
        let store = |config: PathBuf| config.join(APPLICATION_DIRECTORY).join(STORE_DIRECTORY);
        let home_config = || PathBuf::from(SYNTHETIC_HOME).join(CONFIG_DIRECTORY);
        let snap_config = PathBuf::from(SYNTHETIC_SNAP).join(CONFIG_DIRECTORY);
        assert_eq!(
            resolved(&[(HOME, SYNTHETIC_HOME)]),
            Some(store(home_config()))
        );
        assert_eq!(
            resolved(&[(HOME, SYNTHETIC_HOME), (XDG_CONFIG_HOME, SYNTHETIC_CONFIG)]),
            Some(store(PathBuf::from(SYNTHETIC_CONFIG)))
        );
        assert_eq!(
            resolved(&[
                (HOME, SYNTHETIC_HOME),
                (XDG_CONFIG_HOME, SYNTHETIC_CONFIG),
                (SNAP_USER_COMMON, SYNTHETIC_SNAP),
            ]),
            Some(store(snap_config))
        );
        assert_eq!(
            resolved(&[(HOME, SYNTHETIC_HOME), (XDG_CONFIG_HOME, RELATIVE)]),
            Some(store(home_config()))
        );
        assert_eq!(resolved(&[(HOME, RELATIVE)]), None);
        assert_eq!(resolved(&[(HOME, "")]), None);
        assert_eq!(resolved(&[]), None);
    }

    #[test]
    fn an_open_without_sweep_of_a_missing_directory_is_empty_and_creates_nothing() {
        let directory = scratch().join(APPLICATION_DIRECTORY).join(STORE_DIRECTORY);
        let store = FilePairingStore::open_without_sweep(&directory).unwrap();
        assert!(store.pair_ids().is_empty());
        assert!(!directory.exists());
        assert!(!directory.parent().unwrap().exists());
    }

    #[test]
    fn records_survive_reopening_in_owner_only_files() {
        let directory = scratch();
        {
            let mut store = FilePairingStore::open(&directory).unwrap();
            store.insert(record(PairId::from_array(FIRST))).unwrap();
            store.insert(record(PairId::from_array(SECOND))).unwrap();
        }
        // Timestamps can tie within one tick; stamp the order in explicitly.
        let now = SystemTime::now();
        stamp(
            &directory,
            PairId::from_array(SECOND),
            now - Duration::from_secs(STAMP_GAP_SECS),
        );
        stamp(&directory, PairId::from_array(FIRST), now);
        let store = FilePairingStore::open(&directory).unwrap();
        assert_eq!(
            store.pair_ids(),
            [PairId::from_array(FIRST), PairId::from_array(SECOND)]
        );
        let directory_mode = std::fs::metadata(&directory).unwrap().permissions().mode();
        assert_eq!(directory_mode & PERMISSION_BITS, DIRECTORY_MODE);
        for entry in std::fs::read_dir(&directory).unwrap() {
            let mode = entry.unwrap().metadata().unwrap().permissions().mode();
            assert_eq!(mode & PERMISSION_BITS, FILE_MODE);
        }
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn records_with_tied_timestamps_reopen_in_descending_identifier_order() {
        let directory = scratch();
        {
            let mut store = FilePairingStore::open(&directory).unwrap();
            store.insert(record(PairId::from_array(SECOND))).unwrap();
            store.insert(record(PairId::from_array(FIRST))).unwrap();
        }
        let stamped = SystemTime::now();
        stamp(&directory, PairId::from_array(FIRST), stamped);
        stamp(&directory, PairId::from_array(SECOND), stamped);
        let store = FilePairingStore::open(&directory).unwrap();
        assert_eq!(
            store.pair_ids(),
            [PairId::from_array(SECOND), PairId::from_array(FIRST)]
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn an_open_without_sweep_skips_unusable_records_and_deletes_nothing() {
        let directory = scratch();
        {
            let mut store = FilePairingStore::open(&directory).unwrap();
            store.insert(record(PairId::from_array(SECOND))).unwrap();
        }
        let earlier_path = path_for(&directory, PairId::from_array(FIRST));
        std::fs::write(&earlier_path, earlier_blob()).unwrap();
        let store = FilePairingStore::open_without_sweep(&directory).unwrap();
        assert_eq!(store.pair_ids(), [PairId::from_array(SECOND)]);
        assert!(earlier_path.exists());
        let swept = FilePairingStore::open(&directory).unwrap();
        assert_eq!(swept.pair_ids(), [PairId::from_array(SECOND)]);
        assert!(!earlier_path.exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn removal_deletes_the_file_and_unreadable_files_are_skipped() {
        let directory = scratch();
        let pair_id = PairId::from_array(FIRST);
        let mut store = FilePairingStore::open(&directory).unwrap();
        store.insert(record(pair_id)).unwrap();
        let garbage = directory.join("garbage.pair");
        std::fs::write(&garbage, b"not a record").unwrap();
        store.remove(pair_id).unwrap();
        assert!(!path_for(&directory, pair_id).exists());
        let reopened = FilePairingStore::open(&directory).unwrap();
        assert!(reopened.pair_ids().is_empty());
        // A file that is no record of any revision is skipped, never
        // deleted.
        assert!(garbage.exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn write_blob_does_not_follow_or_truncate_a_planted_tmp_symlink() {
        let directory = scratch();
        std::fs::create_dir_all(&directory).unwrap();
        let pair_id = PairId::from_array(FIRST);
        let victim = directory.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let planted = path_for(&directory, pair_id).with_extension(TEMPORARY_EXTENSION);
        std::os::unix::fs::symlink(&victim, &planted).unwrap();

        let mut store = FilePairingStore::open(&directory).unwrap();
        store.insert(record(pair_id)).unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert!(std::fs::symlink_metadata(&planted).is_ok());
        let mode = std::fs::metadata(path_for(&directory, pair_id))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn write_atomically_refuses_exact_candidate_symlink_and_retries() {
        let directory = scratch();
        std::fs::create_dir_all(&directory).unwrap();
        let target = directory.join("record.json");
        let victim = directory.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let pid = std::process::id();
        let exact_candidate = directory.join(format!(".record.json.{TEMPORARY_EXTENSION}.{pid}.0"));
        std::os::unix::fs::symlink(&victim, &exact_candidate).unwrap();

        super::write_atomically_with_suffix(&target, b"fresh", FILE_MODE, |attempt| {
            Ok(attempt.to_string())
        })
        .unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
        assert!(std::fs::symlink_metadata(&exact_candidate).is_ok());
        assert_eq!(std::fs::read(&target).unwrap(), b"fresh");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn revoking_erases_the_file_and_any_temporary_a_stopped_write_left() {
        let directory = scratch();
        let pair_id = PairId::from_array(FIRST);
        let mut store = FilePairingStore::open(&directory).unwrap();
        store.insert(record(pair_id)).unwrap();
        let leftover = path_for(&directory, pair_id).with_extension(TEMPORARY_EXTENSION);
        std::fs::write(&leftover, b"leftover").unwrap();
        store.remove(pair_id).unwrap();
        assert!(!path_for(&directory, pair_id).exists());
        assert!(!leftover.exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_refused_write_leaves_what_the_disk_holds() {
        let directory = scratch();
        let pair_id = PairId::from_array(FIRST);
        let mut store = FilePairingStore::open(&directory).unwrap();
        store.insert(record(pair_id)).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
        assert_eq!(
            store.update(pair_id, &mut Some),
            Err(StoreError::WriteRefused)
        );
        assert_eq!(
            store.get(pair_id).unwrap().state(),
            PairingState::PairedDisconnected
        );
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
