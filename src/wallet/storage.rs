use core::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::vec::Vec;
use zeroize::Zeroizing;

use super::model::{WalletData, WalletModelError};

#[derive(Debug)]
pub enum WalletStorageError {
    Model(WalletModelError),
    InvalidMagic,
    UnsupportedVersion,
    UnexpectedEnd,
    TrailingData,
    InvalidFormat,
    InvalidUtf8,
    SizeLimitExceeded,
    SizeOverflow,
    AllocationFailed,
    Encryption(super::encryption::EncryptionError),
    Io(std::io::Error),
}

impl fmt::Display for WalletStorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Wallet storage error: {:?}", self)
    }
}

impl std::error::Error for WalletStorageError {}

impl From<super::encryption::EncryptionError> for WalletStorageError {
    fn from(error: super::encryption::EncryptionError) -> Self {
        Self::Encryption(error)
    }
}

impl From<std::io::Error> for WalletStorageError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<WalletModelError> for WalletStorageError {
    fn from(error: WalletModelError) -> Self {
        Self::Model(error)
    }
}

pub use super::format::{MAX_SERIALIZED_WALLET_SIZE, decode_wallet, encode_wallet};

const MAX_ENCRYPTED_WALLET_SIZE: usize = MAX_SERIALIZED_WALLET_SIZE + 70;
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(not(unix))]
fn validate_file_target(path: &std::path::Path) -> Result<(), WalletStorageError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() {
                return Err(WalletStorageError::InvalidFormat);
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(WalletStorageError::Io(error)),
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn open_directory_without_symlinks(
    path: &std::path::Path,
) -> Result<std::fs::File, WalletStorageError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    let start = if path.is_absolute() { "/" } else { "." };
    let start_c = CString::new(start).map_err(|_| WalletStorageError::InvalidFormat)?;

    let fd = unsafe {
        libc::open(
            start_c.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };

    if fd < 0 {
        return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
    }

    let mut directory = unsafe { std::fs::File::from_raw_fd(fd) };

    for component in path.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => b"..".as_slice(),
            Component::Normal(name) => name.as_bytes(),
            Component::Prefix(_) => return Err(WalletStorageError::InvalidFormat),
        };

        let name_c = CString::new(name).map_err(|_| WalletStorageError::InvalidFormat)?;

        let next_fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };

        if next_fd < 0 {
            return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
        }

        directory = unsafe { std::fs::File::from_raw_fd(next_fd) };
    }

    let dot = CString::new(".").map_err(|_| WalletStorageError::InvalidFormat)?;
    let final_fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            dot.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };

    if final_fd < 0 {
        return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
    }

    Ok(unsafe { std::fs::File::from_raw_fd(final_fd) })
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn open_directory_without_symlinks(
    path: &std::path::Path,
) -> Result<std::fs::File, WalletStorageError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Component;

    let start = if path.is_absolute() { "/" } else { "." };
    let start_c = CString::new(start).map_err(|_| WalletStorageError::InvalidFormat)?;

    let fd = unsafe {
        libc::open(
            start_c.as_ptr(),
            libc::O_SEARCH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };

    if fd < 0 {
        return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
    }

    let mut directory = unsafe { std::fs::File::from_raw_fd(fd) };

    for component in path.components() {
        let name = match component {
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => b"..".as_slice(),
            Component::Normal(name) => name.as_bytes(),
            Component::Prefix(_) => return Err(WalletStorageError::InvalidFormat),
        };

        let name_c = CString::new(name).map_err(|_| WalletStorageError::InvalidFormat)?;

        let next_fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name_c.as_ptr(),
                libc::O_SEARCH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };

        if next_fd < 0 {
            return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
        }

        directory = unsafe { std::fs::File::from_raw_fd(next_fd) };
    }

    let dot = CString::new(".").map_err(|_| WalletStorageError::InvalidFormat)?;
    let final_fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            dot.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };

    if final_fd < 0 {
        return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
    }

    Ok(unsafe { std::fs::File::from_raw_fd(final_fd) })
}

#[cfg(unix)]
fn validate_private_directory(directory: &std::fs::File) -> Result<(), WalletStorageError> {
    use std::os::fd::AsRawFd;

    let mut metadata = std::mem::MaybeUninit::<libc::stat>::zeroed();
    let result = unsafe { libc::fstat(directory.as_raw_fd(), metadata.as_mut_ptr()) };

    if result != 0 {
        return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
    }

    let metadata = unsafe { metadata.assume_init() };
    let effective_uid = unsafe { libc::geteuid() };

    if metadata.st_mode & libc::S_IFMT != libc::S_IFDIR
        || metadata.st_uid != effective_uid
        || metadata.st_mode & 0o077 != 0
    {
        return Err(WalletStorageError::InvalidFormat);
    }

    Ok(())
}

#[cfg(unix)]
fn save_encrypted_wallet(
    path: &std::path::Path,
    encrypted: &[u8],
    create_new: bool,
) -> Result<(), WalletStorageError> {
    use std::ffi::CString;
    use std::fs::File;
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let file_name = path.file_name().ok_or(WalletStorageError::InvalidFormat)?;
    let destination_c =
        CString::new(file_name.as_bytes()).map_err(|_| WalletStorageError::InvalidFormat)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));

    let directory = open_directory_without_symlinks(parent)?;
    validate_private_directory(&directory)?;
    let dirfd = directory.as_raw_fd();

    let validate_destination = || -> Result<(), WalletStorageError> {
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::zeroed();

        let result = unsafe {
            libc::fstatat(
                dirfd,
                destination_c.as_ptr(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };

        if result == 0 {
            let metadata = unsafe { metadata.assume_init() };
            if metadata.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(WalletStorageError::InvalidFormat);
            }
            return Ok(());
        }

        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            Ok(())
        } else {
            Err(WalletStorageError::Io(error))
        }
    };

    validate_destination()?;

    let mut temporary_name: Option<CString> = None;
    let mut temporary_file: Option<File> = None;

    for _ in 0..32 {
        let counter = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!(".solzin-wallet.tmp-{}-{}", std::process::id(), counter);
        let candidate = CString::new(name).map_err(|_| WalletStorageError::InvalidFormat)?;

        let fd = unsafe {
            libc::openat(
                dirfd,
                candidate.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::mode_t,
            )
        };

        if fd >= 0 {
            temporary_name = Some(candidate);
            temporary_file = Some(unsafe { File::from_raw_fd(fd) });
            break;
        }

        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            continue;
        }
        return Err(WalletStorageError::Io(error));
    }

    let mut temporary_identity: Option<(libc::dev_t, libc::ino_t)> = None;

    let result = (|| -> Result<(), WalletStorageError> {
        let temporary_name = temporary_name
            .as_ref()
            .ok_or(WalletStorageError::AllocationFailed)?;

        let mut file = temporary_file
            .take()
            .ok_or(WalletStorageError::InvalidFormat)?;

        file.write_all(encrypted)?;
        file.sync_all()?;

        let mut opened_metadata = std::mem::MaybeUninit::<libc::stat>::zeroed();
        if unsafe { libc::fstat(file.as_raw_fd(), opened_metadata.as_mut_ptr()) } != 0 {
            return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
        }
        let opened_metadata = unsafe { opened_metadata.assume_init() };

        if opened_metadata.st_mode & libc::S_IFMT != libc::S_IFREG
            || opened_metadata.st_uid != unsafe { libc::geteuid() }
            || opened_metadata.st_mode & 0o077 != 0
        {
            return Err(WalletStorageError::InvalidFormat);
        }

        let identity = (opened_metadata.st_dev, opened_metadata.st_ino);
        temporary_identity = Some(identity);

        let mut named_metadata = std::mem::MaybeUninit::<libc::stat>::zeroed();
        if unsafe {
            libc::fstatat(
                dirfd,
                temporary_name.as_ptr(),
                named_metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
        }
        let named_metadata = unsafe { named_metadata.assume_init() };

        if named_metadata.st_dev != identity.0
            || named_metadata.st_ino != identity.1
            || named_metadata.st_mode & libc::S_IFMT != libc::S_IFREG
        {
            return Err(WalletStorageError::InvalidFormat);
        }

        validate_destination()?;

        let publish_result = unsafe {
            if create_new {
                libc::syscall(
                    libc::SYS_renameat2,
                    dirfd,
                    temporary_name.as_ptr(),
                    dirfd,
                    destination_c.as_ptr(),
                    1u32,
                ) as libc::c_int
            } else {
                libc::renameat(
                    dirfd,
                    temporary_name.as_ptr(),
                    dirfd,
                    destination_c.as_ptr(),
                )
            }
        };

        if publish_result != 0 {
            return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
        }

        directory.sync_all()?;
        Ok(())
    })();

    if result.is_err()
        && let (Some(name), Some(identity)) = (temporary_name.as_ref(), temporary_identity)
    {
        let mut metadata = std::mem::MaybeUninit::<libc::stat>::zeroed();
        let stat_result = unsafe {
            libc::fstatat(
                dirfd,
                name.as_ptr(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };

        if stat_result == 0 {
            let metadata = unsafe { metadata.assume_init() };
            if metadata.st_dev == identity.0 && metadata.st_ino == identity.1 {
                unsafe {
                    libc::unlinkat(dirfd, name.as_ptr(), 0);
                }
            }
        }
    }

    result
}

#[cfg(not(unix))]
fn save_encrypted_wallet(
    path: &std::path::Path,
    encrypted: &[u8],
    create_new: bool,
) -> Result<(), WalletStorageError> {
    use std::io::Write;

    let file_name = path.file_name().ok_or(WalletStorageError::InvalidFormat)?;

    validate_file_target(path)?;

    let mut temporary_path = None;
    let mut file = None;

    for _ in 0..32 {
        let counter = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let suffix = format!(
            ".{}.tmp-{}-{}",
            file_name.to_string_lossy(),
            std::process::id(),
            counter
        );
        let candidate = path.with_file_name(suffix);

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);

        match options.open(&candidate) {
            Ok(created_file) => {
                temporary_path = Some(candidate);
                file = Some(created_file);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(WalletStorageError::Io(error)),
        }
    }

    let temporary_path = temporary_path.ok_or(WalletStorageError::AllocationFailed)?;

    let result = (|| -> Result<(), WalletStorageError> {
        let mut file = file.ok_or(WalletStorageError::InvalidFormat)?;
        file.write_all(encrypted)?;
        file.sync_all()?;
        drop(file);

        validate_file_target(path)?;
        if create_new {
            std::fs::hard_link(&temporary_path, path)?;
            std::fs::remove_file(&temporary_path)?;
        } else {
            std::fs::rename(&temporary_path, path)?;
        }
        Ok(())
    })();

    if result.is_err() {
        let _ = std::fs::remove_file(&temporary_path);
    }

    result
}

pub fn save_wallet_to_file(
    wallet: &WalletData,
    password: &str,
    path: &std::path::Path,
) -> Result<(), WalletStorageError> {
    let plaintext = encode_wallet(wallet)?;
    let encrypted = Zeroizing::new(super::encryption::encrypt(&plaintext, password)?);

    if encrypted.len() > MAX_ENCRYPTED_WALLET_SIZE {
        return Err(WalletStorageError::SizeLimitExceeded);
    }

    save_encrypted_wallet(path, &encrypted, false)
}

pub fn save_wallet_to_new_file(
    wallet: &WalletData,
    password: &str,
    path: &std::path::Path,
) -> Result<(), WalletStorageError> {
    let plaintext = encode_wallet(wallet)?;
    let encrypted = Zeroizing::new(super::encryption::encrypt(&plaintext, password)?);

    if encrypted.len() > MAX_ENCRYPTED_WALLET_SIZE {
        return Err(WalletStorageError::SizeLimitExceeded);
    }

    save_encrypted_wallet(path, &encrypted, true)
}

pub fn load_wallet_from_file(
    password: &str,
    path: &std::path::Path,
) -> Result<WalletData, WalletStorageError> {
    use std::io::Read;

    #[cfg(unix)]
    let file = {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::ffi::OsStrExt;

        let file_name = path.file_name().ok_or(WalletStorageError::InvalidFormat)?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));

        let directory = open_directory_without_symlinks(parent)?;
        validate_private_directory(&directory)?;
        let file_name_c =
            CString::new(file_name.as_bytes()).map_err(|_| WalletStorageError::InvalidFormat)?;

        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                file_name_c.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };

        if fd < 0 {
            return Err(WalletStorageError::Io(std::io::Error::last_os_error()));
        }

        unsafe { std::fs::File::from_raw_fd(fd) }
    };

    #[cfg(not(unix))]
    let file = std::fs::File::open(path)?;

    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(WalletStorageError::InvalidFormat);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(WalletStorageError::InvalidFormat);
        }
    }

    if metadata.len() > MAX_ENCRYPTED_WALLET_SIZE as u64 {
        return Err(WalletStorageError::SizeLimitExceeded);
    }

    let mut encrypted = Zeroizing::new(Vec::new());
    encrypted
        .try_reserve_exact(metadata.len() as usize)
        .map_err(|_| WalletStorageError::AllocationFailed)?;

    file.take(MAX_ENCRYPTED_WALLET_SIZE as u64 + 1)
        .read_to_end(&mut encrypted)?;

    if encrypted.len() > MAX_ENCRYPTED_WALLET_SIZE {
        return Err(WalletStorageError::SizeLimitExceeded);
    }

    let plaintext = super::encryption::decrypt(&encrypted, password)?;
    decode_wallet(&plaintext)
}

pub fn change_wallet_password(
    current_password: &str,
    new_password: &str,
    path: &std::path::Path,
) -> Result<(), WalletStorageError> {
    let wallet = load_wallet_from_file(current_password, path)?;
    save_wallet_to_file(&wallet, new_password, path)
}

#[cfg(test)]
mod tests {
    use super::super::model::{AccountData, AddressData, WALLET_FORMAT_VERSION};
    use super::*;

    const HARDENED: u32 = 1 << 31;

    pub(super) fn valid_wallet() -> WalletData {
        WalletData::from_parts(
            WALLET_FORMAT_VERSION,
            crate::blockchain::chain::CHAIN_ID,
            zeroize::Zeroizing::new([7u8; 16]),
            vec![AccountData {
                id: [1u8; 16],
                account_index: 0,
                derivation_path: vec![HARDENED],
                next_address_index: 1,
                label: Some("Main".to_string()),
                addresses: vec![AddressData {
                    address_index: 0,
                    derivation_path: vec![HARDENED, HARDENED],
                    label: Some("Receive 1".to_string()),
                }],
            }],
        )
        .unwrap()
    }

    #[test]
    fn wallet_roundtrip_preserves_all_data() {
        let wallet = valid_wallet();
        let encoded = encode_wallet(&wallet).unwrap();
        let decoded = decode_wallet(&encoded).unwrap();

        assert_eq!(decoded.format_version, wallet.format_version);
        assert_eq!(decoded.network_id, wallet.network_id);
        assert_eq!(decoded.entropy(), wallet.entropy());
        assert_eq!(decoded.accounts.len(), 1);
        assert_eq!(decoded.accounts[0].id, wallet.accounts[0].id);
        assert_eq!(
            decoded.accounts[0].derivation_path,
            wallet.accounts[0].derivation_path
        );
        assert_eq!(
            decoded.accounts[0].addresses[0].derivation_path,
            wallet.accounts[0].addresses[0].derivation_path
        );
        assert_eq!(
            decoded.accounts[0].addresses[0].label,
            wallet.accounts[0].addresses[0].label
        );
    }

    #[test]
    fn rejects_invalid_magic() {
        let mut encoded = encode_wallet(&valid_wallet()).unwrap();
        encoded[0] ^= 0xFF;

        assert!(matches!(
            decode_wallet(&encoded),
            Err(WalletStorageError::InvalidMagic)
        ));
    }

    #[test]
    fn rejects_truncated_data() {
        let encoded = encode_wallet(&valid_wallet()).unwrap();

        for length in 0..encoded.len() {
            assert!(decode_wallet(&encoded[..length]).is_err());
        }
    }

    #[test]
    fn rejects_trailing_data() {
        let mut encoded = encode_wallet(&valid_wallet()).unwrap();
        encoded.push(0);

        assert!(matches!(
            decode_wallet(&encoded),
            Err(WalletStorageError::TrailingData)
        ));
    }

    #[test]
    fn rejects_oversized_input() {
        let encoded = vec![0u8; MAX_SERIALIZED_WALLET_SIZE + 1];

        assert!(matches!(
            decode_wallet(&encoded),
            Err(WalletStorageError::SizeLimitExceeded)
        ));
    }
}

#[cfg(test)]
mod header_security_tests {
    use super::*;

    #[test]
    fn rejects_unsupported_format_version() {
        let mut encoded = encode_wallet(&super::tests::valid_wallet()).unwrap();
        encoded[8..10].copy_from_slice(&99u16.to_be_bytes());

        assert!(matches!(
            decode_wallet(&encoded),
            Err(WalletStorageError::UnsupportedVersion)
        ));
    }

    #[test]
    fn rejects_wrong_network_id() {
        let mut encoded = encode_wallet(&super::tests::valid_wallet()).unwrap();
        encoded[10..14].copy_from_slice(&99u32.to_be_bytes());

        assert!(matches!(
            decode_wallet(&encoded),
            Err(WalletStorageError::Model(WalletModelError::NetworkMismatch))
        ));
    }
}

#[cfg(test)]
mod encrypted_storage_tests {
    use super::*;
    use crate::wallet::encryption;

    #[test]
    fn rejects_wrong_password_during_wallet_recovery() {
        let wallet = super::tests::valid_wallet();
        let encoded = encode_wallet(&wallet).unwrap();
        let encrypted = encryption::encrypt(&encoded, "correct-password").unwrap();

        assert!(encryption::decrypt(&encrypted, "wrong-password").is_err());
    }

    #[test]
    fn rejects_tampered_encrypted_wallet_during_recovery() {
        let wallet = super::tests::valid_wallet();
        let encoded = encode_wallet(&wallet).unwrap();
        let mut encrypted = encryption::encrypt(&encoded, "test-password").unwrap();

        let last_index = encrypted.len() - 1;
        encrypted[last_index] ^= 0x01;

        assert!(encryption::decrypt(&encrypted, "test-password").is_err());
    }

    #[test]
    fn encrypted_wallet_roundtrip_preserves_all_data() {
        let wallet = super::tests::valid_wallet();
        let password = "SOLZIN-test-password";

        let encoded = encode_wallet(&wallet).unwrap();
        let encrypted = encryption::encrypt(&encoded, password).unwrap();
        let decrypted = encryption::decrypt(&encrypted, password).unwrap();
        let restored = decode_wallet(&decrypted).unwrap();

        assert_eq!(restored.format_version, wallet.format_version);
        assert_eq!(restored.network_id, wallet.network_id);
        assert_eq!(restored.entropy(), wallet.entropy());
        assert_eq!(restored.accounts.len(), wallet.accounts.len());
        assert_eq!(restored.accounts[0].id, wallet.accounts[0].id);
        assert_eq!(
            restored.accounts[0].derivation_path,
            wallet.accounts[0].derivation_path
        );
        assert_eq!(
            restored.accounts[0].addresses[0].derivation_path,
            wallet.accounts[0].addresses[0].derivation_path
        );
        assert_eq!(
            restored.accounts[0].addresses[0].label,
            wallet.accounts[0].addresses[0].label
        );
    }
}

#[cfg(test)]
mod filesystem_tests {
    use super::*;
    use std::path::PathBuf;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let id = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "solzin-wallet-test-{}-{}",
                std::process::id(),
                id
            ));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn wallet_path(&self) -> PathBuf {
            self.0.join("wallet.dat")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn create_new_file_never_overwrites_existing_wallet() {
        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        save_wallet_to_new_file(&wallet, "first-password", &path).unwrap();
        let original = std::fs::read(&path).unwrap();

        assert!(save_wallet_to_new_file(&wallet, "second-password", &path,).is_err());

        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(load_wallet_from_file("first-password", &path).is_ok());
        assert!(load_wallet_from_file("second-password", &path).is_err());
    }

    #[test]
    fn saves_and_loads_encrypted_wallet_file() {
        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        save_wallet_to_file(&wallet, "test-password", &path).unwrap();
        let restored = load_wallet_from_file("test-password", &path).unwrap();

        assert_eq!(restored.entropy(), wallet.entropy());
        assert_eq!(restored.network_id, wallet.network_id);
        assert_eq!(restored.accounts[0].id, wallet.accounts[0].id);
        assert_eq!(
            restored.accounts[0].addresses[0].derivation_path,
            wallet.accounts[0].addresses[0].derivation_path
        );
    }

    #[test]
    fn restored_wallet_recovers_existing_address() {
        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();
        let account_id = wallet.accounts[0].id;
        let passphrase = "SOLZIN-test";

        let expected = wallet.derive_address(&account_id, 0, passphrase).unwrap();

        save_wallet_to_file(&wallet, "test-password", &path).unwrap();

        let restored = load_wallet_from_file("test-password", &path).unwrap();

        let recovered = restored.derive_address(&account_id, 0, passphrase).unwrap();

        assert_eq!(recovered, expected);
        assert_eq!(restored.accounts[0].addresses.len(), 1);
        assert_eq!(restored.accounts[0].next_address_index, 1);
    }

    #[test]
    fn disk_file_contains_only_encrypted_wallet_data() {
        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        save_wallet_to_file(&wallet, "test-password", &path).unwrap();
        let data = std::fs::read(&path).unwrap();

        assert_eq!(&data[..8], b"SZWLLET1");
        assert!(!data.windows(8).any(|part| part == b"SZWALLET"));
        assert!(!data.windows(16).any(|part| part == [7u8; 16]));
    }

    #[test]
    fn rejects_wrong_password_for_file() {
        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        save_wallet_to_file(&wallet, "correct-password", &path).unwrap();

        assert!(load_wallet_from_file("wrong-password", &path).is_err());
    }

    #[test]
    fn changes_wallet_password_and_preserves_wallet_data() {
        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        save_wallet_to_file(&wallet, "old-password", &path).unwrap();
        change_wallet_password("old-password", "new-password", &path).unwrap();

        assert!(load_wallet_from_file("old-password", &path).is_err());
        let restored = load_wallet_from_file("new-password", &path).unwrap();
        assert_eq!(restored.entropy(), wallet.entropy());
        assert_eq!(restored.network_id, wallet.network_id);
        assert_eq!(restored.active_account_id(), wallet.active_account_id());
        assert_eq!(
            restored.active_address_index(),
            wallet.active_address_index()
        );
    }

    #[test]
    fn wrong_current_password_does_not_modify_wallet_file() {
        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        save_wallet_to_file(&wallet, "old-password", &path).unwrap();
        let original = std::fs::read(&path).unwrap();

        assert!(change_wallet_password("wrong-password", "new-password", &path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(load_wallet_from_file("old-password", &path).is_ok());
    }

    #[test]
    fn invalid_new_password_does_not_modify_wallet_file() {
        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        save_wallet_to_file(&wallet, "old-password", &path).unwrap();
        let original = std::fs::read(&path).unwrap();

        assert!(change_wallet_password("old-password", "", &path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert!(load_wallet_from_file("old-password", &path).is_ok());
    }

    #[test]
    fn rejects_tampered_file() {
        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        save_wallet_to_file(&wallet, "test-password", &path).unwrap();

        let mut data = std::fs::read(&path).unwrap();
        let last = data.len() - 1;
        data[last] ^= 1;
        std::fs::write(&path, data).unwrap();

        assert!(load_wallet_from_file("test-password", &path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn creates_wallet_file_with_restricted_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        save_wallet_to_file(&wallet, "test-password", &path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_readable_wallet_file() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        save_wallet_to_file(&wallet, "test-password", &path).unwrap();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();

        assert!(load_wallet_from_file("test-password", &path).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symbolic_link_as_wallet_target() {
        use std::os::unix::fs::symlink;

        let directory = TestDir::new();
        let target = directory.0.join("target.dat");
        let link = directory.wallet_path();
        std::fs::write(&target, b"original").unwrap();
        symlink(&target, &link).unwrap();

        let wallet = super::tests::valid_wallet();

        assert!(save_wallet_to_file(&wallet, "test-password", &link).is_err());
        assert!(load_wallet_from_file("test-password", &link).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_writable_wallet_directory() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o770)).unwrap();

        assert!(save_wallet_to_file(&wallet, "test-password", &path).is_err());
        assert!(load_wallet_from_file("test-password", &path).is_err());

        std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_readable_wallet_directory() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TestDir::new();
        let path = directory.wallet_path();
        let wallet = super::tests::valid_wallet();

        std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o750)).unwrap();

        assert!(save_wallet_to_file(&wallet, "test-password", &path).is_err());
        assert!(load_wallet_from_file("test-password", &path).is_err());

        std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn rejects_symbolic_link_in_parent_directory() {
        use std::os::unix::fs::symlink;

        let directory = TestDir::new();
        let real_parent = directory.0.join("real");
        std::fs::create_dir(&real_parent).unwrap();

        let linked_parent = directory.0.join("linked");
        symlink(&real_parent, &linked_parent).unwrap();

        let target = real_parent.join("wallet.dat");
        std::fs::write(&target, b"original").unwrap();

        let linked_path = linked_parent.join("wallet.dat");
        let wallet = super::tests::valid_wallet();

        assert!(save_wallet_to_file(&wallet, "test-password", &linked_path).is_err());
        assert!(load_wallet_from_file("test-password", &linked_path).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
    }
}
