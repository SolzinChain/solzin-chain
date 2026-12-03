use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAGIC: &[u8; 8] = b"SZIDST01";
const MAX_IDENTITIES: usize = 100_000;
const ENTRY_SIZE: usize = 64;
static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct IdentityStore {
    path: PathBuf,
    identities: HashMap<[u8; 32], [u8; 32]>,
}

impl IdentityStore {
    pub fn load(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut identities = HashMap::new();

        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self { path, identities });
            }
            Err(error) => return Err(error),
        };

        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;

        if bytes.len() < 12 || &bytes[..8] != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid identity store header",
            ));
        }

        let count = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;

        if count > MAX_IDENTITIES
            || bytes.len() != 12usize.saturating_add(count.saturating_mul(ENTRY_SIZE))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid identity store length",
            ));
        }

        for entry in bytes[12..].chunks_exact(ENTRY_SIZE) {
            let node_id: [u8; 32] = entry[..32].try_into().unwrap();
            let public_key: [u8; 32] = entry[32..].try_into().unwrap();

            validate_identity(&node_id, &public_key)?;

            if identities.insert(node_id, public_key).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate node identity",
                ));
            }
        }

        Ok(Self { path, identities })
    }

    pub fn verify_or_insert(
        &mut self,
        node_id: [u8; 32],
        public_key: [u8; 32],
    ) -> io::Result<bool> {
        if let Some(known_key) = self.identities.get(&node_id) {
            if known_key != &public_key {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "known node identity presented a different public key",
                ));
            }

            validate_identity(&node_id, &public_key)?;
            return Ok(false);
        }

        validate_identity(&node_id, &public_key)?;

        if self.identities.len() >= MAX_IDENTITIES {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "identity store capacity reached",
            ));
        }

        self.identities.insert(node_id, public_key);

        if let Err(error) = self.save() {
            self.identities.remove(&node_id);
            return Err(error);
        }

        Ok(true)
    }

    pub fn get(&self, node_id: &[u8; 32]) -> Option<&[u8; 32]> {
        self.identities.get(node_id)
    }

    pub fn len(&self) -> usize {
        self.identities.len()
    }

    pub fn is_empty(&self) -> bool {
        self.identities.is_empty()
    }

    fn save(&self) -> io::Result<()> {
        let mut entries: Vec<_> = self.identities.iter().collect();
        entries.sort_unstable_by_key(|(node_id, _)| **node_id);

        let mut bytes = Vec::with_capacity(12 + entries.len() * ENTRY_SIZE);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&(entries.len() as u32).to_be_bytes());

        for (node_id, public_key) in entries {
            bytes.extend_from_slice(node_id);
            bytes.extend_from_slice(public_key);
        }

        let extension = self
            .path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or("dat");

        let (temporary_path, mut file) = loop {
            let sequence = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let mut candidate = self.path.clone();
            candidate.set_extension(format!(
                "{extension}.{}.{}.tmp",
                std::process::id(),
                sequence
            ));

            let mut options = OpenOptions::new();
            options.write(true).create_new(true);

            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }

            match options.open(&candidate) {
                Ok(file) => break (candidate, file),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        };

        let result = file.write_all(&bytes).and_then(|()| file.sync_all());
        if let Err(error) = result {
            drop(file);
            let _ = fs::remove_file(&temporary_path);
            return Err(error);
        }

        drop(file);

        if let Err(error) = fs::rename(&temporary_path, &self.path) {
            let _ = fs::remove_file(&temporary_path);
            return Err(error);
        }

        if let Some(parent) = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            File::open(parent)?.sync_all()?;
        }

        Ok(())
    }
}

fn validate_identity(node_id: &[u8; 32], public_key: &[u8; 32]) -> io::Result<()> {
    VerifyingKey::from_bytes(public_key).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid peer public key: {error}"),
        )
    })?;

    let mut hasher = Sha256::new();
    hasher.update(b"SOLZIN-NODE-ID-V1");
    hasher.update(public_key);
    let expected: [u8; 32] = hasher.finalize().into();

    if &expected != node_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "node ID does not match public key",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    fn test_path() -> PathBuf {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "solzin-identity-store-{}-{id}.dat",
            std::process::id()
        ))
    }

    fn identity(seed: u8) -> ([u8; 32], [u8; 32]) {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let public_key = *key.verifying_key().as_bytes();

        let mut hasher = Sha256::new();
        hasher.update(b"SOLZIN-NODE-ID-V1");
        hasher.update(public_key);
        let node_id = hasher.finalize().into();

        (node_id, public_key)
    }

    #[test]
    fn stores_and_reloads_identity() {
        let path = test_path();
        let (node_id, public_key) = identity(31);

        {
            let mut store = IdentityStore::load(&path).unwrap();
            assert!(store.is_empty());
            assert!(store.verify_or_insert(node_id, public_key).unwrap());
            assert_eq!(store.get(&node_id), Some(&public_key));
        }

        let store = IdentityStore::load(&path).unwrap();
        assert_eq!(store.len(), 1);
        assert_eq!(store.get(&node_id), Some(&public_key));

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_changed_key_for_known_node() {
        let path = test_path();
        let (node_id, public_key) = identity(32);
        let (_, different_key) = identity(33);

        let mut store = IdentityStore::load(&path).unwrap();
        store.verify_or_insert(node_id, public_key).unwrap();

        let error = store.verify_or_insert(node_id, different_key).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(store.get(&node_id), Some(&public_key));

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_node_id_that_does_not_match_public_key() {
        let path = test_path();
        let (_, public_key) = identity(34);
        let mut store = IdentityStore::load(&path).unwrap();

        let error = store.verify_or_insert([0xA5; 32], public_key).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(store.is_empty());
        assert!(!path.exists());
    }
}
