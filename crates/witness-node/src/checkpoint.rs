//! Durable `tlog-witness` state: the latest checkpoint this signer cosigned.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use witness_core::{merkle::empty_root, Checkpoint, Note};

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// What this witness last cosigned for its log. `note` is the published
/// checkpoint (log signature plus this signer's cosignature); it is absent
/// only for the empty tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WitnessState {
    pub(crate) origin: String,
    pub(crate) tree_size: u64,
    #[serde(with = "witness_core::serde_hex::array32")]
    pub(crate) root_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) note: Option<String>,
}

impl WitnessState {
    fn empty(origin: &str) -> Self {
        Self {
            origin: origin.to_owned(),
            tree_size: 0,
            root_hash: empty_root(),
            note: None,
        }
    }

    /// Check internal consistency. The stored note is not re-verified against
    /// current keys: a log or signer key may rotate under the same origin, and
    /// the note remains a legitimate historical statement.
    fn validate(&self, origin: &str) -> Result<()> {
        anyhow::ensure!(
            self.origin == origin,
            "Checkpoint state origin does not match configured log origin"
        );
        match &self.note {
            None => anyhow::ensure!(
                self.tree_size == 0 && self.root_hash == empty_root(),
                "Checkpoint state without a note must be the empty tree"
            ),
            Some(note) => {
                let parsed = Note::parse(note).context("Stored checkpoint note is malformed")?;
                let checkpoint = Checkpoint::from_note_text(&parsed.text)
                    .context("Stored checkpoint note is malformed")?;
                anyhow::ensure!(
                    checkpoint
                        == Checkpoint {
                            origin: self.origin.clone(),
                            tree_size: self.tree_size,
                            root_hash: self.root_hash,
                        },
                    "Stored checkpoint note does not match checkpoint state"
                );
            }
        }
        Ok(())
    }
}

pub(crate) struct CheckpointStore {
    path: PathBuf,
    state: WitnessState,
    write_uncertain: bool,
}

impl CheckpointStore {
    pub(crate) fn load(path: PathBuf, origin: &str) -> Result<Self> {
        let state: WitnessState = match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                anyhow::ensure!(
                    metadata.is_file(),
                    "Checkpoint state must be a regular file: {}",
                    path.display()
                );
                let data = fs::read(&path).with_context(|| {
                    format!("Failed to read checkpoint state {}", path.display())
                })?;
                serde_json::from_slice(&data).with_context(|| {
                    format!("Invalid checkpoint state JSON in {}", path.display())
                })?
            }
            Err(e) if e.kind() == ErrorKind::NotFound => WitnessState::empty(origin),
            Err(e) => return Err(e).context("Failed to inspect checkpoint state file"),
        };
        state.validate(origin)?;
        Ok(Self {
            path,
            state,
            write_uncertain: false,
        })
    }

    /// The durable state, or `None` if a failed write left it uncertain.
    pub(crate) fn state(&self) -> Option<&WitnessState> {
        (!self.write_uncertain).then_some(&self.state)
    }

    /// Atomically replace the state on disk: temp file, fsync, rename, fsync
    /// directory. The in-memory state only changes once the write is durable.
    pub(crate) fn commit(&mut self, state: WitnessState) -> Result<()> {
        let parent = self
            .path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = File::open(parent).context("Failed to open checkpoint state directory")?;
        let (mut file, mut temp) = TempFile::create(parent)?;
        serde_json::to_writer(&mut file, &state).context("Failed to write checkpoint state")?;
        file.sync_all().context("Failed to sync checkpoint state")?;
        drop(file);
        temp.rename(&self.path)
            .context("Failed to replace checkpoint state")?;

        // If rename worked but directory fsync fails, neither the previous nor
        // the proposed state can be assumed durable. Fail closed until restart.
        self.write_uncertain = true;
        dir.sync_all()
            .context("Failed to sync checkpoint state directory")?;
        self.state = state;
        self.write_uncertain = false;
        Ok(())
    }
}

struct TempFile(Option<PathBuf>);

impl TempFile {
    fn create(dir: &Path) -> io::Result<(File, Self)> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let index = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!(".checkpoint-{}-{index}.tmp", std::process::id()));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.mode(0o600);
            match options.open(&path) {
                Ok(file) => {
                    let guard = Self(Some(path));
                    #[cfg(unix)]
                    file.set_permissions(fs::Permissions::from_mode(0o600))?;
                    return Ok((file, guard));
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn rename(&mut self, destination: &Path) -> io::Result<()> {
        fs::rename(self.0.as_ref().unwrap(), destination)?;
        self.0 = None;
        Ok(())
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_file(path);
        }
    }
}
