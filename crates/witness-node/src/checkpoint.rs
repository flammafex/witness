use anyhow::{Context, Result};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use witness_core::CheckpointState;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

pub(crate) struct CheckpointStore {
    path: PathBuf,
    state: CheckpointState,
    write_uncertain: bool,
}

impl CheckpointStore {
    pub(crate) fn load(path: PathBuf, network_id: &str) -> Result<Self> {
        let state: CheckpointState = match fs::symlink_metadata(&path) {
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
            Err(e) if e.kind() == ErrorKind::NotFound => CheckpointState {
                network_id: network_id.to_owned(),
                tree_size: 0,
                root_hash: [0; 32],
            },
            Err(e) => return Err(e).context("Failed to inspect checkpoint state file"),
        };
        anyhow::ensure!(
            state.network_id == network_id,
            "Checkpoint state network does not match configured network"
        );
        anyhow::ensure!(
            state.tree_size != 0 || state.root_hash == [0; 32],
            "Empty checkpoint state must have a zero root"
        );
        Ok(Self {
            path,
            state,
            write_uncertain: false,
        })
    }

    pub(crate) fn state(&self) -> Option<&CheckpointState> {
        (!self.write_uncertain).then_some(&self.state)
    }

    pub(crate) fn commit(&mut self, state: CheckpointState) -> Result<()> {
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
