//! A local transport simulator. Only ever writes under a lab it initialized.
//! Payloads are immutable, the index is atomically replaced, and replay after
//! a crash must prove that a published revision matches before acknowledging it.
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

const MAGIC: &str = "rovefs local simulation v1\n";
const MAX_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    revision: u64,
    confirmed: Option<String>,
    pending: Option<String>,
}

type Index = BTreeMap<String, Item>;

#[derive(Serialize, Debug)]
pub struct Report {
    pub lab: PathBuf,
    pub queued: Vec<String>,
    pub conflicts: Vec<String>,
    pub verified: Vec<String>,
}

pub struct Lab {
    root: PathBuf,
    items: Index,
    _lock: File,
}

fn dir_sync(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

fn plain(path: &Path) -> Result<File> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1,
        "expected a regular lab file"
    );
    Ok(File::open(path)?)
}

fn key(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 100
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)),
        "use a short lowercase file name without directory components"
    );
    Ok(())
}

fn digest(reader: &mut impl Read) -> Result<String> {
    let mut h = Sha256::new();
    let mut buf = [0; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}

fn checksum(path: &Path) -> Result<Option<String>> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(meta) => {
            ensure!(meta.len() <= MAX_BYTES, "oversized lab file");
            Ok(Some(digest(&mut plain(path)?)?))
        }
    }
}

fn commit_file(mut temp: NamedTempFile, target: &Path) -> Result<()> {
    temp.flush()?;
    temp.as_file().sync_all()?;
    if let Err(e) = temp.persist_noclobber(target) {
        if e.error.kind() != io::ErrorKind::AlreadyExists {
            return Err(e.error.into());
        }
    }
    dir_sync(target.parent().context("missing directory")?)
}

impl Lab {
    pub fn init(root: &Path) -> Result<Self> {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root)
            .context("choose a new, unused lab directory")?;
        for name in ["objects", "remote"] {
            fs::DirBuilder::new().mode(0o700).create(root.join(name))?;
        }
        fs::write(root.join("index.json"), b"{}")?;
        fs::write(root.join(".rovefs-lab"), MAGIC)?;
        dir_sync(root)?;
        Self::open(root)
    }

    pub fn open(root: &Path) -> Result<Self> {
        for p in [root.to_owned(), root.join("objects")] {
            let meta = p.symlink_metadata()?;
            ensure!(
                meta.is_dir() && meta.mode() & 0o077 == 0,
                "expected a private lab directory"
            );
        }
        let mut lock = plain(&root.join(".rovefs-lab"))?;
        lock.try_lock().context("lab busy, retry shortly")?;
        let mut magic = String::new();
        (&mut lock).take(64).read_to_string(&mut magic)?;
        ensure!(magic == MAGIC, "invalid lab format");
        let f = plain(&root.join("index.json"))?;
        ensure!(
            f.metadata()?.len() <= 4 * 1024 * 1024,
            "oversized lab index"
        );
        let items: Index = serde_json::from_reader(io::BufReader::new(f))?;
        for (name, item) in &items {
            key(name)?;
            ensure!(
                item.pending.is_some() || item.confirmed.is_some(),
                "empty record"
            );
            ensure!(
                (item.revision > 0) == item.confirmed.is_some(),
                "invalid revision"
            );
            for id in item.pending.iter().chain(item.confirmed.iter()) {
                ensure!(
                    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                    "invalid object identifier"
                );
            }
        }
        Ok(Self {
            root: root.to_owned(),
            items,
            _lock: lock,
        })
    }

    fn save(&self) -> Result<()> {
        let mut tmp = NamedTempFile::new_in(&self.root)?;
        serde_json::to_writer(&mut tmp, &self.items)?;
        ensure!(
            tmp.as_file().metadata()?.len() <= 4 * 1024 * 1024,
            "lab index full"
        );
        tmp.as_file().sync_all()?;
        tmp.persist(self.root.join("index.json"))?;
        dir_sync(&self.root)
    }

    /// Stage a local save without contacting any storage provider.
    pub fn put(&mut self, name: &str, input: impl Read) -> Result<()> {
        key(name)?;
        let dir = self.root.join("objects");
        let mut tmp = NamedTempFile::new_in(&dir)?;
        let n = io::copy(&mut input.take(MAX_BYTES + 1), &mut tmp)?;
        ensure!(n <= MAX_BYTES, "lab payloads are limited to 32 MiB");
        tmp.flush()?;
        let id = digest(&mut tmp.reopen()?)?;
        let destination = dir.join(&id);
        commit_file(tmp, &destination)?;
        ensure!(
            checksum(&destination)?.as_ref() == Some(&id),
            "staged bytes differ"
        );
        self.items.entry(name.into()).or_default().pending = Some(id);
        self.save()
    }

    /// A local acknowledgment must work even when the remote is unavailable.
    pub fn pending(&self) -> Report {
        Report {
            lab: self.root.clone(),
            queued: self
                .items
                .iter()
                .filter(|(_, v)| v.pending.is_some())
                .map(|(k, _)| k.clone())
                .collect(),
            conflicts: Vec::new(),
            verified: Vec::new(),
        }
    }

    /// Verify the baseline before writing. A stale or missing baseline leaves
    /// local edits queued. No worker ever replaces an existing remote revision.
    pub fn inspect(&mut self, publish: bool) -> Result<Report> {
        let mut report = Report {
            lab: self.root.clone(),
            queued: vec![],
            conflicts: vec![],
            verified: vec![],
        };
        let dir = self.root.join("remote");
        let meta = dir
            .symlink_metadata()
            .context("simulated remote unavailable")?;
        ensure!(
            meta.is_dir() && meta.mode() & 0o077 == 0,
            "expected a private remote directory"
        );
        let mut changed = false;
        for (name, item) in &mut self.items {
            let version = |rev| dir.join(format!("{name}.v{rev}"));
            let next = item.revision.checked_add(1).context("revision overflow")?;
            if item.revision > 0 && checksum(&version(item.revision))? != item.confirmed {
                report.conflicts.push(name.clone());
                continue;
            }
            let target = version(next);
            let existing = checksum(&target)?;
            if existing.is_some() && existing != item.pending {
                report.conflicts.push(name.clone());
                continue;
            }
            if let Some(id) = &item.pending {
                let src = self.root.join("objects").join(id);
                if checksum(&src)?.as_ref() != Some(id) {
                    bail!("local payload failed verification: {name}");
                }
                if !publish {
                    report.queued.push(name.clone());
                    continue;
                }
                if existing.is_none() {
                    let mut tmp = NamedTempFile::new_in(&dir)?;
                    io::copy(&mut plain(&src)?, &mut tmp)?;
                    commit_file(tmp, &target)?;
                }
                if checksum(&target)?.as_ref() != Some(id) {
                    report.conflicts.push(name.clone());
                    continue;
                }
                item.confirmed = item.pending.take();
                item.revision = next;
                changed = true;
            }
            if item.confirmed.is_some() {
                report.verified.push(name.clone());
            }
        }
        if changed {
            self.save()?;
        }
        Ok(report)
    }
}
