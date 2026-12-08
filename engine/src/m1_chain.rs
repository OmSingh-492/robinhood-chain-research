//! Fixed-size keeper records. The normal path writes one telemetry line and one
//! 96-byte record. Only start/reset/seal require durable writes.
use alloy_primitives::B256;
use k256::sha2::{Digest, Sha256};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

pub(crate) fn enabled() -> bool {
    std::env::var("M1_CURSOR").as_deref() == Ok("1")
}
pub(crate) fn strict<T>(r: io::Result<T>) -> T {
    r.unwrap_or_else(|e| {
        eprintln!("M1 canonical ledger failed: {e}");
        std::process::exit(70)
    })
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub(crate) struct Binding {
    pub version: u8,
    pub run: String,
    pub records: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_sha256: Option<B256>,
    pub device: u64,
    pub inode: u64,
    pub offset: u64,
}
type Anchor = (u64, B256);
pub(crate) struct Chain {
    dir: PathBuf,
    telemetry: PathBuf,
    stream: File,
    digest: Sha256,
    anchor: Anchor,
    binding: Binding,
}

fn record(tag: u8, old: Anchor, new: Anchor, offset: u64) -> [u8; 96] {
    let mut out = [0u8; 96];
    out[..4].copy_from_slice(b"MC01");
    out[4] = tag;
    out[8..16].copy_from_slice(&new.0.to_le_bytes());
    out[16..48].copy_from_slice(new.1.as_slice());
    out[48..80].copy_from_slice(old.1.as_slice());
    out[80..88].copy_from_slice(&old.0.to_le_bytes());
    out[88..].copy_from_slice(&offset.to_le_bytes());
    out
}
fn check(v: bool, err: &str) -> io::Result<()> {
    if v {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, err.to_owned()))
    }
}

impl Binding {
    pub(crate) fn verified(&self, state: &Path, h: Anchor) -> bool {
        (|| -> io::Result<()> {
            check(self.version == 1, "unknown cursor version")?;
            let telemetry = state
                .parent()
                .ok_or_else(|| io::Error::other("missing log directory"))?
                .join("logs/blocks.tsv");
            let m = fs::metadata(telemetry)?;
            check(
                (self.device, self.inode, self.offset) == (m.dev(), m.ino(), m.len()),
                "checkpoint telemetry changed",
            )?;
            let active_path = state.join("m1-chain/active.json");
            match fs::read(active_path) {
                Ok(bytes) => {
                    let active: serde_json::Value = serde_json::from_slice(&bytes)?;
                    check(
                        active["cursor"]["run"].as_str() == Some(self.run.as_str()),
                        "a different writer ran after the checkpoint",
                    )?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound && self.run == "legacy" => {}
                Err(e) => return Err(e),
            }
            if self.run == "legacy" {
                return check(self.records == 0, "invalid migration cursor");
            }
            check(
                !self.run.is_empty()
                    && self.run.bytes().all(|c| c.is_ascii_digit() || c == b'-')
                    && self.records >= 2,
                "invalid run",
            )?;
            let mut f = File::open(state.join("m1-chain").join(format!("{}.bin", self.run)))?;
            let p = self.records.checked_mul(96).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid cursor offset")
            })?;
            check(f.metadata()?.len() == p, "unsealed cursor")?;
            let mut sha = Sha256::new();
            let mut chunk = [0u8; 65536];
            loop {
                let n = f.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                sha.update(&chunk[..n]);
            }
            check(
                self.journal_sha256 == Some(B256::from(<[u8; 32]>::from(sha.finalize()))),
                "journal digest mismatch",
            )?;
            f.seek(SeekFrom::Start(p - 96))?;
            let mut buf = [0; 96];
            f.read_exact(&mut buf)?;
            check(
                buf == record(b'S', h, h, self.offset),
                "invalid checkpoint seal",
            )
        })()
        .is_ok()
    }
}

impl Chain {
    pub(crate) fn start(state: &Path, blocks: &File, new: Anchor, warm: bool) -> io::Result<Self> {
        let dir = state.join("m1-chain");
        fs::create_dir_all(&dir)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let run = format!("{}-{now}", std::process::id());
        let stream = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(format!("{run}.bin")))?;
        let meta = blocks.metadata()?;
        let binding = Binding {
            version: 1,
            run,
            records: 0,
            journal_sha256: None,
            device: meta.dev(),
            inode: meta.ino(),
            offset: meta.len(),
        };
        let telemetry = state
            .parent()
            .ok_or_else(|| io::Error::other("missing log directory"))?
            .join("logs/blocks.tsv");
        let mut c = Self {
            dir,
            telemetry,
            stream,
            anchor: new,
            digest: Sha256::new(),
            binding,
        };
        c.check_telemetry(blocks)?;
        c.append(if warm { b'W' } else { b'C' }, new, true)?;
        let manifest = serde_json::json!({"pid":std::process::id(),"height":new.0,"hash":new.1,"cursor":c.binding});
        crate::snap::publish_file(&c.dir.join("active.json"), &serde_json::to_vec(&manifest)?)?;
        File::open(state)?.sync_all()?;
        Ok(c)
    }
    fn append(&mut self, tag: u8, new: Anchor, sync: bool) -> io::Result<()> {
        let bytes = record(tag, self.anchor, new, self.binding.offset);
        self.stream.write_all(&bytes)?;
        self.digest.update(bytes);
        if sync {
            self.stream.sync_all()?;
        }
        self.binding.records += 1;
        self.anchor = new;
        Ok(())
    }
    pub(crate) fn commit(
        &mut self,
        blocks: &mut File,
        n: u64,
        parent: B256,
        hash: B256,
        line: &str,
    ) -> io::Result<()> {
        check(
            self.anchor.0.checked_add(1) == Some(n) && self.anchor.1 == parent,
            "invalid block link",
        )?;
        blocks.write_all(line.as_bytes())?;
        self.binding.offset = self
            .binding
            .offset
            .checked_add(line.len() as u64)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "telemetry offset overflow")
            })?;
        self.append(b'B', (n, hash), false)
    }
    fn check_telemetry(&self, blocks: &File) -> io::Result<()> {
        for m in [blocks.metadata()?, fs::metadata(&self.telemetry)?] {
            check(
                (m.dev(), m.ino(), m.len())
                    == (self.binding.device, self.binding.inode, self.binding.offset),
                "telemetry changed outside canonical writer",
            )?;
        }
        Ok(())
    }
    pub(crate) fn reset(&mut self, blocks: &File, new: Anchor) -> io::Result<()> {
        check(
            new.0 <= self.anchor.0 && new != self.anchor,
            "invalid canonical reset",
        )?;
        self.check_telemetry(blocks)?;
        blocks.sync_all()?;
        self.append(b'R', new, true)
    }
    pub(crate) fn seal(&mut self, blocks: &File, h: Anchor) -> io::Result<Binding> {
        check(h == self.anchor, "invalid checkpoint cursor")?;
        self.check_telemetry(blocks)?;
        blocks.sync_all()?;
        self.append(b'S', h, true)?;
        self.binding.journal_sha256 =
            Some(B256::from(<[u8; 32]>::from(self.digest.clone().finalize())));
        Ok(self.binding.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn root() -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("m1-cursor-{}-{nonce}", std::process::id()));
        fs::create_dir_all(path.join("state")).unwrap();
        fs::create_dir_all(path.join("logs")).unwrap();
        path
    }
    #[test]
    fn rejects_link_rotation_and_partial_writes() {
        let dir = root();
        let state = dir.join("state");
        let path = dir.join("logs/blocks.tsv");
        let mut f = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)
            .unwrap();
        let a = (10, B256::repeat_byte(1));
        let b = (11, B256::repeat_byte(2));
        let row = "11\t0\t0\t0\t0\t0\t0\t0\n";
        let mut c = Chain::start(&state, &f, a, true).unwrap();
        assert!(c.commit(&mut f, 12, a.1, b.1, row).is_err());
        assert!(c.commit(&mut f, 11, b.1, b.1, row).is_err());
        assert!(
            c.commit(&mut File::open(&path).unwrap(), 11, a.1, b.1, row)
                .is_err()
        );
        assert_eq!(f.metadata().unwrap().len(), 0);
        assert_eq!(c.binding.records, 1);
        c.commit(&mut f, b.0, a.1, b.1, row).unwrap();
        fs::rename(&path, dir.join("logs/rotated")).unwrap();
        File::create(&path).unwrap();
        assert!(c.seal(&f, b).is_err());
        assert!(c.reset(&f, a).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn rejects_unpublished_commit_and_damaged_seal() {
        let dir = root();
        let state = dir.join("state");
        let path = dir.join("logs/blocks.tsv");
        let mut f = OpenOptions::new()
            .create_new(true)
            .append(true)
            .open(&path)
            .unwrap();
        let a = (10, B256::repeat_byte(1));
        let b = (11, B256::repeat_byte(2));
        let mut c = Chain::start(&state, &f, a, true).unwrap();
        let stream = state
            .join("m1-chain")
            .join(format!("{}.bin", c.binding.run));
        c.stream = File::open(&stream).unwrap();
        assert!(
            c.commit(&mut f, b.0, a.1, b.1, "11\t0\t0\t0\t0\t0\t0\t0\n")
                .is_err()
        );
        assert_eq!(c.anchor, a);
        assert_eq!(fs::metadata(stream).unwrap().len(), 96);
        let mut fresh = Chain::start(&state, &f, b, false).unwrap();
        let binding = fresh.seal(&f, b).unwrap();
        assert!(binding.verified(&state, b));
        assert!(!binding.verified(&state, a));
        fresh.stream.write_all(&[1]).unwrap();
        assert!(!binding.verified(&state, b));
        fs::remove_dir_all(dir).unwrap();
    }
}
