//! Binary snapshots of the engine's state (graph, search), so a restart resumes where the last run stopped.
use crate::graph::{FAMS, Fam, Pool};
use crate::quote::Info;
use alloy_primitives::{Address, B256};
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash};

pub trait Bin: Sized {
    fn put(&self, w: &mut Vec<u8>);
    fn get(r: &mut &[u8]) -> Option<Self>;
}

fn take<'a>(r: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (a, b) = (r.len() >= n).then(|| r.split_at(n))?;
    *r = b;
    Some(a)
}

macro_rules! num {
    ($($t:ty),*) => {$(impl Bin for $t {
        fn put(&self, w: &mut Vec<u8>) { w.extend_from_slice(&self.to_le_bytes()) }
        fn get(r: &mut &[u8]) -> Option<Self> { Some(<$t>::from_le_bytes(take(r, size_of::<$t>())?.try_into().ok()?)) }
    })*};
}
num!(u8, u32, u64, i64, f64, f32);

impl Bin for bool {
    fn put(&self, w: &mut Vec<u8>) {
        (*self as u8).put(w)
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        Some(u8::get(r)? != 0)
    }
}

impl Bin for Address {
    fn put(&self, w: &mut Vec<u8>) {
        w.extend_from_slice(self.as_slice())
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        Some(Address::from_slice(take(r, 20)?))
    }
}

impl Bin for B256 {
    fn put(&self, w: &mut Vec<u8>) {
        w.extend_from_slice(self.as_slice())
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        Some(B256::from_slice(take(r, 32)?))
    }
}

impl<A: Bin, B: Bin> Bin for (A, B) {
    fn put(&self, w: &mut Vec<u8>) {
        self.0.put(w);
        self.1.put(w);
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        Some((A::get(r)?, B::get(r)?))
    }
}

impl<T: Bin> Bin for Option<T> {
    fn put(&self, w: &mut Vec<u8>) {
        self.is_some().put(w);
        if let Some(x) = self {
            x.put(w);
        }
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        Some(if bool::get(r)? { Some(T::get(r)?) } else { None })
    }
}

fn len(r: &mut &[u8]) -> Option<usize> {
    // never more items than bytes left: a corrupt length fails instead of allocating
    usize::try_from(u64::get(r)?).ok().filter(|&n| n <= r.len())
}

// A count from disk can reserve at most the remaining input in element storage.
fn initial_capacity<T>(count: usize, remaining: usize) -> usize {
    count.min(remaining / size_of::<T>().max(1))
}

impl<T: Bin> Bin for Vec<T> {
    fn put(&self, w: &mut Vec<u8>) {
        (self.len() as u64).put(w);
        self.iter().for_each(|x| x.put(w));
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        let count = len(r)?;
        let mut values = Vec::new();
        values.try_reserve_exact(initial_capacity::<T>(count, r.len())).ok()?;
        for _ in 0..count { values.push(T::get(r)?); }
        Some(values)
    }
}

impl<K: Bin + Eq + Hash, V: Bin, S: BuildHasher + Default> Bin for HashMap<K, V, S> {
    fn put(&self, w: &mut Vec<u8>) {
        (self.len() as u64).put(w);
        for (k, v) in self {
            k.put(w);
            v.put(w);
        }
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        let count = len(r)?;
        let mut values = Self::default();
        values.try_reserve(initial_capacity::<(K,V)>(count, r.len())).ok()?;
        for _ in 0..count { values.insert(K::get(r)?, V::get(r)?); }
        Some(values)
    }
}

impl<K: Bin + Eq + Hash, S: BuildHasher + Default> Bin for HashSet<K, S> {
    fn put(&self, w: &mut Vec<u8>) {
        (self.len() as u64).put(w);
        self.iter().for_each(|k| k.put(w));
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        let count = len(r)?;
        let mut values = Self::default();
        values.try_reserve(initial_capacity::<K>(count, r.len())).ok()?;
        for _ in 0..count { values.insert(K::get(r)?); }
        Some(values)
    }
}

impl Bin for Fam {
    fn put(&self, w: &mut Vec<u8>) {
        (*self as u8).put(w)
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        FAMS.get(u8::get(r)? as usize).copied()
    }
}

impl Bin for Pool {
    fn put(&self, w: &mut Vec<u8>) {
        self.fam.put(w);
        self.addr.put(w);
        self.hub.put(w);
        self.id.put(w);
        self.tokens.put(w);
        self.args.put(w);
        self.born.put(w);
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        let ((fam, addr), (hub, id), (tokens, args), born) = (Bin::get(r)?, Bin::get(r)?, Bin::get(r)?, Bin::get(r)?);
        Some(Pool { fam, addr, hub, id, tokens, args, born })
    }
}

impl Bin for Info {
    fn put(&self, w: &mut Vec<u8>) {
        (self.shape, self.fee).put(w);
        (self.aux, self.lay).put(w);
        (self.ok, (self.native, self.port)).put(w);
    }
    fn get(r: &mut &[u8]) -> Option<Self> {
        let ((shape, fee), (aux, lay), (ok, (native, port))) = (Bin::get(r)?, Bin::get(r)?, Bin::get(r)?);
        Some(Info { shape, fee, aux, ok, native, port, lay })
    }
}

/// Writes `magic` and the encoded state atomically (a temporary file renamed over the old one).
pub fn save(path: &str, magic: &[u8; 8], put: impl FnOnce(&mut Vec<u8>)) -> std::io::Result<()> {
    let mut w = magic.to_vec();
    put(&mut w);
    std::fs::write(format!("{path}.tmp"), &w)?;
    std::fs::rename(format!("{path}.tmp"), path)
}

/// The state saved under `magic` at `path`, decoded by `get`; None when absent, of another format, or truncated.
pub fn load<T>(path: &str, magic: &[u8; 8], get: impl FnOnce(&mut &[u8]) -> Option<T>) -> Option<T> {
    let b = std::fs::read(path).ok()?;
    let mut r = b.strip_prefix(magic.as_slice())?;
    get(&mut r).filter(|_| r.is_empty())
}

// Content-addressed identities keep either the old or new checkpoint usable if
// the writer stops between publishing its anchor and replacing graph.bin.
#[derive(serde::Deserialize, serde::Serialize)]
struct GraphAnchor {
    height: u64,
    block_hash: B256,
    graph_sha256: B256,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cursor: Option<crate::m1_chain::Binding>,
}

fn graph_digest(bytes: &[u8]) -> B256 {
    use k256::sha2::{Digest, Sha256};
    B256::from(<[u8; 32]>::from(Sha256::digest(bytes)))
}

fn anchor_path(path: &str, digest: B256) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{path}.anchors")).join(format!("{}.json", alloy_primitives::hex::encode(digest)))
}

fn anchor_for(path: &str, bytes: &[u8]) -> Option<(u64, B256)> {
    let digest = graph_digest(bytes);
    let contents = std::fs::read(anchor_path(path, digest)).ok()?;
    let anchor: GraphAnchor = serde_json::from_slice(&contents).ok()?;
    if crate::m1_chain::enabled() && !anchor.cursor.as_ref().is_some_and(|c| c.verified(
        std::path::Path::new(path).parent().unwrap_or(std::path::Path::new(".")),(anchor.height,anchor.block_hash))) {return None}
    (anchor.graph_sha256 == digest).then_some((anchor.height, anchor.block_hash))
}

pub(crate) fn publish_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let directory = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)?;
    std::fs::File::open(directory)?.sync_all()
}

pub fn save_graph(path: &str, identity: Option<(u64, B256)>, put: impl FnOnce(&mut Vec<u8>)) -> std::io::Result<()> {
    save_graph_bound(path,identity,None,put)
}

pub(crate) fn save_graph_bound(path:&str,identity:Option<(u64,B256)>,cursor:Option<crate::m1_chain::Binding>,put:impl FnOnce(&mut Vec<u8>))->std::io::Result<()> {
    let mut bytes = b"V2GRAPH2".to_vec();
    put(&mut bytes);
    if let Some((height, block_hash)) = identity {
        let digest = graph_digest(&bytes);
        let sidecar = anchor_path(path, digest);
        let directory = sidecar.parent().unwrap();
        std::fs::create_dir_all(directory)?;
        let anchor = GraphAnchor { height, block_hash, graph_sha256: digest, cursor };
        publish_file(&sidecar, &serde_json::to_vec(&anchor)?)?;
    }
    publish_file(std::path::Path::new(path), &bytes)
}

pub fn load_graph<T>(path: &str, get: impl FnOnce(&mut &[u8]) -> Option<T>) -> Option<(T, Option<(u64, B256)>)> {
    let bytes = std::fs::read(path).ok()?;
    let mut r = bytes.strip_prefix(b"V2GRAPH2")?;
    let graph = get(&mut r)?;
    r.is_empty().then(|| (graph, anchor_for(path, &bytes)))
}

#[cfg(test)]
mod checkpoint_tests {
    use super::*;
    use crate::graph::Graph;
    use std::fs;

    #[test]
    fn graph_checkpoint_resume_requires_matching_canonical_hash() {
        let canonical = B256::repeat_byte(0x42);
        let mut g = Graph::default();
        g.block = 9;
        g.at.push(9);
        g.slots.insert((Address::ZERO, B256::ZERO), (canonical, 0));
        assert!(crate::resume_checkpoint(&mut g, Some(canonical), 10, |n| {
            assert_eq!(n, 9);
            canonical
        }));
        assert_eq!(g.slots.len(), 1);
        assert!(!crate::resume_checkpoint(&mut g, Some(B256::ZERO), 10, |_| canonical));
        assert_eq!(g.block, 10);
        assert!(g.slots.is_empty());
        assert_eq!(g.at, vec![0]);
        assert!(!crate::resume_checkpoint(&mut g, None, 11, |_| unreachable!()));
        assert_eq!(g.block, 11);
    }

    #[test]
    fn graph_checkpoint_identity_survives_rename_and_rejects_unbound_data() {
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("graph-anchor-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let live = dir.join("graph.bin");
        let path = live.to_str().unwrap();
        let mut graph = Graph::default();
        graph.block = 123;
        let first = B256::repeat_byte(0x41);
        let second = B256::repeat_byte(0x42);

        // Legacy readers can ingest exactly the same bytes, including the last-eight height.
        graph.save(path).unwrap();
        let old = fs::read(&live).unwrap();
        assert_eq!(&old[..8], b"V2GRAPH2");
        assert_eq!(&old[old.len()-8..], &123u64.to_le_bytes());
        assert_eq!(Graph::load(path).unwrap().block, 123);
        assert_eq!(Graph::load_checkpoint(path).unwrap().1, None);
        graph.save_checkpoint(path, Some(first)).unwrap();
        assert_eq!(old, fs::read(&live).unwrap());
        assert_eq!(Graph::load_checkpoint(path).unwrap().1, Some(first));

        // Replace a different snapshot at the same height. Its digest has no attestation.
        graph.tokens.insert(Address::repeat_byte(3));
        graph.save(path).unwrap();
        assert_eq!(Graph::load_checkpoint(path).unwrap().1, None);
        let changed = fs::read(&live).unwrap();
        graph.save_checkpoint(path, Some(second)).unwrap();
        let changed_ref = anchor_path(path, graph_digest(&changed));
        let complete = fs::read(&changed_ref).unwrap();
        assert_eq!(Graph::load_checkpoint(path).unwrap().1, Some(second));

        // Both versions survive a crash between publishing the new anchor and graph rename.
        fs::write(&live, &old).unwrap();
        assert_eq!(Graph::load_checkpoint(path).unwrap().1, Some(first));
        fs::write(&live, &changed).unwrap();
        let stale = fs::read(anchor_path(path, graph_digest(&old))).unwrap();
        fs::write(&changed_ref, stale).unwrap();
        assert_eq!(Graph::load_checkpoint(path).unwrap().1, None);
        fs::write(&changed_ref, b"{").unwrap();
        assert_eq!(Graph::load_checkpoint(path).unwrap().1, None);
        let mut wrong_height: GraphAnchor = serde_json::from_slice(&complete).unwrap();
        wrong_height.height += 1;
        fs::write(&changed_ref, serde_json::to_vec(&wrong_height).unwrap()).unwrap();
        assert_eq!(Graph::load_checkpoint(path).unwrap().1, None);

        // An external assessor may copy an independently verified matching anchor.
        fs::write(&changed_ref, complete).unwrap();
        assert_eq!(Graph::load_checkpoint(path).unwrap().1, Some(second));
        fs::remove_dir_all(dir).unwrap();
    }
}
