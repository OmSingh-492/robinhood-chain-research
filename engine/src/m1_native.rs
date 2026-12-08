//! Hash-pinned sparse trace used when the follower could not publish a journal.
use super::{BAL, Graph, Rpc, Slot, TraceTimes, system};
use crate::m1_delta::{BalanceWrite, StorageWrite, nullable_vec};
use alloy_primitives::{Address, B256};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::sync::Arc;

#[derive(Default, Debug)]
pub(crate) struct BlockWrites {
    pub per_tx: Vec<Vec<Slot>>,
    pub(crate) verify_canonical: bool,
    pub(crate) source_hash: Option<B256>,
    // Transaction position, account, account no longer exists.
    resets: Vec<(usize, Address, bool)>,
}

impl From<Vec<Vec<Slot>>> for BlockWrites {
    fn from(per_tx: Vec<Vec<Slot>>) -> Self {
        Self { per_tx, ..Self::default() }
    }
}

#[derive(Deserialize)]
struct Envelope {
    error: Option<Value>,
    result: Option<Vec<Trace>>,
}

#[derive(Deserialize)]
struct Trace {
    #[serde(rename = "txHash")]
    hash: B256,
    error: Option<String>,
    result: Option<Delta>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Delta {
    #[serde(deserialize_with = "nullable_vec")]
    slots: Vec<StorageWrite>,
    #[serde(deserialize_with = "nullable_vec")]
    balances: Vec<BalanceWrite>,
    #[serde(deserialize_with = "nullable_vec")]
    removed: Vec<Address>,
    #[serde(deserialize_with = "nullable_vec")]
    reset_storage: Vec<Address>,
}

impl Envelope {
    fn validate(self, header: &Value) -> Result<BlockWrites, String> {
        if let Some(e) = self.error { return Err(e.to_string()); }
        let txs = self.result.ok_or("missing native traces")?;
        let expected = header["transactions"].as_array().ok_or("missing transaction hashes")?;
        if txs.len() != expected.len() { return Err("native trace count mismatch".into()); }
        let mut out = BlockWrites { per_tx: Vec::with_capacity(txs.len()), verify_canonical: true, ..BlockWrites::default() };
        for (i, (tx, hash)) in txs.into_iter().zip(expected).enumerate() {
            if hash.as_str().and_then(|h| h.parse::<B256>().ok()) != Some(tx.hash) {
                return Err("native trace identity mismatch".into());
            }
            if let Some(e) = tx.error { return Err(e); }
            let d = tx.result.ok_or("missing native trace result")?;
            // The Go tracer sorts each list and emits at most one final value per key.
            if d.slots.windows(2).any(|p| (p[0].account, p[0].key) >= (p[1].account, p[1].key))
                || d.balances.windows(2).any(|p| p[0].account >= p[1].account)
                || d.removed.windows(2).any(|p| p[0] >= p[1])
                || d.reset_storage.windows(2).any(|p| p[0] >= p[1]) {
                return Err("noncanonical native trace order".into());
            }
            let mut words = Vec::with_capacity(d.slots.len() + d.balances.len() + d.removed.len());
            for s in d.slots {
                if d.removed.binary_search(&s.account).is_ok() { return Err("storage on removed account".into()); }
                if !system(&s.account) {
                    if s.key == BAL { return Err("storage key collides with graph balance key".into()); }
                    words.push((s.account, s.key, s.value));
                }
            }
            let mut removed = d.removed.iter().copied().peekable();
            for b in d.balances {
                while removed.peek().is_some_and(|a| *a < b.account) {
                    let a = removed.next().unwrap();
                    if !system(&a) { words.push((a, BAL, B256::ZERO)); }
                }
                if removed.peek() == Some(&b.account) {
                    if !b.value.is_zero() { return Err("nonzero balance on removed account".into()); }
                    removed.next();
                }
                if !system(&b.account) { words.push((b.account, BAL, b.value)); }
            }
            words.extend(removed.filter(|a| !system(a)).map(|a| (a, BAL, B256::ZERO)));
            for a in d.reset_storage {
                if d.removed.binary_search(&a).is_ok() { return Err("conflicting account reset".into()); }
                if !system(&a) { out.resets.push((i, a, false)); }
            }
            out.resets.extend(d.removed.into_iter().filter(|a| !system(a)).map(|a| (i, a, true)));
            out.per_tx.push(words);
        }
        Ok(out)
    }
}

pub(super) fn trace(rpc: &Rpc, hash: B256, header: &Value) -> (Result<BlockWrites,String>, TraceTimes) {
    let mut t = TraceTimes { request: crate::ms(), mode: crate::M1_BUFFER.load(std::sync::atomic::Ordering::Relaxed), ..Default::default() };
    let result = (|| {
        let mut request = rpc.agent.post(&rpc.url);
        if t.mode == 2 { request = request.set("Accept-Encoding", "identity"); }
        let r = rpc.request(request, "debug_traceBlockByHash", json!([hash, {"tracer":"m1WritesTracer"}]))?;
        t.headers = crate::ms();
        let e: Envelope = if t.mode == 0 {
            r.into_json().map_err(|e| e.to_string())?
        } else {
            let mut bytes = Vec::new();
            r.into_reader().read_to_end(&mut bytes).map_err(|e| e.to_string())?;
            t.body = crate::ms();
            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?
        };
        e.validate(header)
    })();
    t.parsed = crate::ms();
    (result, t)
}

impl BlockWrites {
    pub(crate) fn pinned(mut self, hash: B256) -> Self {
        self.source_hash = Some(hash);
        self
    }

    /// (transaction, account, removed): the accounts the block created, cleared or removed (their code may have moved)
    pub(crate) fn resets(&self) -> &[(usize, Address, bool)] {
        &self.resets
    }

    pub(crate) fn for_primary(self, graph: &mut Graph, n: u64) -> (Vec<Vec<Slot>>, Option<Arc<Self>>) {
        if self.resets.is_empty() { return (self.per_tx, None); }
        let rows = self.for_replica(graph, n);
        (rows, Some(Arc::new(self)))
    }

    /// Each replica keeps its own watched words. Clear them at the deleting transaction,
    /// including writes in earlier transactions, then overlay the final post-rebirth values.
    pub(crate) fn for_replica(&self, graph: &mut Graph, n: u64) -> Vec<Vec<Slot>> {
        let mut keys: super::FxMap<Address, Vec<B256>> = Default::default();
        for &(_, a, removed) in &self.resets {
            keys.entry(a).or_default();
            let mark = graph.account_resets.entry(a).or_default();
            mark.0 = n;
            if removed { mark.1 = n; }
        }
        let retained = graph.slots.keys().chain(graph.dep.keys()).chain(graph.more.keys());
        if keys.len() == 1 {
            let (&a, known) = keys.iter_mut().next().unwrap();
            known.extend(retained.filter(|(owner, k)| *owner == a && *k != BAL).map(|x| x.1));
        } else {
            for &(a, k) in retained {
                if k != BAL && let Some(known) = keys.get_mut(&a) { known.push(k); }
            }
        }
        for (a, known) in &mut keys {
            let generation = graph.cgen.entry(*a).or_default();
            *generation = generation.wrapping_add(1);
            known.extend(graph.recent_at.get(a).into_iter().flatten().map(|x| x.1).filter(|k| *k != BAL));
        }
        let mut resets = self.resets.iter().peekable();
        let mut rows = Vec::with_capacity(self.per_tx.len());
        for (i, words) in self.per_tx.iter().enumerate() {
            let mut cleared = vec![];
            if resets.peek().is_some_and(|r| r.0 == i) {
                let assigned: HashSet<_> = words.iter().map(|w| (w.0,w.1)).collect();
                while resets.peek().is_some_and(|r| r.0 == i) {
                    let &(_, a, _) = resets.next().unwrap();
                    let known = keys.get_mut(&a).unwrap();
                    known.sort_unstable();
                    known.dedup();
                    cleared.extend(known.iter().copied().filter(|&k| !assigned.contains(&(a,k))).map(|k| (a,k,B256::ZERO)));
                }

            }
            for &(a,k,_) in words {
                if k != BAL && let Some(known) = keys.get_mut(&a) { known.push(k); }
            }
            if cleared.is_empty() {
                cleared.extend_from_slice(words);
            } else {
                let i = words.iter().position(|w| w.1 == BAL).unwrap_or(words.len());
                cleared.extend_from_slice(&words[..i]);
                if !cleared.is_sorted_by_key(|w| (w.0,w.1)) { cleared.sort_unstable_by_key(|w| (w.0, w.1)); }
                cleared.extend_from_slice(&words[i..]);
            }
            rows.push(cleared);
        }
        rows
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{Fam, NONE, Pool};
    use crate::{Ev, localize_resets};

    fn word(n: u8) -> B256 { B256::repeat_byte(n) }
    fn account(n: u8) -> Address { Address::repeat_byte(n) }
    fn pool(a: Address) -> Pool {
        Pool { fam: Fam::V3, addr: a, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 }
    }
    fn delta() -> Value { json!({"Slots":null,"Balances":null,"Removed":null,"ResetStorage":null}) }
    fn slot(a: Address, k: u8, v: u8) -> Value { json!({"Account":a,"Key":word(k),"Value":word(v)}) }
    fn bal(a: Address, v: u8) -> Value { json!({"Account":a,"Value":word(v)}) }
    fn fixture(ds: Vec<Value>) -> (Value, Value) {
        let hashes: Vec<_> = (1..=ds.len()).map(|i| word(i as u8)).collect();
        let results: Vec<_> = hashes.iter().zip(ds).map(|(h,d)| json!({"txHash":h,"result":d})).collect();
        (json!({"transactions":hashes}), json!({"jsonrpc":"2.0","id":1,"result":results}))
    }
    fn decode(header: &Value, res: Value) -> Result<BlockWrites,String> {
        serde_json::from_value::<Envelope>(res).map_err(|e| e.to_string())?.validate(header)
    }

    #[test]
    fn native_rejects_incomplete_or_noncanonical() {
        let a = account(1);
        let (h,r) = fixture(vec![delta(),delta()]);
        assert_eq!(decode(&h,r.clone()).unwrap().per_tx,vec![vec![],vec![]]);
        for m in 0..12 {
            let mut v = r.clone();
            match m {
                0 => v["result"].as_array_mut().unwrap().reverse(),
                1 => { v["result"].as_array_mut().unwrap().pop(); }
                2 => v["result"][0]["error"] = json!("tracing failed"),
                3 => v["result"][0]["txHash"] = json!("0xaa"),
                4 => { v["result"][0]["result"].as_object_mut().unwrap().remove("Slots"); }
                5 => v["result"][0]["result"]["Balances"] = json!([bal(a,0),bal(a,1)]),
                6 => v["result"][0]["result"]["Slots"] = json!([slot(a,2,1),slot(a,1,2)]),
                7 => v["result"][0]["result"]["Slots"] = json!([slot(a,2,1),slot(a,2,1)]),
                8 => { v["result"][0]["result"]["Removed"] = json!([a]); v["result"][0]["result"]["Balances"] = json!([bal(a,1)]); }
                9 => { v["result"][0]["result"]["Removed"] = json!([a]); v["result"][0]["result"]["ResetStorage"] = json!([a]); }
                10 => { v["result"][0]["result"]["Removed"] = json!([a]); v["result"][0]["result"]["Slots"] = json!([slot(a,2,1)]); }
                _ => v["result"][0]["result"]["ResetStorage"] = json!([a,a]),
            }
            assert!(decode(&h,v).is_err(),"case {m}");
        }
    }

    #[test]
    fn native_deletion_rebirth_replica_and_stale_worker() {
        let (a,b) = (account(1),account(2));
        let mut tx0 = delta();
        tx0["Slots"] = json!([slot(a,3,5)]);
        let mut tx1 = delta();
        tx1["Removed"] = json!([a]);
        tx1["Balances"] = json!([bal(a,0),bal(b,6)]);
        let mut tx2 = delta();
        tx2["Slots"] = json!([slot(a,3,7)]);
        tx2["Balances"] = json!([bal(a,8)]);
        let (h,r) = fixture(vec![tx0,tx1,tx2]);
        let source = decode(&h, r).unwrap();
        let mut g = Graph::default();
        let p = g.add(pool(a));
        g.settle(0, a, word(1), word(1));
        g.settle(0, a, BAL, word(3));
        let mut replica = g.clone();
        assert!(!replica.watch(p,0,&[(a,word(2),word(4))]));
        let (rows, raw) = source.for_primary(&mut g, 1);
        assert_eq!(rows[1], [(a,word(1),word(0)),(a,word(3),word(0)),(a,BAL,word(0)),(b,BAL,word(6))]);
        let words = Arc::new(rows.concat());
        let mut ev = Ev::Block(1,words.clone(),vec![],0,vec![],Default::default(),0.,0,vec![],None,raw,None,None);
        assert!(localize_resets(&mut ev,&mut replica));
        assert!(!localize_resets(&mut ev,&mut replica));
        g.apply(1,&words);
        crate::replay(&mut replica, ev);
        assert_eq!(replica.slots[&(a,word(2))].0,word(0));
        for m in [&mut g,&mut replica] {
            m.settle(0,a,word(3),word(42));
            m.settle(0,a,word(4),word(42));
            assert_eq!(m.slots[&(a,word(3))].0,word(7));
            assert_eq!(m.slots[&(a,word(4))].0,word(0));
            assert_eq!(m.slots[&(a,BAL)].0,word(8));
            assert!(m.stale(&[(a,word(5),word(6))],0));
            let reads = [(a,word(6),word(6))];
            assert!(m.retry_reset_load(0,&reads,&[],&pool(a)));
            m.merge(p,0,&reads,&mut vec![],&mut vec![]);
            assert!(!m.slots.contains_key(&(a,word(6))));
            m.merge(p,1,&[(a,word(6),word(0))],&mut vec![],&mut vec![]);
            assert_eq!(m.slots[&(a,word(6))].0,word(0));
        }
        assert!(replica.dep[&(a,word(2))].contains(&p));
    }

    #[test]
    fn native_reset_storage_preserves_balance_and_checkpoint_read_floor() {
        let a = account(3);
        let mut t = delta();
        t["ResetStorage"] = json!([a]);
        t["Slots"] = json!([slot(a,2,4)]);
        let (h,r) = fixture(vec![t]);
        let mut g = Graph::default();
        g.settle(3,a,word(2),word(2));
        g.settle(3,a,word(3),word(3));
        let (rows,_) = decode(&h,r).unwrap().for_primary(&mut g,4);
        assert_eq!(rows[0],[(a,word(2),word(4)),(a,word(3),word(0))]);
        g.apply(4,&rows.concat());
        let path = std::env::temp_dir().join(format!("m1-native-reset-{}.bin",std::process::id()));
        let path = path.to_str().unwrap();
        g.settle(3,a,BAL,word(8));
        assert_eq!(g.slots[&(a,BAL)],(word(8),NONE));
        g.save(path).unwrap();
        let before = std::fs::read(path).unwrap();
        assert_eq!(&before[before.len()-8..], &4u64.to_le_bytes());
        let mut without_marks = g.clone();
        without_marks.account_resets.clear();
        without_marks.save(path).unwrap();
        assert_eq!(before,std::fs::read(path).unwrap());
        let mut saved = Graph::load(path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(crate::resume_checkpoint(&mut saved,Some(word(4)),4,|_| word(4)));
        saved.settle(3,a,word(9),word(7));
        assert!(!saved.slots.contains_key(&(a,word(9))));
        assert!(saved.stale(&[(a,word(9),word(7))],3));
        assert!(saved.watch(0,3,&[(a,word(9),word(7))]));
        assert!(!saved.dep.contains_key(&(a,word(9))));
        saved.settle(4,a,word(9),word(0));
        assert_eq!(saved.slots[&(a,word(9))],(word(0),NONE));
        let old_epoch = saved.epoch();
        saved.reset(3);
        assert_ne!(saved.epoch(),old_epoch);
        saved.settle(3,a,word(9),word(7));
        assert_eq!(saved.slots[&(a,word(9))],(word(7),NONE));
    }

    #[test]
    fn native_removed_emits_one_sorted_zero_balance() {
        let (a,b,c) = (account(1),account(2),account(3));
        let mut t = delta();
        t["Removed"] = json!([a,c]);
        t["Balances"] = json!([bal(b,1),bal(c,0)]);
        let (h,r) = fixture(vec![t]);
        assert_eq!(decode(&h,r).unwrap().per_tx[0],[(a,BAL,word(0)),(b,BAL,word(1)),(c,BAL,word(0))]);
    }
}
