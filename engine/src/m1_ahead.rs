//! Words keyed by the next block's number, read ahead off M1's path (m2.conf m1_ahead=K blocks, 0 = off: the read at
//! each block as before). A quote for block n + 1 reads a mapping entry keyed by n + 1 (`numbered`); M1 read those
//! entries at block n before handing the block over (`numbered_at`, one storage read per base: 4.0/7.2/21.9 ms p50/p90/
//! p99 of M1's thread after the packet, live 11-24 13:30-14:27 UTC; up to 128 node reads a block). Here a thread reads the
//! entries of the next K blocks at the newest applied block, and M1 keeps them current with every applied block's writes
//! (a packet holds all of a block's storage writes): an entry's value at block n is its last write up to n, else the value
//! read. A block whose entries are not all here, that resets an account, or does not follow the last one, takes the read
//! as before; m1_ahead_verify=1 makes that read anyway and counts the entries that differ.
use crate::graph::Slot;
use alloy_primitives::{Address, B256, U256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::mpsc;

/// The mapping entry of `base` for block `b` (as `numbered_at`).
pub(crate) fn slot(b: u64, base: B256) -> B256 {
    alloy_primitives::keccak256([B256::from(U256::from(b)).0, base.0].concat())
}

/// contract, base (the rest of the key's preimage), block number
pub(crate) type Entry = (Address, B256, u64);
/// (epoch, read at block, entries with their value there; None = not read)
type Reply = (u64, u64, Vec<(Entry, Option<B256>)>);
pub(crate) type Reader = Box<dyn FnMut(B256, &[Entry]) -> Vec<Option<B256>> + Send>;

pub(crate) struct Ahead {
    k: u64,
    epoch: u64,
    /// the applied block the values are current to, and its hash
    at: (u64, B256),
    vals: HashMap<(Address, B256), B256>,
    held: BTreeMap<u64, Vec<(Address, B256)>>,
    asked: HashSet<Entry>,
    /// the last blocks' writes at entry contracts: a read made at an older block is brought up to `at` with them
    recent: VecDeque<(u64, Vec<Slot>)>,
    addrs: HashSet<Address>,
    send: Option<mpsc::Sender<(u64, u64, B256, Vec<Entry>)>>,
    replies: mpsc::Receiver<Reply>,
    inline: Option<(Reader, mpsc::Sender<Reply>)>,
    /// blocks served from here, blocks read as before, entries that differed (verify), entries whose read failed, blocks
    /// verified (m1_ahead_verify=1: held whole and compared with the read), entries compared
    pub(crate) counts: [u64; 6],
    /// reads sent, replies taken
    flow: (u64, u64),
}

const RECENT: usize = 64;

impl Ahead {
    /// `threaded`: the reads run on their own thread (live); else at `ask` (tests).
    pub(crate) fn new(k: u64, mut read: Reader, threaded: bool) -> Self {
        let (rtx, replies) = mpsc::channel();
        let (send, inline) = if threaded {
            let (tx, rx) = mpsc::channel::<(u64, u64, B256, Vec<Entry>)>();
            std::thread::Builder::new().name("m1-ahead".into()).spawn(move || {
                for (epoch, m, hash, list) in rx {
                    let vals = read(hash, &list);
                    if rtx.send((epoch, m, list.into_iter().zip(vals).collect())).is_err() { break; }
                }
            }).unwrap();
            (Some(tx), None)
        } else {
            (None, Some((read, rtx)))
        };
        Ahead { k, epoch: 0, at: (0, B256::ZERO), vals: HashMap::new(), held: BTreeMap::new(), asked: HashSet::new(),
            recent: VecDeque::new(), addrs: HashSet::new(), send, replies, inline, counts: [0; 6], flow: (0, 0) }
    }

    pub(crate) fn set_k(&mut self, k: u64) { self.k = k; }

    fn clear(&mut self) {
        self.epoch += 1;
        (self.vals, self.held, self.asked, self.recent) = Default::default();
    }

    fn merge(&mut self) {
        while let Ok((epoch, m, rows)) = self.replies.try_recv() {
            self.flow.1 += 1;
            // (a read older than the writes kept, or of another epoch, is dropped: its entries are asked again)
            let fresh = epoch == self.epoch && m <= self.at.0 && (m == self.at.0 || self.recent.front().is_some_and(|r| r.0 <= m + 1));
            for (e, v) in rows {
                match v {
                    Some(mut v) if fresh && e.2 > self.at.0 => {
                        let s = slot(e.2, e.1);
                        for (_, ws) in self.recent.iter().filter(|r| r.0 > m) {
                            if let Some(w) = ws.iter().rev().find(|w| (w.0, w.1) == (e.0, s)) { v = w.2; }
                        }
                        self.vals.insert((e.0, s), v);
                        self.held.entry(e.2).or_default().push((e.0, s));
                    }
                    _ if epoch != self.epoch => {}
                    v => {
                        self.asked.remove(&e);
                        self.counts[3] += u64::from(v.is_none());
                    }
                }
            }
        }
    }

    /// Whether block n's entries (for block n + 1) are all held, current to block n - 1.
    pub(crate) fn covered(&mut self, n: u64, bases: &[(Address, B256)]) -> bool {
        self.merge();
        self.k > 0 && !bases.is_empty() && self.at.0 + 1 == n && bases.iter().all(|&(a, b)| self.vals.contains_key(&(a, slot(n + 1, b))))
    }

    /// Block n applied (its parent hash, its hash, its writes; `reset`: it reset an account's storage).
    pub(crate) fn advance(&mut self, n: u64, parent: B256, hash: B256, wr: &[Slot], reset: bool) {
        if reset || self.at.0 + 1 != n || self.at.1 != parent {
            self.clear();
        } else {
            let mine: Vec<Slot> = wr.iter().filter(|w| self.addrs.contains(&w.0)).copied().collect();
            for w in &mine {
                if let Some(v) = self.vals.get_mut(&(w.0, w.1)) { *v = w.2; }
            }
            self.recent.push_back((n, mine));
            while self.recent.len() > RECENT { self.recent.pop_front(); }
        }
        if self.recent.back().is_none_or(|r| r.0 != n) { self.recent.push_back((n, vec![])); }
        self.at = (n, hash);
        while let Some((&b, _)) = self.held.first_key_value() && b <= n {
            for k in self.held.pop_first().unwrap().1 { self.vals.remove(&k); }
        }
        self.asked.retain(|e| e.2 > n);
        self.merge();
    }

    /// Block n's entries at block n (after `advance(n, ..)`), if all are held.
    pub(crate) fn take(&self, n: u64, bases: &[(Address, B256)]) -> Option<Vec<((Address, B256), B256)>> {
        (self.at.0 == n).then_some(())?;
        bases.iter().map(|&(a, b)| { let s = slot(n + 1, b); self.vals.get(&(a, s)).map(|&v| ((a, s), v)) }).collect()
    }

    /// Read the entries of blocks n + 2 ..= n + 1 + K not yet asked, at block n (applied, `advance`d).
    pub(crate) fn ask(&mut self, bases: &[(Address, B256)]) {
        let n = self.at.0;
        if self.k == 0 || n == 0 { return; }
        self.addrs.extend(bases.iter().map(|x| x.0));
        let list: Vec<Entry> = (n + 2..=n + 1 + self.k).flat_map(|b| bases.iter().map(move |&(a, base)| (a, base, b)))
            .filter(|e| !self.asked.contains(e)).collect();
        if list.is_empty() { return; }
        self.asked.extend(list.iter().copied());
        self.flow.0 += 1;
        if let Some(tx) = &self.send {
            let _ = tx.send((self.epoch, n, self.at.1, list));
        } else if let Some((read, rtx)) = &mut self.inline {
            let vals = read(self.at.1, &list);
            let _ = rtx.send((self.epoch, n, list.into_iter().zip(vals).collect()));
        }
    }
}

#[cfg(test)]
impl Ahead {
    /// Wait for every read sent (the threaded reader), as blocks 100 ms apart would.
    fn settle(&mut self) {
        while self.flow.1 < self.flow.0 { std::thread::yield_now(); self.merge(); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    // A chain whose blocks write some entries ahead of their block (also far ahead), with the true state per block.
    struct Chain { states: Vec<HashMap<(Address, B256), B256>>, writes: Vec<Vec<Slot>>, hash: Vec<B256> }

    fn chain(blocks: u64, bases: &[(Address, B256)], seed: u64) -> Chain {
        let mut x = seed;
        let mut rnd = move || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x };
        let mut st: HashMap<(Address, B256), B256> = HashMap::new();
        let (mut states, mut writes, mut hash) = (vec![st.clone()], vec![vec![]], vec![B256::ZERO]);
        for n in 1..=blocks {
            let mut w = vec![];
            for &(a, b) in bases {
                // this block's own entry, the next block's, one far ahead; plus noise at the contract and elsewhere
                for (ahead, p) in [(0, 2), (1, 5), (7, 11)] {
                    if rnd() % p == 0 { w.push((a, slot(n + ahead, b), B256::from(U256::from(rnd())))); }
                }
                if rnd() % 3 == 0 { w.push((a, B256::from(U256::from(rnd() % 50)), B256::from(U256::from(rnd())))); }
            }
            w.push((Address::repeat_byte(0xee), B256::ZERO, B256::from(U256::from(n))));
            if rnd() % 4 == 0 && !w.is_empty() { let d = w[0]; w.push((d.0, d.1, B256::from(U256::from(rnd())))); } // rewritten in the block
            for s in &w { st.insert((s.0, s.1), s.2); }
            states.push(st.clone());
            writes.push(w);
            hash.push(B256::from(U256::from(1000 + n)));
        }
        Chain { states, writes, hash }
    }

    fn bases() -> Vec<(Address, B256)> {
        vec![(Address::repeat_byte(1), B256::repeat_byte(7)), (Address::repeat_byte(1), B256::repeat_byte(8)), (Address::repeat_byte(2), B256::repeat_byte(7))]
    }

    fn reader(c: &Arc<Chain>, fail: Arc<Mutex<bool>>, log: Arc<Mutex<Vec<u64>>>) -> Reader {
        let c = c.clone();
        Box::new(move |hash: B256, list: &[Entry]| {
            let m = c.hash.iter().position(|h| *h == hash).unwrap();
            log.lock().unwrap().push(m as u64);
            if *fail.lock().unwrap() { return vec![None; list.len()]; }
            list.iter().map(|e| Some(c.states[m].get(&(e.0, slot(e.2, e.1))).copied().unwrap_or_default())).collect()
        })
    }

    // M1's use: covered before the block, advance after its writes, take, ask; the truth is the state at n.
    fn run(c: &Arc<Chain>, a: &mut Ahead, from: u64, to: u64, served: &mut u64) {
        let bs = bases();
        for n in from..=to {
            let had = a.covered(n, &bs);
            a.advance(n, c.hash[n as usize - 1], c.hash[n as usize], &c.writes[n as usize], false);
            if had {
                for ((addr, s), v) in a.take(n, &bs).expect("covered, then taken") {
                    assert_eq!(v, c.states[n as usize].get(&(addr, s)).copied().unwrap_or_default(), "block {n}");
                }
                *served += 1;
            }
            a.ask(&bs);
            a.settle();
        }
    }

    #[test]
    fn entries_read_ahead_equal_the_state_at_each_block() {
        let c = Arc::new(chain(300, &bases(), 88172645463325252));
        for k in [1, 2, 8] {
            let mut a = Ahead::new(k, reader(&c, Arc::default(), Arc::default()), false);
            let mut served = 0;
            run(&c, &mut a, 1, 300, &mut served);
            assert_eq!(served, 299, "k {k}: all but the first block from the read ahead");
        }
    }

    #[test]
    fn late_reads_are_brought_up_to_date_and_restarts_and_forks_clear() {
        let c = Arc::new(chain(200, &bases(), 2463534242));
        let log = Arc::new(Mutex::new(vec![]));
        // threaded: replies arrive whenever; run every block and check exactness only
        let mut a = Ahead::new(4, reader(&c, Arc::default(), log.clone()), true);
        let mut served = 0;
        run(&c, &mut a, 1, 120, &mut served);
        // a gap (graph restart / rewind): cleared, then served again once read
        let before = served;
        run(&c, &mut a, 125, 200, &mut served);
        assert!(served > before, "served again after the gap");
        // a block on another parent clears
        let mut b = Ahead::new(4, reader(&c, Arc::default(), Arc::default()), false);
        let mut s2 = 0;
        run(&c, &mut b, 1, 50, &mut s2);
        b.advance(51, B256::repeat_byte(9), c.hash[51], &c.writes[51], false);
        assert!(b.take(51, &bases()).is_none(), "fork: nothing held");
        // a reset clears
        let mut d = Ahead::new(4, reader(&c, Arc::default(), Arc::default()), false);
        run(&c, &mut d, 1, 50, &mut s2);
        d.advance(51, c.hash[50], c.hash[51], &c.writes[51], true);
        assert!(d.take(51, &bases()).is_none(), "reset: nothing held");
    }

    #[test]
    fn a_read_held_back_then_merged_takes_the_writes_after_it() {
        // inline reader whose replies are delivered only after later blocks are applied
        let c = Arc::new(chain(80, &bases(), 1234567));
        let fail = Arc::new(Mutex::new(false));
        let mut a = Ahead::new(6, reader(&c, fail.clone(), Arc::default()), false);
        // hold replies: swap the channel so replies queue, then release them late by re-sending
        let (htx, hrx) = mpsc::channel();
        let real = std::mem::replace(&mut a.inline.as_mut().unwrap().1, htx);
        let bs = bases();
        let mut late: VecDeque<Reply> = VecDeque::new();
        for n in 1..=80u64 {
            a.advance(n, c.hash[n as usize - 1], c.hash[n as usize], &c.writes[n as usize], false);
            if let Some(got) = a.take(n, &bs) {
                for ((addr, s), v) in got { assert_eq!(v, c.states[n as usize].get(&(addr, s)).copied().unwrap_or_default(), "block {n}"); }
            }
            a.ask(&bs);
            while let Ok(r) = hrx.try_recv() { late.push_back(r); }
            // deliver replies three blocks late
            while late.front().is_some_and(|r| r.1 + 3 <= n) { real.send(late.pop_front().unwrap()).unwrap(); }
        }
        // failed reads are asked again
        *fail.lock().unwrap() = true;
        let mut b = Ahead::new(3, reader(&c, fail.clone(), Arc::default()), false);
        let mut s = 0;
        run(&c, &mut b, 1, 20, &mut s);
        assert_eq!(s, 0);
        assert!(b.counts[3] > 0);
        *fail.lock().unwrap() = false;
        run(&c, &mut b, 21, 40, &mut s);
        assert!(s >= 15, "served after reads recover: {s}");
    }
}
