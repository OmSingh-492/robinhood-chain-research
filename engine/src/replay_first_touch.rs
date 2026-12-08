//! Synchronous admission on the M2 replica of a sealed, immutable archive block.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::BufWriter;

pub fn freeze_builder() -> bool {
    crate::replay_five::RUN.get().is_some()
        && ["REPLAY_M2_FREEZE_BUILDER", "REPLAY_M2_FIRST_TOUCH"]
            .iter()
            .any(|k| std::env::var(k).as_deref() == Ok("1"))
}

const OWN: u8 = 1;
const MANAGER: u8 = 2;
const TOKEN: u8 = 4;
const WRITE: u8 = 8;

fn singleton(f: Fam) -> bool {
    matches!(f, Fam::V4 | Fam::Ekubo | Fam::PcsCl | Fam::PcsBin)
}

struct Index {
    // Sorted once at startup. The tail consists of ordered Ev::Add notifications since startup.
    direct: Vec<(Address, u32)>,
    tail: HashMap<Address, Vec<u32>>,
    indexed: usize,
    hubs: HashSet<Address>,
}

impl Index {
    fn new(g: &Graph) -> Self {
        let mut direct: Vec<_> = g
            .pools
            .iter()
            .enumerate()
            .filter(|(_, p)| !singleton(p.fam))
            .map(|(i, p)| (p.addr, i as u32))
            .collect();
        direct.sort_unstable();
        Self {
            direct,
            tail: HashMap::new(),
            indexed: g.pools.len(),
            hubs: g.ids.keys().map(|&(hub, _)| hub).collect(),
        }
    }

    fn sync(&mut self, g: &Graph) {
        for (i, p) in g.pools[self.indexed..].iter().enumerate() {
            if singleton(p.fam) {
                self.hubs.insert(p.addr);
            }
            if matches!(p.fam, Fam::BalV2 | Fam::BalV3) {
                self.hubs.insert(p.hub);
            }
            if !singleton(p.fam) {
                self.tail
                    .entry(p.addr)
                    .or_default()
                    .push((self.indexed + i) as u32);
            }
        }
        self.indexed = g.pools.len();
    }

    fn matches(&self, a: Address) -> impl Iterator<Item = u32> + '_ {
        let start = self.direct.partition_point(|x| x.0 < a);
        self.direct[start..]
            .iter()
            .take_while(move |x| x.0 == a)
            .map(|x| x.1)
            .chain(self.tail.get(&a).into_iter().flatten().copied())
            .filter(move |_| !self.hubs.contains(&a))
    }

    fn touched(
        &self,
        g: &Graph,
        receipts: &[Value],
        writes: &BTreeSet<Address>,
    ) -> BTreeMap<u32, u8> {
        static TRANSFER: std::sync::LazyLock<B256> = std::sync::LazyLock::new(|| {
            alloy_primitives::keccak256("Transfer(address,address,uint256)")
        });
        let mut out = BTreeMap::new();
        for &a in writes {
            for p in self.matches(a) {
                *out.entry(p).or_default() |= WRITE;
            }
        }
        for r in receipts {
            for (_, p) in g.touched(r) {
                *out.entry(p).or_default() |= MANAGER;
            }
            for log in r["logs"].as_array().into_iter().flatten() {
                let Some(a) = log["address"]
                    .as_str()
                    .and_then(|a| a.parse::<Address>().ok())
                else {
                    continue;
                };
                for p in self.matches(a) {
                    *out.entry(p).or_default() |= OWN;
                }
                let Some(topics) = log["topics"].as_array().filter(|ts| ts.len() == 3) else {
                    continue;
                };
                if topics[0].as_str().and_then(|s| s.parse::<B256>().ok()) != Some(*TRANSFER)
                    || log["data"]
                        .as_str()
                        .and_then(|s| s.parse::<B256>().ok())
                        .is_none()
                {
                    continue;
                }
                for word in topics[1..]
                    .iter()
                    .filter_map(|t| t.as_str()?.parse::<B256>().ok())
                {
                    if word[..12] != [0; 12] {
                        continue;
                    }
                    for p in self.matches(Address::from_word(word)) {
                        if g.pools[p as usize].tokens.contains(&a) {
                            *out.entry(p).or_default() |= TOKEN;
                        }
                    }
                }
            }
        }
        out.retain(|&p, _| g.pools[p as usize].born <= g.block);
        out
    }
}

struct Row {
    /// the height it was touched at (m2.conf merge: a step can close several)
    n: u64,
    p: u32,
    source: u8,
    class: u8,
    attempted: bool,
    loaded: bool,
    why: String,
}

pub struct FirstTouch {
    pub admit: bool,
    index: Index,
    writes: BTreeSet<Address>,
    owner: HashSet<u32>,
    retry: HashSet<u32>,
    last: (u64, B256),
    /// the heights prepared and not yet stepped on, with their hashes
    open: Vec<(u64, B256)>,
    rows: Vec<Row>,
    ledger: BufWriter<File>,
    summary: BufWriter<File>,
}

impl FirstTouch {
    pub fn open(g: &Graph, rpc: &Rpc, parent: u64, dir: &str) -> Self {
        assert_eq!(
            g.block, parent,
            "first-touch requires matched replay parent"
        );
        let hash = canonical_checkpoint_hash(rpc, parent).expect("first-touch archive parent");
        let mut ledger =
            BufWriter::new(File::create_new(format!("{dir}/m2-first-touch.tsv")).unwrap());
        writeln!(ledger,"height\tblock_hash\tpool_index\tfamily\taddress\tpool_id\tprior_class\tevidence_mask\tattempted\tloaded\tmodel\tdirections\tknown\tpositive\tproven_zero\tusable\tdetail").unwrap();
        let mut summary =
            BufWriter::new(File::create_new(format!("{dir}/m2-first-touch-counts.tsv")).unwrap());
        writeln!(
            summary,
            "height\tblock_hash\tcandidates\tattempted\tloaded\tusable\tunresolved"
        )
        .unwrap();
        Self {
            admit: std::env::var("REPLAY_M2_FIRST_TOUCH").as_deref() == Ok("1"),
            index: Index::new(g),
            writes: BTreeSet::new(),
            owner: HashSet::new(),
            retry: HashSet::new(),
            last: (parent, hash),
            open: vec![],
            rows: vec![],
            ledger,
            summary,
        }
    }

    pub fn writes(&mut self, writes: &[Slot]) {
        self.writes = writes.iter().map(|x| x.0).collect();
    }

    /// Called after replay() applied all H writes and before either the denominator or search consumes H.
    pub fn prepare(
        &mut self,
        g: &mut Graph,
        s: &mut Search,
        rpc: &Rpc,
        h: Hdr,
        rec: &[Value],
        changed: &mut HashSet<u32>,
        real: &mut HashSet<u32>,
    ) -> Vec<u32> {
        assert_eq!((g.block, self.last.0 + 1), (h.n, h.n));
        let header = rpc.call("eth_getBlockByNumber", json!([hexn(h.n), false]))
            .expect("first-touch canonical header");
        let hash = pinned(self.last, h, &header, rec)
            .expect("incorrect first-touch receipt branch, height or transaction identities");
        self.index.sync(g);
        let touched = self.index.touched(g, rec, &self.writes);
        self.last = (h.n, hash);
        self.open.push(self.last);

        // M1's guard set describes its own graph. Do not carry a local CL liquidity scan across an
        // uninspected block. Its optional reprobe and every refresh are charged to M2.
        for &p in &self.owner {
            if matches!(g.pools[p as usize].fam, Fam::V3 | Fam::V4) {
                s.liquidity(p, f64::INFINITY, h.n);
                changed.insert(p);
            }
        }
        // A first V4 swap can supply the sender that the standard probes need for a
        // permissioned hook. Only update cold registry rows, and only from H's canonical log.
        for log in rec
            .iter()
            .flat_map(|r| r["logs"].as_array().into_iter().flatten())
        {
            let hub = log["address"]
                .as_str()
                .and_then(|s| s.parse::<Address>().ok());
            let id = log["topics"]
                .get(1)
                .and_then(|t| t.as_str()?.parse::<B256>().ok());
            if let Some(p) = hub.zip(id).and_then(|key| g.ids.get(&key).copied())
                && (g.at[p as usize] == 0 || self.owner.contains(&p))
                && self.admit
                && touched.contains_key(&p)
            {
                g.sender(log);
            }
        }
        // Probes read only the sealed height. Install their results in pool order so
        // a shared-slot conflict is checked against every earlier successful install.
        let pending: Vec<_> = touched.keys().copied().filter(|&p| {
            let cold = g.at[p as usize] == 0 || !s.info.contains_key(&p);
            self.admit && ((!self.owner.contains(&p) && cold) || self.retry.contains(&p))
        }).collect();
        let per_worker = pending.len().div_ceil(s.eval.clamp(1, 4)).max(1);
        let mut probes: HashMap<_, _> = search::jobs(pending.chunks(per_worker), false, |pools| {
            pools.iter().map(|&p| (p, probe_load(g, rpc, h.n, p))).collect::<Vec<_>>()
        }).into_iter().flatten().collect();
        let mut learn = vec![];
        for (p, source) in touched {
            let i = p as usize;
            if !self.owner.contains(&p) && g.at[i] > 0 && s.info.contains_key(&p) {
                continue;
            }
            let class = g.cls[i];
            let attempted = self.admit && (!self.owner.contains(&p) || self.retry.contains(&p));
            let mut loaded = self.owner.contains(&p);
            let mut why = if self.admit {
                String::new()
            } else {
                "control: no admission".to_owned()
            };
            if attempted {
                match probes.remove(&p).expect("missing first-touch probe").and_then(|loaded| loaded.install(g, h.n, p)) {
                    Ok(()) => {
                        self.owner.insert(p);
                        loaded = true;
                        learn.push(p);
                    }
                    Err(e) => {
                        loaded = false;
                        why = e;
                    }
                }
            }
            if loaded {
                changed.insert(p);
                real.insert(p);
            }
            self.rows.push(Row {
                n: h.n,
                p,
                source,
                class,
                attempted,
                loaded,
                why,
            });
        }
        if !learn.is_empty() {
            // A cold Search uses the normal learn/link -> bound/export sequence. rebuild() expects
            // an existing adjacency entry. The foreground code cache is handed back before step().
            let mut stage = Search::new(learn.into_iter());
            stage.strict = s.strict;
            std::mem::swap(&mut stage.code, &mut s.code);
            while stage.busy() {
                let before = stage.backlog();
                let built_before = stage.built;
                let (fx, built) = stage.warm(g, rpc, h);
                for ((a, k), v) in fx.got {
                    g.settle(h.n, a, k, v);
                }
                stage.code.extend(fx.code);
                for b in built {
                    assert_eq!(b.at, h.n);
                    let stale = g.watch(b.p, b.at, &b.dep);
                    assert!(!stale, "same-height first-touch bound stale");
                    s.install(g, b, stale);
                }
                // With pressure the normal learner puts work back. Keep those candidates unresolved.
                if stage.built == built_before && stage.backlog() >= before {
                    break;
                }
            }
            std::mem::swap(&mut stage.code, &mut s.code);
            // Update every excess against the same price vector, even when retrying only
            // previously installed edges and the usual new-edge growth check would not fire.
            s.grow_prices();
            assert!(s.reprice(g, false));
        }
        self.rows.iter().filter(|x| x.n == h.n).map(|x| x.p).collect()
    }

    /// Missing state, sampled-only zero, or failed admission cannot earn a covered/proven row.
    pub fn finish(&mut self, g: &Graph, s: &Search, levels: &mut Vec<(u32, usize, usize)>) {
        let rows = std::mem::take(&mut self.rows);
        for (n, hash) in std::mem::take(&mut self.open) {
        let mut totals = [0usize; 5];
        for r in rows.iter().filter(|r| r.n == n) {
            let p = &g.pools[r.p as usize];
            let [dirs, known, positive, zero, _] = s.registry_direction_counts(r.p);
            let norm = |t: &Address| {
                if t.is_zero() || *t == Address::repeat_byte(0xee) {
                    WETH
                } else {
                    *t
                }
            };
            let expected = p
                .tokens
                .iter()
                .map(|a| p.tokens.iter().filter(|b| norm(a) != norm(b)).count())
                .sum::<usize>();
            let ok = r.loaded
                && dirs > 0
                && dirs == expected
                && known == dirs
                && (positive > 0 || zero == dirs);
            if ok {
                self.retry.remove(&r.p);
            } else {
                self.retry.insert(r.p);
            }
            totals[0] += 1;
            totals[1] += usize::from(r.attempted);
            totals[2] += usize::from(r.attempted && r.loaded);
            totals[3] += usize::from(ok);
            totals[4] += usize::from(!ok);
            let model = s.info.get(&r.p).map_or("missing", |f| {
                if f.native {
                    "native"
                } else if f.port {
                    "port"
                } else {
                    "revm"
                }
            });
            writeln!(self.ledger,"{n}\t{hash}\t{}\t{:?}\t{}\t{}\t{}\t{}\t{}\t{}\t{model}\t{dirs}\t{known}\t{positive}\t{zero}\t{}\t{}",
                     r.p,p.fam,p.addr,p.id,r.class,r.source,r.attempted as u8,r.loaded as u8,ok as u8,r.why).unwrap();
        }
        writeln!(
            self.summary,
            "{n}\t{hash}\t{}\t{}\t{}\t{}\t{}",
            totals[0], totals[1], totals[2], totals[3], totals[4]
        )
        .unwrap();
        }
        // Previously unresolved owners may also anchor through an oracle/slot dependency with no own receipt.
        // Until a pinned re-probe and a usable model both succeed their level is unknown.
        unknown_levels(levels, &self.retry);
        self.ledger.flush().unwrap();
        self.summary.flush().unwrap();
    }
}

fn pinned(last: (u64, B256), h: Hdr, header: &Value, rec: &[Value]) -> Option<B256> {
    let (parent, hash) = block_identity(header)?;
    (last.0.checked_add(1) == Some(h.n)
        && last.1 == parent
        && parsed_header(h.n, header) == Some(h)
        && receipt_batch(h.n, header, rec))
    .then_some(hash)
}

fn unknown_levels(levels: &mut Vec<(u32, usize, usize)>, unavailable: &HashSet<u32>) {
    if unavailable.is_empty() {
        return;
    }
    // A cycle anchored in another pool can still traverse an unavailable edge.
    // Without a connectivity proof, no anchor may claim exhaustive registry coverage.
    levels.retain(|(p, _, _)| !unavailable.contains(p));
    for (_, covered, proven) in levels {
        *covered = (*covered).min(1);
        *proven = (*proven).min(1);
    }
}

struct PoolLoad {
    tokens: Vec<Address>,
    reads: Vec<Slot>,
    full: Vec<Span>,
}

fn probe_load(g: &Graph, rpc: &Rpc, n: u64, p: u32) -> Result<PoolLoad, String> {
    if search::skipped(g, p) {
        return Err("existing panic quarantine".into());
    }
    let source = &g.pools[p as usize];
    if source.tokens.len() < 2
        && matches!(
            source.fam,
            Fam::V2 | Fam::V3 | Fam::V4 | Fam::Lb | Fam::Ekubo | Fam::PcsCl | Fam::PcsBin
        )
    {
        return Err("missing required pool tokens".into());
    }
    let _at = quote::at(source);
    node_failed();
    let (calls, tokens) = probes(source, rpc, n);
    let (reads, e) = run(rpc, n, &calls);
    if !e.is_empty() {
        return Err(format!("probe: {}", e.replace(['\t', '\n', '\r'], " ")));
    }
    let full = span(source, rpc, n, &calls, &reads);
    if node_failed() {
        return Err("pinned probe/span request failed".into());
    }
    if tokens.len() < 2 {
        return Err("fewer than two tokens".into());
    }
    if !reads
        .iter()
        .any(|x| x.0 == source.addr || source.fam == Fam::BalV3 && x.0 == source.hub)
    {
        return Err("no reads from registered pool".into());
    }
    Ok(PoolLoad { tokens, reads, full })
}

impl PoolLoad {
    fn install(self, g: &mut Graph, n: u64, p: u32) -> Result<(), String> {
        // Sender code is the only override. Check every read, including zeros, against
        // the foreground replica before installing storage and validated bitmap spans.
        if self.reads.iter().any(|&(a, k, v)| g.slots.get(&(a, k)).is_some_and(|x| x.0 != v)) {
            return Err("probe disagrees with same-height replica".into());
        }
        g.tokens.extend(self.tokens.iter().copied());
        g.pools[p as usize].tokens = self.tokens;
        g.merge(p, n, &self.reads, &mut vec![], &mut vec![]);
        g.full.extend(self.full);
        if g.at[p as usize] != n {
            return Err("graph merge did not install at requested height".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pool(fam: Fam, addr: Address, id: B256, tok: Address, born: u64) -> Pool {
        Pool {
            fam,
            addr,
            id,
            tokens: vec![tok, Address::repeat_byte(22)],
            hub: Address::ZERO,
            args: vec![],
            born,
        }
    }

    #[test]
    fn registered_first_touch_is_manager_scoped_token_checked_and_height_limited() {
        // Canonical November 20 examples: V4 #678886 first witnessed at block 119120951,
        // BrownFi #567517 transferred WETH at 119120937.
        let h = 119120951;
        let hub: Address = "0x8366a39cc670b4001a1121b8f6a443a643e40951"
            .parse()
            .unwrap();
        let id: B256 = "0x054acef38eedccfb51fa35f9c6e93bc62348cd73142fcd9fb0d73a142119c444"
            .parse()
            .unwrap();
        let pair: Address = "0x9fae770e44e64f22b4fd5c2974a78f067640c90b"
            .parse()
            .unwrap();
        let mut g = Graph::default();
        let a = g.add(pool(Fam::V4, hub, id, WETH, h - 2));
        g.add(pool(Fam::V4, hub, B256::repeat_byte(99), WETH, h - 2));
        let b = g.add(pool(Fam::V2, pair, B256::ZERO, WETH, h - 2));
        let mut index = Index::new(&g);
        let foreign = Address::repeat_byte(9);
        g.add(pool(Fam::V2, foreign, B256::ZERO, WETH, h + 1));
        index.sync(&g);
        g.block = h;
        let transfer = alloy_primitives::keccak256("Transfer(address,address,uint256)");
        let swap = alloy_primitives::keccak256(
            "Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)",
        );
        let mv = |tok| json!({"address":tok,"topics":[transfer,pair.into_word(),foreign.into_word()],"data":B256::ZERO});
        let show = |owner| json!({"address":owner,"topics":[swap,id],"data":"0x"});
        let writes = BTreeSet::from([foreign, hub]);
        let valid = json!({"logs":[show(hub),mv(WETH)]});
        assert_eq!(
            index.touched(&g, &[valid], &writes),
            BTreeMap::from([(a, MANAGER), (b, TOKEN)])
        );
        let unrelated = json!({"logs":[show(foreign),mv(Address::repeat_byte(33))]});
        assert!(index.touched(&g, &[unrelated], &writes).is_empty());
        assert_eq!(
            index.touched(&g, &[], &BTreeSet::from([pair])),
            BTreeMap::from([(b, WRITE)])
        );
    }

    #[test]
    fn receipt_set_must_belong_to_this_sealed_height_parent_and_transactions() {
        let (parent, hash, tx) = (
            B256::repeat_byte(8),
            B256::repeat_byte(9),
            B256::repeat_byte(10),
        );
        let h = Hdr {
            n: 11,
            ts: 12,
            fee: 13,
            l1: 14,
        };
        let header = json!({"hash":hash,"number":"0xb","parentHash":parent,"timestamp":"0xc",
            "baseFeePerGas":"0xd","l1BlockNumber":"0xe","transactions":[tx]});
        let r = json!({"blockHash":hash,"blockNumber":"0xb","transactionIndex":"0x0","transactionHash":tx,"logs":[]});
        assert_eq!(pinned((10, parent), h, &header, &[r.clone()]), Some(hash));
        assert!(pinned((10, parent), h, &header, &[]).is_none());
        assert!(pinned((10, hash), h, &header, &[r.clone()]).is_none());
        assert!(pinned((9, parent), h, &header, &[r.clone()]).is_none());
        let mut wrong = r;
        wrong["transactionHash"] = json!(parent);
        assert!(pinned((10, parent), h, &header, &[wrong]).is_none());
    }

    #[test]
    fn absent_model_cannot_certify_a_cycle_through_another_anchor() {
        let mut levels = vec![(4, 3, 3), (1, 3, 2)];
        unknown_levels(&mut levels, &HashSet::new());
        assert_eq!(levels, vec![(4, 3, 3), (1, 3, 2)]);
        unknown_levels(&mut levels, &HashSet::from([4]));
        assert_eq!(levels, vec![(1, 1, 1)]);
    }
}
