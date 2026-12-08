//! Replay-only barrier between M1's ordered event stream and M2's replica.
use super::Ev;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use crate::graph::{Fam, Graph, FAMS};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::sync::{Mutex, OnceLock, atomic::AtomicBool, mpsc};
use std::time::{Duration, Instant};

pub static RUN: OnceLock<Run> = OnceLock::new();
pub static PARENT_REGISTRY: OnceLock<Vec<u32>> = OnceLock::new();
type GapCounts = BTreeMap<(u64, u32, u8, u8, &'static str), usize>;

pub fn parse_span(s: &str) -> Option<(u64, u64, u64)> {
    let mut fields = s.split(':');
    let parent = fields.next()?.parse().ok()?;
    let last = fields.next()?.parse().ok()?;
    let pace = match fields.next() { Some(value) => value.parse().ok()?, None => 100 };
    fields.next().is_none().then_some((parent, last, pace))
}

/// Past-only replay candidates, keyed to the matched graph and independently checked against the pool identities.
pub fn parent_registry_pools(g: &Graph, parent: u64, manifest: &std::path::Path) -> Result<Vec<u32>, String> {
    #[derive(serde::Deserialize)]
    struct Manifest { parent: u64, first: u64, last: u64, factory: Option<String>, pools: Vec<Row> }
    #[derive(serde::Deserialize)]
    struct Row { pool_index: u32, family: String, address: String, pool_id: String, parent_class: u8,
        first_seen: Option<u64>, last_seen: Option<u64>, #[serde(default)] last_source_transactions: Vec<String>, all_pairs_index: Option<u8> }
    let bytes = std::fs::read(manifest).map_err(|e| e.to_string())?;
    let data: Manifest = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    if (g.block, data.parent, data.last) != (parent, parent, parent) || data.first > parent {
        return Err("registry evidence does not end at the loaded parent".into());
    }
    let brownfi = data.factory.as_deref() == Some("0x831880bd3b331249df63bacc6e21495e5e8f1eaa");
    if data.factory.is_some() && !brownfi { return Err("unknown parent registry factory".into()); }
    let mut members = HashSet::new();
    let mut indices = Vec::with_capacity(data.pools.len());
    for row in data.pools {
        let i = row.pool_index as usize;
        let Some(pool) = g.pools.get(i) else { return Err(format!("unknown registry index {i}")); };
        let membership = if let Some(j) = row.all_pairs_index {
            if !brownfi || row.family != "V2" || j >= 13 || !members.insert(j) {
                return Err(format!("invalid BrownFi member at pool {i}"));
            }
            true
        } else { false };
        let evidence = match (row.first_seen, row.last_seen) {
            (Some(first),Some(last)) => pool.born <= first && data.first <= first && first <= last && last <= parent
                && !row.last_source_transactions.is_empty() && row.last_source_transactions.iter().all(|tx| tx.parse::<alloy_primitives::B256>().is_ok()),
            (None,None) => membership && pool.born <= parent && row.last_source_transactions.is_empty(),
            _ => false,
        };
        if !evidence || !matches!(row.parent_class, 0 | 2) || row.parent_class != g.cls[i] || g.at[i] != 0
            || row.address.parse::<alloy_primitives::Address>().ok() != Some(pool.addr)
            || row.pool_id.parse::<alloy_primitives::B256>().ok() != Some(pool.id) || row.family != format!("{:?}",pool.fam) {
            return Err(format!("registry or prior touch mismatch at pool {i}"));
        }
        indices.push(row.pool_index);
    }
    if brownfi && members.len() != 13 { return Err("incomplete BrownFi factory cohort".into()); }
    indices.sort_unstable();
    if indices.windows(2).any(|w| w[0] == w[1]) { return Err("duplicate registry pool".into()); }
    Ok(indices)
}

pub struct Run {
    pub parent: u64,
    pub(super) last: u64,
    width: u64,
    origin: Instant,
    pipeline: bool,
    published: Mutex<HashMap<u64, u64>>,
    feed: Mutex<HashMap<u64, (u64, u64)>>,
    pub learned: AtomicBool,
    pub gaps: Option<Mutex<GapCounts>>,
}

#[derive(Clone, Copy)]
pub struct Release {
    first: u64,
    feed_ns: u64,
    ready_ns: u64,
}

impl Run {
    pub fn new(parent: u64, last: u64) -> Self {
        assert!(
            last > parent && (last - parent == 1 || (last - parent).is_multiple_of(5)),
            "expected one height or complete five-block groups"
        );
        Self {
            parent,
            last,
            width: if std::env::var_os("REPLAY_ARRIVAL_LEDGER").is_some() { 1 } else { (last-parent).min(5) },
            origin: Instant::now(),
            pipeline: std::env::var("REPLAY_PIPELINE_FIVE").as_deref() == Ok("1"),
            published: Mutex::default(),
            feed: Mutex::default(),
            learned: AtomicBool::new(false),
            gaps: (std::env::var("REPLAY_M2_PROOF_GAPS").as_deref() == Ok("1")).then(Mutex::default),
        }
    }

    fn now(&self) -> u64 {
        self.origin.elapsed().as_nanos().try_into().unwrap()
    }

    pub fn feed_release(&self, first: u64, wall_ms: u64) {
        self.feed_release_range(first, first, wall_ms);
    }

    fn feed_release_range(&self, first: u64, last: u64, wall_ms: u64) {
        let now = self.now();
        let mut feed = self.feed.lock().unwrap();
        for height in first..=last {
            assert!(feed.insert(height, (wall_ms, now)).is_none(), "duplicate release at {height}");
        }
    }

    /// Send arrivals at their recorded offsets. Only the final drain waits for the search.
    pub fn send_arrivals(&self, arrivals: &[u64], target: &mpsc::Sender<(u64, u64)>) {
        assert_eq!(arrivals.len() as u64, self.last - self.parent);
        let start = Instant::now();
        let mut offset = 0;
        while let Some(&arrival) = arrivals.get(offset) {
            let due = start + Duration::from_millis(arrival);
            std::thread::sleep(due.saturating_duration_since(Instant::now()));
            if crate::TERM.load(std::sync::atomic::Ordering::Relaxed) { return; }
            let count = arrivals[offset..].partition_point(|&next| next == arrival);
            let first = self.parent + offset as u64 + 1;
            let last = first + count as u64 - 1;
            let wall = crate::ms();
            self.feed_release_range(first, last, wall);
            for height in first..=last {
                if target.send((height, wall)).is_err() { return; }
            }
            offset += count;
        }
    }

    // The full message is enqueued atomically. Cost of waking up M2 and replaying
    // intervening events is included. Forward startup and between-group events normally.
    pub fn forward(&self, rx: mpsc::Receiver<Ev>, tx: mpsc::Sender<Ev>) {
        let mut first = self.parent + 1;
        let mut count = 0;
        let mut events = VecDeque::new();
        for ev in rx {
            if let Ev::Block(n, _, _, arrival, _, hdr, ..) = &ev {
                let n = *n;
                assert!(
                    n <= self.last && n == first + count && hdr.n == n,
                    "unexpected M2 input height {n}"
                );
                let (wall_ms, feed_ns) = self
                    .feed
                    .lock()
                    .unwrap()
                    .get(&first)
                    .copied()
                    .expect("block without a feed release");
                assert_eq!(*arrival, wall_ms, "M2 input belongs to another release");
                let published = self.now();
                assert!(self.published.lock().unwrap().insert(n, published).is_none());
                count += 1;
                if count == self.width { self.feed.lock().unwrap().remove(&first); }
                if self.pipeline {
                    if count == 1 {
                        let stamp = Release { first, feed_ns, ready_ns: published };
                        tx.send(Ev::ReadyFive(stamp, VecDeque::from([ev]))).expect("M2 receiver closed");
                    } else {
                        tx.send(ev).expect("M2 receiver closed");
                    }
                } else {
                    events.push_back(ev);
                    if count == self.width {
                        let stamp = Release { first, feed_ns, ready_ns: self.now() };
                        tx.send(Ev::ReadyFive(stamp, std::mem::take(&mut events))).expect("M2 receiver closed");
                    }
                }
                if count == self.width { first = n + 1; count = 0; }
            } else if count == 0 {
                tx.send(ev).expect("M2 receiver closed");
            } else {
                assert!(
                    !matches!(ev, Ev::Reset(_) | Ev::Save(_) | Ev::Told(..)),
                    "discontinuity within prepared five"
                );
                if self.pipeline { tx.send(ev).expect("M2 receiver closed"); } else { events.push_back(ev); }
            }
        }
        assert_eq!(first, self.last + 1, "replay stream ended before last five");
    }
}

pub struct Timings {
    file: File,
    publications: File,
    family_file: File,
    pool_file: BufWriter<File>,
    pool_rows: Vec<(HashSet<u32>, Vec<(u32, usize, usize)>, HashSet<u32>)>,
    gaps_file: Option<File>,
    /// each height taken and not yet stepped on (m2.conf merge: more than one), and the releases of those after the first
    inputs: VecDeque<HashSet<u32>>,
    later: VecDeque<Release>,
    family_rows: Vec<HashMap<Fam, [usize; 5]>>,
    release: Option<Release>,
    finishes: Vec<u64>,
    next: u64,
}

/// Snapshot the recorded M1 classifications and current directional M2 bounds after the final timed finish.
/// A finite sampled slope and an independently supported bound are separate columns.
pub fn write_family_inventory(dir: &str, graph: &Graph, search: &crate::search::Search) {
    #[derive(Default)]
    struct Family {
        pools: [usize; 7],
        edges: [usize; 7],
        searched: usize,
        priced_proof: usize,
        certified_below: usize,
    }
    let mut counts: HashMap<Fam, Family> = FAMS.iter().map(|&fam| (fam, Family::default())).collect();
    for (id, pool) in graph.pools.iter().enumerate() {
        let class = graph.cls.get(id).copied().unwrap_or(0).min(6) as usize;
        let row = counts.get_mut(&pool.fam).unwrap();
        row.pools[class] += 1;
        row.certified_below += usize::from(search.dust_off.contains(&(id as u32)));
    }
    for edge in &search.edges {
        let row = counts.get_mut(&graph.pools[edge.p as usize].fam).unwrap();
        let status = if edge.unk { 0 } else if !edge.live { 1 } else if edge.k == 0.0 { 2 }
            else if edge.r.is_finite() && edge.r > 0.0 { 3 }
            else if edge.k.is_finite() && edge.k > 0.0 { 4 }
            else if edge.k == f64::INFINITY { 5 } else { 6 };
        row.edges[status] += 1;
        row.searched += usize::from(search.searched(edge));
        row.priced_proof += usize::from(status == 3 && edge.pv);
    }
    let mut file = BufWriter::new(File::create_new(format!("{dir}/m2-family-bounds.tsv")).expect("fresh bound inventory"));
    writeln!(file, "height\tfamily\tunprobed\tmirrored\twatched_threshold_unverified\tfewer_than_two_tokens\tno_pool_reads\tother_failed_probe\tother_class\tunknown_state_edges\tinactive_edges\tzero_cap_edges\tpositive_rate_edges\tcap_only_edges\topen_edges\tinvalid_edges\tpolicy_searchable_edges\tpositive_rate_edges_with_proof\tcurrent_certified_below_pools").unwrap();
    for fam in FAMS {
        let row = &counts[&fam];
        write!(file, "{}\t{fam:?}", graph.block).unwrap();
        for n in row.pools.iter().chain(&row.edges) { write!(file, "\t{n}").unwrap(); }
        writeln!(file, "\t{}\t{}\t{}", row.searched, row.priced_proof, row.certified_below).unwrap();
    }
    file.flush().unwrap();
}

impl Timings {
    pub fn open(dir: &str, run: &Run) -> Self {
        let name = if run.pipeline { "m2-pipeline-five" } else { "m2-ready-five" };
        let mut file = File::create_new(format!("{dir}/{name}.tsv")).expect("fresh M2 timing ledger");
        let mut publications = File::create_new(format!("{dir}/m1-publications.tsv")).expect("fresh M1 publication ledger");
        writeln!(publications, "height\tpublication_ns").unwrap();
        writeln!(
            file,
            "batch_first\theight\tfeed_release_ns\tm2_release_ns\tfinish_ns"
        )
        .unwrap();
        let mut family_file = File::create_new(format!("{dir}/m2-family-proof.tsv")).expect("fresh M2 coverage ledger");
        writeln!(family_file, "height\tfamily\tmoved\teligible\tcovered\tproven\tcertified_below").unwrap();
        let mut pool_file = BufWriter::new(File::create_new(format!("{dir}/m2-pool-proof.tsv")).expect("fresh per-pool coverage ledger"));
        writeln!(pool_file, "height\tfamily\taddress\tid\teligible\tcovered\tproven\tcertified_below").unwrap();
        let gaps_file = run.gaps.as_ref().map(|_| {
            let mut f = File::create_new(format!("{dir}/m2-proof-gaps.tsv")).expect("fresh certificate ledger");
            writeln!(f, "height\tpool\tfamily\taddress\tid\tin\tout\treason\tcertificates").unwrap();
            f
        });
        Self {
            file,
            publications,
            family_file,
            pool_file,
            pool_rows: Vec::with_capacity(5),
            gaps_file,
            inputs: VecDeque::new(),
            later: VecDeque::new(),
            family_rows: Vec::with_capacity(5),
            release: None,
            finishes: Vec::with_capacity(5),
            next: run.parent + 1,
        }
    }

    pub fn begin(&mut self, stamp: Release, parent: u64) {
        assert!(
            self.next + self.inputs.len() as u64 == stamp.first && parent + 1 == stamp.first,
            "unfinished previous batch or wrong M2 replica parent"
        );
        if self.release.is_some() { self.later.push_back(stamp) } else { self.release = Some(stamp) }
    }

    pub fn record_inputs(&mut self, height: u64, ids: impl Iterator<Item = u32>) {
        assert_eq!(self.next + self.inputs.len() as u64, height);
        self.inputs.push_back(ids.collect());
    }

    /// The step on `height` is done: it and every height taken before it without a step of its own (merge) finish now,
    /// each with its own inputs against the one step's levels.
    pub fn finish(&mut self, height: u64, graph: &Graph, levels: &[(u32, usize, usize)], below: &HashSet<u32>) {
        let finish = RUN.get().unwrap().now();
        assert_eq!(height + 1, self.next + self.inputs.len() as u64, "missing or duplicate M2 step");
        while let Some(inputs) = self.inputs.pop_front() {
            self.finish_one(finish, inputs, graph, levels, below);
        }
    }

    fn finish_one(&mut self, finish: u64, inputs: HashSet<u32>, graph: &Graph, levels: &[(u32, usize, usize)], below: &HashSet<u32>) {
        let stamp = self
            .release
            .expect("M2 completion outside of prepared five");
        let height = self.next;
        let excluded: HashSet<_> = inputs.intersection(below).copied().collect();
        let mut families = HashMap::<Fam, [usize; 5]>::new();
        for &p in &inputs {
            let row=families.entry(graph.pools[p as usize].fam).or_default();
            row[0] += 1;
            row[4] += usize::from(excluded.contains(&p));
        }
        for &(p, covered, proven) in levels {
            if inputs.contains(&p) {
                assert!(!excluded.contains(&p),"threshold exclusion also claimed search credit");
                let row = families.get_mut(&graph.pools[p as usize].fam).unwrap();
                row[1] += 1;
                row[2] += usize::from(covered >= 3);
                row[3] += usize::from(proven >= 3 && covered >= 3);
            }
        }
        self.pool_rows.push((inputs, levels.to_vec(), excluded));
        self.family_rows.push(families);
        self.finishes.push(finish);
        self.next += 1;
        if self.finishes.len() as u64 == RUN.get().unwrap().width {
            // Keep formatting and I/O outside this group's measured interval.
            for (offset, (inputs, levels, excluded)) in self.pool_rows.drain(..).enumerate() {
                let height = stamp.first + offset as u64;
                let admitted: HashMap<_, _> = levels.into_iter().map(|(p, covered, proven)| (p, (covered, proven))).collect();
                for p in inputs {
                    let pool = &graph.pools[p as usize];
                    let (eligible, covered, proven) = match admitted.get(&p) {
                        Some(&(c, v)) => (1, usize::from(c >= 3), usize::from(c >= 3 && v >= 3)),
                        None => (0, 0, 0),
                    };
                    writeln!(self.pool_file, "{height}\t{:?}\t{}\t{}\t{eligible}\t{covered}\t{proven}\t{}", pool.fam, pool.addr, pool.id, usize::from(excluded.contains(&p))).unwrap();
                }
            }
            self.pool_file.flush().unwrap();
            if let Some(f) = &mut self.gaps_file {
                let gaps = RUN.get().unwrap().gaps.as_ref().unwrap();
                for ((n, p, i, j, reason), count) in std::mem::take(&mut *gaps.lock().unwrap()) {
                    assert!((stamp.first..=height).contains(&n));
                    let pool = &graph.pools[p as usize];
                    writeln!(f, "{n}\t{p}\t{:?}\t{}\t{}\t{i}\t{j}\t{reason}\t{count}", pool.fam, pool.addr, pool.id).unwrap();
                }
            }
            for (i, families) in self.family_rows.drain(..).enumerate() {
                let height = stamp.first + i as u64;
                let mut total = [0; 5];
                for fam in FAMS {
                    if let Some(row) = families.get(&fam) {
                        for (n, v) in total.iter_mut().zip(row) { *n += v; }
                        writeln!(self.family_file, "{height}\t{fam:?}\t{}\t{}\t{}\t{}\t{}", row[0], row[1], row[2], row[3], row[4]).unwrap();
                    }
                }
                writeln!(self.family_file, "{height}\tall\t{}\t{}\t{}\t{}\t{}", total[0], total[1], total[2], total[3], total[4]).unwrap();
            }
            let mut published = RUN.get().unwrap().published.lock().unwrap();
            for (i, ns) in self.finishes.drain(..).enumerate() {
                let height = stamp.first + i as u64;
                let publication = published.remove(&height).expect("missing per-height publication");
                assert!(stamp.feed_ns <= publication && publication <= ns);
                writeln!(self.publications, "{height}\t{publication}").unwrap();
                writeln!(
                    self.file,
                    "{}\t{}\t{}\t{}\t{ns}",
                    stamp.first,
                    stamp.first + i as u64,
                    stamp.feed_ns,
                    stamp.ready_ns
                )
                .unwrap();
            }
            self.release = self.later.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::quote::Hdr;
    use std::sync::Arc;

    #[test]
    fn span_rejects_invalid_or_extra_fields() {
        assert_eq!(parse_span("10:15:5"), Some((10, 15, 5)));
        assert_eq!(parse_span("10:15"), Some((10, 15, 100)));
        for span in ["10:bad:15:5", "10:15:5:6", "10:15:", "10"] {
            assert_eq!(parse_span(span), None);
        }
    }

    fn block(height: u64, release: u64) -> Ev {
        Ev::Block(
            height,
            Arc::default(),
            vec![],
            release,
            vec![],
            Hdr {
                n: height,
                ..Hdr::default()
            },
            0.,
            release + height,
            vec![],
            None,
            None,
            None,
            None,
        )
    }

    #[test]
    fn singleton_replay_releases_its_entire_cohort_at_the_canonical_height() {
        for pipeline in [false, true] {
            let mut run = Run::new(10, 11);
            run.pipeline = pipeline;
            run.feed_release(11, 123);
            let (input, rx) = mpsc::channel();
            let (output, ready) = mpsc::channel();
            input.send(block(11, 123)).unwrap();
            drop(input);
            run.forward(rx, output);
            let Ev::ReadyFive(stamp, mut batch) = ready.recv().unwrap() else { panic!("missing singleton"); };
            assert_eq!(stamp.first, 11);
            assert!(matches!(batch.pop_front(), Some(Ev::Block(11, ..))));
            assert!(batch.is_empty() && run.feed.lock().unwrap().is_empty() && ready.recv().is_err());
        }
    }

    #[test]
    fn pipeline_delivers_first_height_before_remaining_four_arrive() {
        let mut run = Run::new(10, 15);
        run.pipeline = true;
        run.feed_release(11, 123);
        let (input, rx) = mpsc::channel();
        let (output, ready) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| run.forward(rx, output));
            input.send(block(11, 123)).unwrap();
            let Ev::ReadyFive(stamp, mut batch) = ready.recv_timeout(std::time::Duration::from_secs(5)).unwrap() else { panic!("missing first block"); };
            assert_eq!(stamp.first, 11);
            assert!(matches!(batch.pop_front(), Some(Ev::Block(11, ..))));
            assert!(batch.is_empty());
            for n in 12..=15 {
                input.send(Ev::Seen(n-1, 0, vec![], vec![])).unwrap();
                input.send(block(n, 123)).unwrap();
                assert!(matches!(ready.recv(), Ok(Ev::Seen(h, ..)) if h == n-1));
                assert!(matches!(ready.recv(), Ok(Ev::Block(h, ..)) if h == n));
            }
            drop(input);
        });
    }

    #[test]
    fn recorded_arrivals_can_queue_multiple_releases_before_m2_runs() {
        let mut run = Run::new(10, 15);
        run.pipeline = true;
        run.width = 1;
        run.feed_release_range(11, 13, 123);
        run.feed_release_range(14, 15, 124);
        let (input, rx) = mpsc::channel();
        let (output, ready) = mpsc::channel();
        for n in 11..=15 {
            input.send(block(n, if n <= 13 { 123 } else { 124 })).unwrap();
        }
        drop(input);
        run.forward(rx, output);
        let mut clocks = Vec::new();
        for n in 11..=15 {
            let Ev::ReadyFive(stamp, mut batch) = ready.recv().unwrap() else {
                panic!("missing single-height envelope");
            };
            assert_eq!(stamp.first, n);
            assert!(matches!(batch.pop_front(), Some(Ev::Block(h, ..)) if h == n));
            clocks.push(stamp.feed_ns);
        }
        assert_eq!(clocks[..3], [clocks[0]; 3]);
        assert_eq!(clocks[3], clocks[4]);
        assert!(clocks[0] <= clocks[3] && run.feed.lock().unwrap().is_empty());
        assert_eq!(run.published.lock().unwrap().len(), 5);
    }

    #[test]
    fn all_five_arrive_together_and_intervening_events_stay_in_order() {
        let run = Run::new(10, 15);
        run.feed_release(11, 123);
        let (input, rx) = mpsc::channel();
        let (output, ready) = mpsc::channel();
        input.send(Ev::Reset(10)).unwrap();
        for n in 11..=15 {
            input.send(block(n, 123)).unwrap();
            input.send(Ev::Seen(n, 0, vec![], vec![])).unwrap();
        }
        drop(input);
        run.forward(rx, output);
        assert!(matches!(ready.recv(), Ok(Ev::Reset(10))));
        let Ev::ReadyFive(stamp, mut batch) = ready.recv().unwrap() else {
            panic!("expected one envelope")
        };
        assert_eq!(stamp.first, 11);
        assert!(stamp.feed_ns <= stamp.ready_ns);
        for n in 11..=15 {
            assert!(matches!(batch.pop_front(), Some(Ev::Block(h, ..)) if h == n));
            if n < 15 {
                assert!(matches!(batch.pop_front(), Some(Ev::Seen(h, ..)) if h == n));
            }
        }
        assert!(batch.is_empty());
        assert!(matches!(ready.recv(), Ok(Ev::Seen(15, ..))));
        assert!(ready.recv().is_err());
    }

    #[test]
    #[should_panic(expected = "unexpected M2 input height")]
    fn duplicate_height_invalidates_the_batch() {
        let run = Run::new(10, 15);
        run.feed_release(11, 123);
        let (input, rx) = mpsc::channel();
        let (output, _ready) = mpsc::channel();
        input.send(block(11, 123)).unwrap();
        input.send(block(11, 123)).unwrap();
        drop(input);
        run.forward(rx, output);
    }
}
