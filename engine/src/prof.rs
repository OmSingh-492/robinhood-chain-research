//! m2.conf prof=1 (read each minute): a trace of M2's busy steps (>= 100 changed pools, one in 50 of the rest) and of M1's
//! blocks, to logs/prof.tsv; `prof_report.py` reads it. Rows (tab-separated, the second field the wall clock in ms):
//!   S ts blk k=v.. marks=label:k:us,..   a step: its counters; the coordinator's stage marks (us from the step's start)
//!   W ts blk seq label k start end items  a parallel wave (`search::jobs`): per item tid:cpu:start:end:cpu_us:u0:u1:u2:u3
//!   M ts blk k=v..                         M1's stages for a block (us)
//!   T ts tid comm cpu policy nice allowed run_us wait_us slices   per thread of the engine, each minute (schedstat deltas)
//!   C ts cpu user nice system idle iowait irq softirq steal       per logical CPU, each minute (/proc/stat deltas, ticks)
//! Tier counters (the owner's main pass): MAIN = a cycle every hop of which is a V3/V4 pool on its own model (n: native,
//! p: port) or a Metric port; a recorded step counts its anchors, join steps, cycles (all-native, with a Metric port, with
//! a V3/V4 port), candidates, piece bounds, kept candidates and exact evaluations (and of all-native ones, one in 4,
//! whether the trade stayed in every hop's tick range) in the main tier against all (S row `tier=`, `rtf=`, `plans=`).
//! Off: a relaxed load or an unset thread-local per hook, nothing written.
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub static ON: AtomicBool = AtomicBool::new(false);
static SINK: Mutex<String> = Mutex::new(String::new());
/// all-native evaluations seen (one in 4 is checked for tick crossings)
pub static NATIVE_N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

struct Rec {
    blk: u64,
    ts: u64,
    t0: Instant,
    stage: (&'static str, u8),
    marks: String,
    waves: String,
    tier: String,
    seq: u32,
}

thread_local! {
    static REC: RefCell<Option<Rec>> = const { RefCell::new(None) };
    static UNITS: [Cell<u64>; 10] = const { [Cell::new(0), Cell::new(0), Cell::new(0), Cell::new(0), Cell::new(0), Cell::new(0), Cell::new(0), Cell::new(0), Cell::new(0), Cell::new(0)] };
    /// the coordinator's pool classes (`class`), made again each minute
    static CLS: RefCell<(u64, Vec<u8>)> = const { RefCell::new((0, Vec::new())) };
    static TID: u64 = unsafe { libc::syscall(libc::SYS_gettid) as u64 };
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn us(t0: Instant) -> u64 {
    t0.elapsed().as_micros() as u64
}

fn cpu_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

/// Work units of the item running on this thread (k 0..9: what they are depends on the stage, see `prof_report.py`).
pub fn add(k: usize, n: u64) {
    UNITS.with(|u| u[k].set(u[k].get() + n));
}

/// The calling thread (M2's coordinator) records the step on block `blk` from here to `end`.
pub fn begin(blk: u64) {
    let minute = now_ms() / 60_000;
    CLS.with(|c| {
        let mut c = c.borrow_mut();
        if c.0 != minute {
            *c = (minute, Vec::new());
        }
    });
    REC.with(|r| *r.borrow_mut() = Some(Rec { blk, ts: now_ms(), t0: Instant::now(), stage: ("pre", 0), marks: String::new(), waves: String::new(), tier: String::new(), seq: 0 }));
}

/// Pool `p`'s class on the coordinator (`make` the first time in a minute).
pub fn class(p: u32, make: impl FnOnce() -> u8) -> u8 {
    CLS.with(|c| {
        let v = &mut c.borrow_mut().1;
        if v.len() <= p as usize {
            v.resize(p as usize + 1, u8::MAX);
        }
        if v[p as usize] == u8::MAX {
            v[p as usize] = make();
        }
        v[p as usize]
    })
}

/// The recorded step's count `what` at length k: in the main tier (or the class named), all.
pub fn count(what: &'static str, k: usize, inside: usize, all: usize) {
    REC.with(|r| {
        if let Some(r) = r.borrow_mut().as_mut() {
            let _ = write!(r.tier, "{what}:{k}:{inside}:{all},");
        }
    });
}

pub fn recording() -> bool {
    REC.with(|r| r.borrow().is_some())
}

/// The coordinator enters stage `label` (k: the cycle length, or 0); waves started from here carry it.
pub fn at(label: &'static str, k: usize) {
    REC.with(|r| {
        if let Some(r) = r.borrow_mut().as_mut() {
            r.stage = (label, k as u8);
            let _ = write!(r.marks, "{label}:{k}:{},", us(r.t0));
        }
    });
}

/// `f` as stage `label`, then back to the stage before (a fire inside any stage).
pub fn within<R>(label: &'static str, f: impl FnOnce() -> R) -> R {
    let was = REC.with(|r| r.borrow().as_ref().map(|r| r.stage));
    let Some(was) = was else { return f() };
    at(label, 0);
    let v = f();
    at(was.0, was.1 as usize);
    v
}

pub struct Wave {
    t0: Instant,
    start: u64,
    label: (&'static str, u8),
    items: Mutex<Vec<[u64; 15]>>,
}

/// A wave of parallel work begins (on the coordinator; None unless it records a step).
pub fn wave() -> Option<Arc<Wave>> {
    REC.with(|r| r.borrow().as_ref().map(|r| Arc::new(Wave { t0: r.t0, start: us(r.t0), label: r.stage, items: Mutex::new(Vec::new()) })))
}

/// One item of a wave, on the thread running it: recorded when dropped.
pub struct Item<'a>(Option<(&'a Wave, u64, u64, u64)>);

pub fn item(w: &Option<Arc<Wave>>) -> Item<'_> {
    Item(w.as_deref().map(|w| {
        UNITS.with(|u| u.iter().for_each(|c| c.set(0)));
        (w, unsafe { libc::sched_getcpu() } as u64, us(w.t0), cpu_ns())
    }))
}

impl Drop for Item<'_> {
    fn drop(&mut self) {
        if let Some((w, cpu, s, c)) = self.0 {
            let u: [u64; 10] = UNITS.with(|u| std::array::from_fn(|k| u[k].get()));
            let mut row = [0u64; 15];
            row[..5].copy_from_slice(&[TID.with(|t| *t), cpu, s, us(w.t0), (cpu_ns() - c) / 1000]);
            row[5..].copy_from_slice(&u);
            w.items.lock().unwrap().push(row);
        }
    }
}

/// The wave ended (on the coordinator).
pub fn done(w: Option<Arc<Wave>>) {
    let Some(w) = w else { return };
    REC.with(|r| {
        if let Some(r) = r.borrow_mut().as_mut() {
            let end = us(r.t0);
            let items = w.items.lock().unwrap();
            let _ = write!(r.waves, "W\t{}\t{}\t{}\t{}\t{}\t{}\t{end}\t", r.ts, r.blk, r.seq, w.label.0, w.label.1, w.start);
            for (i, x) in items.iter().enumerate() {
                let _ = write!(r.waves, "{}{}", if i > 0 { ";" } else { "" }, x.map(|v| v.to_string()).join(":"));
            }
            r.waves.push('\n');
            r.seq += 1;
        }
    });
}

/// The step ended: its S row (`fields`, k=v pairs) and its waves go to the writer.
pub fn end(fields: &str) {
    let Some(r) = REC.with(|r| r.borrow_mut().take()) else { return };
    let mut s = SINK.lock().unwrap();
    let _ = writeln!(s, "S\t{}\t{}\t{fields}\twall={}\twaves={}\ttier={}\tmarks={}", r.ts, r.blk, us(r.t0), r.seq, r.tier, r.marks);
    s.push_str(&r.waves);
}

/// A step's S row fields: changed and block-moved pools; head (ms), step start (ms), budget, receipt step, round; and by
/// tier: `rtf=` the refresh's bounds by family and model (edges:us:samples:cap:certificate:curves us), `plans=` sent, at
/// the floor (wei), their net: main tier, all; `simus=` their plans' simulation us: main, all (`main`: a pool of the tier).
pub fn fields(st: &crate::search::Step, pools: [usize; 2], at: [u64; 5], floor: f64, main: &dyn Fn(u32) -> bool) -> String {
    let j = |v: &[u64]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",");
    let ju = |v: &[usize]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",");
    // (bounds by model: native, port, simulated; count and us)
    let mut rt = [0u64; 6];
    for ((_, m), v) in &st.rt {
        let k = match m { b'n' => 0, b'p' => 1, _ => 2 };
        (rt[k], rt[3 + k]) = (rt[k] + v[0], rt[3 + k] + v[1]);
    }
    let rtf = st.rt.iter().map(|((f, m), v)| format!("{f:?}{}:{}:{}:{}:{}:{}:{}", *m as char, v[0], v[1], v[3], v[4], v[5], v[6])).collect::<Vec<_>>().join(",");
    let (mut pl, mut sim) = ([0f64; 6], [0u64; 2]);
    for o in &st.opps {
        let (inside, net) = (o.path.iter().all(|x| main(x.0)), o.eth - o.cost);
        (sim[0], sim[1]) = (sim[0] + if inside { o.sim_us } else { 0 }, sim[1] + o.sim_us);
        for (k, on) in [(0, o.send), (1, net >= floor)] {
            (pl[k], pl[3 + k]) = (pl[k] + (on && inside) as u8 as f64, pl[3 + k] + on as u8 as f64);
        }
        (pl[2], pl[5]) = (pl[2] + if net >= floor && inside { net } else { 0.0 }, pl[5] + if net >= floor { net } else { 0.0 });
    }
    format!("moved={}\treal={}\thead={}\tstart={}\tbudget={}\trcpt={}\tround={}\tstep={}\trefresh={}\tsearch={}\teval={}\ttref={}\ttlen={}\ttcand={}\ttprice={}\ttproof={}\trefreshed={}\tbounded={}\tcached={}\ttold={}\tdeferred={}\trf={}\trfus={}\trt={}\tvisited={}\tcands={}\tc3={}\txcut={}\tpcut={}\ttight={}\tevaluated={}\tev={}\tsim={}\tevt={}\topps={}\tfired={}\tearly={}\tcov={}\ttx={}\trtf={rtf}\tplans={:.0},{:.0},{:.0},{:.0},{:.0},{:.0}\tsimus={},{}",
        pools[0], pools[1], at[0], at[1], at[2], at[3], at[4], st.t[4], st.t[0], st.t[2], st.t[3], j(&st.t_ref), j(&st.t_len), st.t_cand, st.t_price, st.t_proof,
        st.refreshed, st.bounded, st.cached, st.told, st.deferred.len(), ju(&st.rf), j(&st.rf_us), j(&rt), st.visited, st.cands, ju(&st.c3), st.xcut, st.pcut, st.tight,
        st.evaluated, j(&[st.ev[0][0], st.ev[1][0], st.ev[2][0], st.ev[0][1], st.ev[1][1], st.ev[2][1]]), j(&st.sim), j(&st.evt), st.opps.len(),
        st.opps.iter().filter(|o| o.fired > 0).count(), j(&st.early), ju(&st.cov), ju(&st.tx), pl[0], pl[1], pl[2], pl[3], pl[4], pl[5], sim[0], sim[1])
}

/// A row from any thread (M1's), when on.
pub fn line(row: &str) {
    if ON.load(Relaxed) {
        let mut s = SINK.lock().unwrap();
        s.push_str(row);
        s.push('\n');
    }
}

fn sample(prev: &mut HashMap<u64, [u64; 3]>, cpus: &mut Vec<[u64; 8]>, out: &mut String) {
    let ts = now_ms();
    let Ok(dir) = std::fs::read_dir("/proc/self/task") else { return };
    let mut seen = HashMap::new();
    for d in dir.flatten() {
        let Some(tid) = d.file_name().to_str().and_then(|t| t.parse::<u64>().ok()) else { continue };
        let p = d.path();
        let (Ok(ss), Ok(st), Ok(sv)) = (std::fs::read_to_string(p.join("schedstat")), std::fs::read_to_string(p.join("stat")), std::fs::read_to_string(p.join("status"))) else { continue };
        let v: Vec<u64> = ss.split_whitespace().filter_map(|x| x.parse().ok()).collect();
        if v.len() < 3 {
            continue;
        }
        let now = [v[0], v[1], v[2]];
        let was = prev.get(&tid).copied();
        seen.insert(tid, now);
        // (a thread's first sample is its baseline)
        let Some(was) = was else { continue };
        // (stat: the name in parentheses may hold spaces; the fields after it from 3 on)
        let (name, rest) = match (st.find('('), st.rfind(')')) {
            (Some(a), Some(b)) => (st[a + 1..b].replace(['\t', ' '], "_"), &st[b + 2..]),
            _ => continue,
        };
        let f: Vec<&str> = rest.split(' ').collect();
        let g = |i: usize| f.get(i - 3).copied().unwrap_or("-");
        let allowed = sv.lines().find_map(|l| l.strip_prefix("Cpus_allowed_list:")).map_or("-", str::trim);
        let _ = writeln!(out, "T\t{ts}\t{tid}\t{name}\t{}\t{}\t{}\t{allowed}\t{}\t{}\t{}", g(39), g(41), g(19), (now[0] - was[0]) / 1000, (now[1] - was[1]) / 1000, now[2] - was[2]);
    }
    *prev = seen;
    if let Ok(stat) = std::fs::read_to_string("/proc/stat") {
        let rows: Vec<[u64; 8]> = stat.lines().filter(|l| l.starts_with("cpu") && !l.starts_with("cpu ")).map(|l| {
            let v: Vec<u64> = l.split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
            std::array::from_fn(|i| v.get(i).copied().unwrap_or(0))
        }).collect();
        for (c, now) in rows.iter().enumerate() {
            let Some(was) = cpus.get(c).copied() else { break };
            let _ = writeln!(out, "C\t{ts}\t{c}\t{}", (0..8).map(|i| (now[i] - was[i]).to_string()).collect::<Vec<_>>().join("\t"));
        }
        *cpus = rows;
    }
}

/// The writer: idle class on the background CPUs, appends what the hooks left every 200 ms and, while on, the thread and
/// CPU rows each minute.
pub fn start(path: String) {
    let _ = std::thread::Builder::new().name("prof".into()).spawn(move || {
        if !crate::search::background(true) {
            crate::search::idle_class();
        }
        let (mut prev, mut cpus, mut minute) = (HashMap::new(), Vec::new(), 0u64);
        loop {
            std::thread::sleep(std::time::Duration::from_millis(200));
            let mut out = std::mem::take(&mut *SINK.lock().unwrap());
            if !ON.load(Relaxed) {
                prev.clear();
                cpus.clear();
                minute = 0;
            } else if now_ms() / 60_000 != minute {
                minute = now_ms() / 60_000;
                sample(&mut prev, &mut cpus, &mut out);
            }
            if !out.is_empty() {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
                    let _ = f.write_all(out.as_bytes());
                }
            }
        }
    });
}

#[cfg(test)]
pub fn drain() -> String {
    std::mem::take(&mut *SINK.lock().unwrap())
}
