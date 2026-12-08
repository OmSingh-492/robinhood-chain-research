//! Keep venue reporting independent of the canonical block thread.
use alloy_primitives::Address;
use serde_json::json;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicU64, Ordering},
};
use std::thread;

const LIMIT: usize = 300;
type Rank = (u64, Address);
struct Snapshot {
    epoch: u64,
    revision: u64,
    top: Vec<Rank>,
}
#[derive(Default)]
struct Pending {
    latest: Option<Snapshot>,
    closed: bool,
}
type Wake = Arc<(Mutex<Pending>, Condvar)>;

pub(super) struct UnknownReport {
    counts: HashMap<Address, u64>,
    top: BTreeSet<Rank>,
    unsent: Option<Snapshot>,
    epoch: u64,
    revision: Arc<AtomicU64>,
    wake: Wake,
}

impl UnknownReport {
    pub(super) fn new(directory: impl AsRef<Path>, url: &str) -> Self {
        let url = url.to_owned();
        let path = directory.as_ref().join("unknown.tsv");
        let wake: Wake = Arc::default();
        let revision = Arc::new(AtomicU64::new(0));
        let (work, ticket) = (wake.clone(), revision.clone());
        thread::Builder::new()
            .name("unknown-venues".into())
            .spawn(move || {
                crate::search::background(true);
                let rpc = crate::graph::Rpc::new(&url);
                serve(work, ticket, path, move |address| {
                    rpc.call("eth_getCode", json!([address, "latest"]))
                        .ok()
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .unwrap_or_default()
                });
            })
            .expect("unknown venue report worker");
        Self {
            counts: HashMap::new(),
            top: BTreeSet::new(),
            unsent: None,
            epoch: 0,
            revision,
            wake,
        }
    }
    pub(super) fn observe(&mut self, address: Address) {
        let count = self.counts.entry(address).or_default();
        let previous = (*count, address);
        *count += 1;
        let rank = (*count, address);
        // Most reports fit in their entirety. Only maintain a leaderboard once
        // the cap actually cuts off candidates.
        if self.top.is_empty() {
            if self.counts.len() <= LIMIT {
                return;
            }
            self.top.extend(self.counts.iter().map(|(&a, &n)| (n, a)));
            self.top.pop_first();
            return;
        }
        // An address below the last retained rank cannot displace anyone yet.
        if self.top.len() == LIMIT && rank <= *self.top.first().unwrap() {
            return;
        }
        self.top.remove(&previous);
        self.top.insert(rank);
        if self.top.len() > LIMIT {
            self.top.pop_first();
        }
    }
    pub(super) fn reset(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.revision.fetch_add(1, Ordering::AcqRel);
        self.counts.clear();
        self.top.clear();
        self.unsent = None;
    }
    pub(super) fn request(&mut self) {
        let top = if self.top.is_empty() {
            self.counts.iter().map(|(&a, &n)| (n, a)).collect()
        } else {
            self.top.iter().copied().collect()
        };
        self.unsent = Some(Snapshot {
            epoch: self.epoch,
            revision: self.revision.fetch_add(1, Ordering::AcqRel).wrapping_add(1),
            top,
        });
        self.flush();
    }
    pub(super) fn flush(&mut self) {
        if self.unsent.is_none() {
            return;
        }
        // A worker preempted inside its mailbox also cannot stall M1. Retry on
        // the next ordinary loop, even if no new venue appears.
        if let Ok(mut pending) = self.wake.0.try_lock() {
            pending.latest = self.unsent.take();
            self.wake.1.notify_one();
        }
    }
}

impl Drop for UnknownReport {
    fn drop(&mut self) {
        self.wake.0.lock().unwrap().closed = true;
        self.wake.1.notify_one();
    }
}

fn serve(
    wake: Wake,
    revision: Arc<AtomicU64>,
    path: PathBuf,
    mut code: impl FnMut(Address) -> String,
) {
    let temp = path.with_extension(format!("tsv.{}.tmp", std::process::id()));
    let mut cached = HashMap::new();
    let mut last_epoch = 0;
    loop {
        let mut snap = {
            let mut pending = wake.0.lock().unwrap();
            while pending.latest.is_none() && !pending.closed {
                pending = wake.1.wait(pending).unwrap();
            }
            let Some(report) = pending.latest.take() else {
                return;
            };
            report
        };
        snap.top.sort_unstable_by(|x, y| y.cmp(x));
        if snap.epoch != last_epoch {
            cached.clear();
            last_epoch = snap.epoch;
        }
        let render = || -> io::Result<()> {
            if revision.load(Ordering::Acquire) != snap.revision {
                return Ok(());
            }
            let mut out = BufWriter::new(File::create(&temp)?);
            for (n, a) in snap.top {
                if revision.load(Ordering::Acquire) != snap.revision {
                    return Ok(());
                }
                let kind = cached.entry(a).or_insert_with(|| {
                    let raw = code(a);
                    if raw.len() <= 2 {
                        "eoa".to_string()
                    } else if raw.starts_with("0xef0100") {
                        "eip7702".to_string()
                    } else {
                        format!("contract {}", raw.len() / 2 - 1)
                    }
                });
                writeln!(out, "{a}\t{n}\t{kind}")?;
            }
            out.flush()?;
            if revision.load(Ordering::Acquire) == snap.revision {
                fs::rename(&temp, &path)?
            }
            Ok(())
        };
        if let Err(e) = render() {
            eprintln!("unknown venue report: {e}");
        }
        // Cancellation and write errors leave the previous complete report visible.
        let _ = fs::remove_file(&temp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    fn address(n: u64) -> Address {
        let mut raw = [0; 20];
        raw[12..].copy_from_slice(&n.to_be_bytes());
        Address::from(raw)
    }
    fn offline() -> UnknownReport {
        UnknownReport {
            counts: Default::default(),
            top: Default::default(),
            unsent: None,
            epoch: 0,
            revision: Default::default(),
            wake: Default::default(),
        }
    }
    #[test]
    fn a_preempted_owner_cannot_block_a_report_request() {
        let mut r = offline();
        let wake = r.wake.clone();
        let guard = wake.0.lock().unwrap();
        r.observe(address(1));
        r.request();
        r.observe(address(1));
        r.request();
        assert!(r.unsent.is_some());
        drop(guard);
        r.flush();
        assert_eq!(
            wake.0.lock().unwrap().latest.take().unwrap().top,
            vec![(2, address(1))]
        );
    }
    #[test]
    fn bounded_rank_matches_full_sort_with_ties_and_promotions() {
        let mut r = offline();
        let mut reference = HashMap::new();
        let mut x = 7249067u64;
        for n in 0..220_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let a = address(if n % 7 == 0 { x % 137 } else { x % 50_000 });
            r.observe(a);
            *reference.entry(a).or_insert(0u64) += 1;
            if n % 10000 == 0 || n == 219999 {
                let mut expected: Vec<_> = reference.iter().map(|(&a, &n)| (n, a)).collect();
                expected.sort_unstable_by(|x, y| y.cmp(x));
                expected.truncate(300);
                r.request();
                let mut got = r.wake.0.lock().unwrap().latest.take().unwrap().top;
                got.sort_unstable_by(|x, y| y.cmp(x));
                assert_eq!(got, expected);
            }
        }
        r.reset();
        r.request();
        assert!(
            r.wake
                .0
                .lock()
                .unwrap()
                .latest
                .take()
                .unwrap()
                .top
                .is_empty()
        );
    }
    #[test]
    fn blocked_rpc_leaves_m1_free_and_publishes_latest_complete_file() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let pause = Duration::from_secs(3);
        let (entered, at_rpc) = mpsc::sync_channel(0);
        let (release, gate) = mpsc::sync_channel(0);
        let (a, b, c) = (address(3), address(2), address(1));
        let server = thread::spawn(move || {
            for (idx, (who, code)) in [
                (a, "0x1234"),
                (a, "0xef010077"),
                (b, "0x"),
                (c, "0xdeadbeef"),
            ]
            .into_iter()
            .enumerate()
            {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                let mut len = 0;
                loop {
                    line.clear();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        len = v.trim().parse::<usize>().unwrap();
                    }
                }
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(req["method"], "eth_getCode");
                assert_eq!(req["params"], json!([who, "latest"]));
                if idx == 0 {
                    entered.send(()).unwrap();
                    gate.recv_timeout(pause).unwrap();
                }
                let reply =
                    serde_json::to_vec(&json!({"jsonrpc":"2.0","id":req["id"],"result":code}))
                        .unwrap();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",reply.len()).unwrap();
                stream.write_all(&reply).unwrap();
            }
        });
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("unknown-report-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let output = dir.join("unknown.tsv");
        fs::write(&output, "previous complete report\n").unwrap();
        let mut r = UnknownReport::new(&dir, &url);
        r.observe(a);
        r.request();
        let until = Instant::now() + pause;
        while at_rpc.try_recv().is_err() {
            assert!(Instant::now() < until);
            r.flush();
            thread::yield_now();
        }
        for n in 0..50_000 {
            r.observe(address(n));
            if n % 1000 == 0 {
                r.request();
            }
        }
        r.reset();
        for k in [a, b, c, a, b, a] {
            r.observe(k);
        }
        r.request();
        assert_eq!(
            fs::read_to_string(&output).unwrap(),
            "previous complete report\n"
        );
        release.send(()).unwrap();
        let until = Instant::now() + pause;
        while !server.is_finished() {
            assert!(Instant::now() < until);
            r.flush();
            thread::sleep(Duration::from_millis(1));
        }
        server.join().unwrap();
        let wait = |r: &mut UnknownReport, expected: String| {
            let until = Instant::now() + pause;
            while fs::read_to_string(&output).unwrap() != expected {
                assert!(Instant::now() < until);
                r.flush();
                thread::sleep(Duration::from_millis(5));
            }
        };
        wait(
            &mut r,
            format!("{a}\t3\teip7702\n{b}\t2\teoa\n{c}\t1\tcontract 4\n"),
        );
        // The server is gone; repeated addresses retain their previously resolved kind.
        r.observe(b);
        r.request();
        wait(
            &mut r,
            format!("{a}\t3\teip7702\n{b}\t3\teoa\n{c}\t1\tcontract 4\n"),
        );
        drop(r);
        fs::remove_dir_all(dir).unwrap();
    }
}
