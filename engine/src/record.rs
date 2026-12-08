//! Optional recorder for RPC responses M1 already fetched. One writer owns the disk budget.
use super::{Arc, Value, receipt_batch};
use flate2::{Compression, write::GzEncoder};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};

pub static RAW: AtomicBool = AtomicBool::new(false);
const CAP: u64 = 3_000_000_000;
pub type Raw = (Value, Value, Value); // original header and prestateTracer result
pub struct Row {
    pub n: u64,
    pub raw: Raw,
    pub receipts: Arc<Vec<Value>>,
    pub seed: Vec<super::Slot>,
}
// Retain byte buffers already known to M2. File encoding runs on the recorder thread.
type Catalog = std::collections::HashMap<super::Address, alloy_primitives::Bytes>;
static CODES: std::sync::Mutex<(u64, u64, Option<Arc<Catalog>>)> =
    std::sync::Mutex::new((0, 0, None));

pub fn catalog(request: u64, block: u64, layouts: &super::ReceiptLayouts, search: &super::Search) {
    let mut saved = CODES.lock().unwrap();
    if saved.0 == request {
        return;
    }
    let codes = (request != 0).then(|| {
        let reference = alloy_primitives::address!("28db1f2ecc4dc0e1c9e4a4a7c7e18c6eca246778");
        Arc::new(
            layouts
                .iter()
                .map(|(_, a)| *a)
                .chain([reference])
                .filter_map(|a| search.code.get(&a).map(|v| (a, v.1.original_bytes())))
                .collect(),
        )
    });
    *saved = (request, block, codes);
}

fn link_snapshot(source: &Path, dest: &Path, left: &mut u64) -> bool {
    if fs::hard_link(source, dest).is_err() {
        return false;
    }
    if let Ok(m) = dest.metadata()
        && m.len() <= *left
    {
        *left -= m.len();
        return true;
    }
    let _ = fs::remove_file(dest);
    false
}

struct Budget {
    file: fs::File,
    left: u64,
}
impl Write for Budget {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.len() as u64 > self.left {
            return Err(io::Error::other("3 GB capture limit"));
        }
        let n = self.file.write(b)?;
        self.left -= n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
fn used(dir: &Path) -> io::Result<u64> {
    let mut size = 0u64;
    for f in fs::read_dir(dir)? {
        let f = f?;
        let t = f.file_type()?;
        size = size.saturating_add(if t.is_dir() {
            used(&f.path())?
        } else {
            f.metadata()?.len()
        });
    }
    Ok(size)
}

#[derive(serde::Serialize)]
struct Wire<'a> {
    header: &'a Value,
    receipts: &'a [Value],
    trace: &'a Value,
    l1_price: &'a Value,
    seed: &'a [super::Slot],
}
fn save(root: &Path, n: u64, rx: mpsc::Receiver<Row>, cap: u64) -> io::Result<String> {
    let mut left = cap.saturating_sub(used(root)?).saturating_sub(4096);
    let mut first = None;
    let mut parent = String::new();
    let mut dir = PathBuf::new();
    let mut chunk = None;
    let mut count = 0u64;
    let mut snapshots = [false; 2];
    for row in rx {
        let (header, trace, price) = &row.raw;
        let tx = trace
            .as_array()
            .ok_or_else(|| io::Error::other("trace array missing"))?;
        if tx.iter().any(|v| {
            v.get("error").is_some()
                || !v["result"]["pre"].is_object()
                || !v["result"]["post"].is_object()
        }) || !receipt_batch(row.n, header, &row.receipts)
            || tx.len() != row.receipts.len()
            || tx
                .iter()
                .zip(row.receipts.iter())
                .any(|(t, r)| t.get("txHash").is_some_and(|h| h != &r["transactionHash"]))
        {
            return Err(io::Error::other("mixed block responses"));
        }
        let start = *first.get_or_insert(row.n);
        if row.n != start + count || count > 0 && header["parentHash"].as_str() != Some(&parent) {
            return Err(io::Error::other("capture discontinuity"));
        }
        parent = header["hash"].as_str().unwrap().to_owned();
        if count == 0 {
            dir = root.join(format!(
                "{start}-{}",
                start
                    .checked_add(n - 1)
                    .ok_or_else(|| io::Error::other("height overflow"))?
            ));
            fs::create_dir(&dir)?;
            if let Some(parent) = root.parent() {
                for (i, file) in ["graph.bin", "class.bin"].iter().enumerate() {
                    snapshots[i] =
                        link_snapshot(&parent.join("state").join(file), &dir.join(file), &mut left);
                }
            }
        }
        if chunk.is_none() {
            let path = dir.join(format!("blocks-{}.jsonl.gz", row.n));
            let temp = path.with_extension("gz.part");
            let file = fs::File::create_new(&temp)?;
            chunk = Some((
                GzEncoder::new(Budget { file, left }, Compression::fast()),
                temp,
                path,
            ));
        }
        let (gzip, _, _) = chunk.as_mut().unwrap();
        serde_json::to_writer(
            &mut *gzip,
            &Wire {
                header,
                receipts: &row.receipts,
                trace,
                l1_price: price,
                seed: &row.seed,
            },
        )?;
        gzip.write_all(b"\n")?;
        count += 1;
        if count % 1000 == 0 || count == n {
            let (gzip, temp, path) = chunk.take().unwrap();
            let end = gzip.finish()?;
            end.file.sync_data()?;
            left = end.left;
            fs::rename(temp, path)?;
        }
        if count == n {
            let codes = {
                let (request, height, codes) = &*CODES.lock().unwrap();
                if *request == n {
                    codes.clone().map(|c| (*height, c))
                } else {
                    None
                }
            };
            let mut code_height = None;
            if let Some((height, codes)) = codes {
                let part = dir.join("codes.part");
                let mut writer = Budget {
                    file: fs::File::create_new(&part)?,
                    left,
                };
                if serde_json::to_writer(&mut writer, &*codes).is_ok() {
                    writer.flush()?;
                    fs::rename(part, dir.join("codes.json"))?;
                    code_height = Some(height);
                } else {
                    fs::remove_file(part)?;
                }
            }
            let tmp = dir.join("complete.part");
            fs::write(
                &tmp,
                serde_json::to_vec(
                    &serde_json::json!({"first":start,"last":row.n,"blocks":count,"last_hash":parent,"graph_snapshot":snapshots[0],"class_snapshot":snapshots[1],"code_snapshot_height":code_height}),
                )?,
            )?;
            fs::rename(tmp, dir.join("complete.json"))?;
            return Ok(format!("saved {count} blocks in {}", dir.display()));
        }
    }
    Err(io::Error::other(format!(
        "incomplete after {count}/{n} blocks"
    )))
}

// Opening values for the capture reader. Read only known mirror slots before apply.
fn parent_words(g: &super::Graph, receipts: &[Value]) -> Vec<super::Slot> {
    use super::{B256, Fam, U256};
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut add = |a, k: U256| {
        let k = B256::from(k);
        let v = g.slots.get(&(a, k))?.0;
        if seen.insert((a, k)) {
            out.push((a, k, v));
        }
        Some(U256::from_be_bytes(v.0))
    };
    let pools: std::collections::HashSet<_> = receipts
        .iter()
        .flat_map(|r| g.touched(r))
        .map(|(_, p)| p)
        .collect();
    for p in pools {
        let q = &g.pools[p as usize];
        match q.fam {
            Fam::V2 => {
                add(q.addr, U256::from(8));
            }
            Fam::V3 => {
                if let Some(slot) = add(q.addr, U256::ZERO) {
                    let idx = ((slot >> 184usize) & U256::from(u16::MAX)).to::<u16>();
                    add(q.addr, U256::from(8 + u32::from(idx)));
                }
                add(q.addr, U256::from(4));
            }
            Fam::V4 => {
                let base = U256::from_be_bytes(
                    alloy_primitives::keccak256(
                        [q.id.0, B256::from(U256::from(6)).0].as_flattened(),
                    )
                    .0,
                );
                add(q.addr, base);
                add(q.addr, base.wrapping_add(U256::from(3)));
            }
            _ => {}
        }
    }
    out
}

#[derive(Default)]
pub struct Recorder {
    seen: Option<u64>,
    tx: Option<mpsc::SyncSender<Row>>,
    worker: Option<thread::JoinHandle<io::Result<String>>>,
    left: u64,
    next: u64,
}
impl Recorder {
    pub fn poll(&mut self, log: &mut impl Write) {
        if self.worker.as_ref().is_some_and(|w| w.is_finished()) {
            self.tx = None;
            RAW.store(false, Ordering::Release);
            let r = self
                .worker
                .take()
                .unwrap()
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("writer panic")));
            let _ = writeln!(log, "{} record {r:?}", super::ms());
        }
    }
    pub fn configure(
        &mut self,
        root: &Path,
        n: u64,
        first: impl FnOnce() -> u64,
        log: &mut impl Write,
    ) {
        self.poll(log);
        if Some(n) == self.seen {
            return;
        }
        self.tx = None;
        RAW.store(false, Ordering::Release);
        if self.worker.is_some() {
            return;
        }
        self.seen = Some(n);
        if n == 0 && !root.is_dir() {
            return;
        }
        let setup = (|| -> io::Result<()> {
            fs::create_dir_all(root)?;
            let latch = root.join(".request");
            if n != 0 && fs::read_to_string(&latch).ok().as_deref() == Some(&n.to_string()) {
                return Ok(());
            }
            let tmp = root.join(".request.part");
            fs::write(&tmp, n.to_string())?;
            fs::rename(tmp, latch)?;
            if n > 0 {
                let (tx, rx) = mpsc::sync_channel(4);
                let dir = root.to_owned();
                self.worker = Some(thread::Builder::new().name("block-recorder".into()).spawn(
                    move || {
                        crate::search::background(true);
                        save(&dir, n, rx, CAP)
                    },
                )?);
                self.tx = Some(tx);
                self.left = n;
                RAW.store(true, Ordering::Release);
                self.next = first();
                let _ = writeln!(
                    log,
                    "{} record armed for {n} blocks from {}",
                    super::ms(),
                    self.next
                );
            }
            Ok(())
        })();
        if let Err(e) = setup {
            let _ = writeln!(log, "{} record setup failed {e}", super::ms());
        }
    }
    pub fn push(
        &mut self,
        g: &super::Graph,
        n: u64,
        raw: Option<Raw>,
        receipts: &Arc<Vec<Value>>,
        log: &mut impl Write,
    ) {
        let Some(tx) = &self.tx else { return };
        if n < self.next {
            return;
        }
        let ok = n == self.next
            && match raw {
                Some(raw) => tx
                    .try_send(Row {
                        n,
                        raw,
                        receipts: receipts.clone(),
                        seed: parent_words(g, receipts),
                    })
                    .is_ok(),

                _ => false,
            };
        self.next = self.next.saturating_add(1);
        if ok {
            self.left -= 1;
        } else {
            let _ = writeln!(
                log,
                "{} record stopped at {n}: missing raw response or writer unavailable",
                super::ms()
            );
        }
        if !ok || self.left == 0 {
            self.tx = None;
            RAW.store(false, Ordering::Release);
        }
    }
}
