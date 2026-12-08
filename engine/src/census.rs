use alloy_primitives::{Address, B256, U256, address, b256};
use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const TRANSFER: B256 = b256!("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
const DEPOSIT: B256 = b256!("e1fffcc4923d04b559f4d29a8bfc6cda04eb5b0d3c460751c2402c5c5cc9109c");
const WITHDRAWAL: B256 = b256!("7fcf532c15f0a6db0bd6d0e038bea71d30d808c7d98cb3bf7268a95bf5081b65");
const WETH: Address = crate::graph::WETH;
const CHUNK: u64 = 20_000;

#[derive(Default)]
struct St {
    n: u64,
    q: u64,
    first: u64,
    last: u64,
    tx: u32,
    ev: Vec<(B256, u64)>,
}

fn unsnappy(s: &[u8], out: &mut Vec<u8>) -> Option<()> {
    out.clear();
    let (mut i, mut n, mut sh) = (0usize, 0usize, 0);
    loop {
        let b = *s.get(i)?;
        i += 1;
        n |= ((b & 0x7f) as usize) << sh;
        sh += 7;
        if b < 0x80 {
            break;
        }
    }
    out.reserve(n);
    while i < s.len() {
        let tag = s[i];
        i += 1;
        let (len, off) = match tag & 3 {
            0 => {
                let mut l = (tag >> 2) as usize;
                if l >= 60 {
                    l = s.get(i..i + l - 59)?.iter().rev().fold(0, |a, &x| a << 8 | x as usize);
                    i += (tag >> 2) as usize - 59;
                }
                out.extend_from_slice(s.get(i..i + l + 1)?);
                i += l + 1;
                continue;
            }
            1 => {
                i += 1;
                (4 + ((tag >> 2) & 7) as usize, ((tag as usize >> 5) << 8) | *s.get(i - 1)? as usize)
            }
            2 => {
                i += 2;
                ((tag >> 2) as usize + 1, u16::from_le_bytes(s.get(i - 2..i)?.try_into().ok()?) as usize)
            }
            _ => {
                i += 4;
                ((tag >> 2) as usize + 1, u32::from_le_bytes(s.get(i - 4..i)?.try_into().ok()?) as usize)
            }
        };
        let st = out.len().checked_sub(off).filter(|_| off > 0)?;
        for k in 0..len {
            out.push(out[st + k]);
        }
    }
    (out.len() == n).then_some(())
}

fn be(b: &[u8]) -> usize {
    b.iter().fold(0, |a, &x| a << 8 | x as usize)
}

fn item(b: &[u8]) -> Option<(bool, &[u8], &[u8])> {
    let p = *b.first()? as usize;
    let (list, s, l) = match p {
        0..0x80 => return Some((false, &b[..1], &b[1..])),
        0x80..0xb8 => (false, 1, p - 0x80),
        0xb8..0xc0 => (false, p - 0xb6, be(b.get(1..p - 0xb6)?)),
        0xc0..0xf8 => (true, 1, p - 0xc0),
        _ => (true, p - 0xf6, be(b.get(1..p - 0xf6)?)),
    };
    Some((list, b.get(s..s + l)?, &b[s + l..]))
}

fn items(mut b: &[u8]) -> impl Iterator<Item = (bool, &[u8])> {
    std::iter::from_fn(move || {
        let (l, p, r) = item(b)?;
        b = r;
        Some((l, p))
    })
}

fn block(raw: &[u8], n: u64, out: &mut HashMap<Address, St>) -> Option<()> {
    let (_, rs, _) = item(raw)?;
    for (i, (_, r)) in items(rs).enumerate() {
        let (_, logs) = items(r).find(|x| x.0)?;
        let mut flow: Vec<(Address, Address, U256, U256)> = vec![];
        let mut own: Vec<(Address, B256)> = vec![];
        let mut mv = |from: Address, to: Address, tok: Address, v: U256| {
            for (who, side) in [(to, true), (from, false)] {
                let k = match flow.iter().position(|x| x.0 == who && x.1 == tok) {
                    Some(k) => k,
                    None => {
                        flow.push((who, tok, U256::ZERO, U256::ZERO));
                        flow.len() - 1
                    }
                };
                if side { flow[k].2 = flow[k].2.saturating_add(v) } else { flow[k].3 = flow[k].3.saturating_add(v) }
            }
        };
        for (_, l) in items(logs) {
            let mut f = items(l);
            let (Some((_, a)), Some((_, ts)), Some((_, d))) = (f.next(), f.next(), f.next()) else { continue };
            let a = Address::from_slice(a.get(..20)?);
            let ts: Vec<B256> = items(ts).filter(|x| x.1.len() == 32).map(|x| B256::from_slice(x.1)).collect();
            let Some(&t0) = ts.first() else { continue };
            if !own.contains(&(a, t0)) {
                own.push((a, t0));
            }
            if d.len() < 32 {
                continue;
            }
            let v = U256::from_be_slice(&d[..32]);
            if t0 == TRANSFER && ts.len() == 3 {
                let (f, t) = (Address::from_word(ts[1]), Address::from_word(ts[2]));
                mv(if f.is_zero() { a } else { f }, if t.is_zero() { a } else { t }, a, v);
            } else if a == WETH && ts.len() == 2 && (t0 == DEPOSIT || t0 == WITHDRAWAL) {
                let u = Address::from_word(ts[1]);
                if t0 == DEPOSIT { mv(WETH, u, WETH, v) } else { mv(u, WETH, WETH, v) }
            }
        }
        let mut side: Vec<(Address, bool, bool)> = vec![];
        for (who, _, i, o) in &flow {
            let k = match side.iter().position(|x| x.0 == *who) {
                Some(k) => k,
                None => {
                    side.push((*who, false, false));
                    side.len() - 1
                }
            };
            side[k].1 |= i > o;
            side[k].2 |= o > i;
        }
        for (v, _, _) in side.into_iter().filter(|x| x.1 && x.2) {
            let ev: Vec<B256> = own.iter().filter(|x| x.0 == v).map(|x| x.1).collect();
            let s = out.entry(v).or_insert_with(|| St { first: n, ..Default::default() });
            (s.last, s.tx) = (n, i as u32);
            if ev.is_empty() { s.q += 1 } else { s.n += 1 }
            for t in ev {
                match s.ev.iter().position(|x| x.0 == t) {
                    Some(k) => s.ev[k].1 += 1,
                    None if s.ev.len() < 4 => s.ev.push((t, 1)),
                    None => {}
                }
            }
        }
    }
    Some(())
}

fn main() {
    let prefix = std::env::var("CENSUS_PREFIX").expect("Set CENSUS_PREFIX to the archive file prefix");
    let arg = |i: usize, d: u64| std::env::args().nth(i).and_then(|x| x.parse().ok()).unwrap_or(d);
    let idx = File::open(format!("{prefix}.cidx")).unwrap();
    let end = (idx.metadata().unwrap().len() / 6 - 1).min(arg(2, u64::MAX));
    let (from, threads, rate) = (arg(1, 22_207_817), arg(3, 4) as usize, arg(4, 100) << 20);
    let next = Arc::new(AtomicU64::new(from));
    let (read, done, bad) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let all: Arc<Mutex<HashMap<Address, St>>> = Arc::default();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let (next, read, done, bad, all) = (next.clone(), read.clone(), done.clone(), bad.clone(), all.clone());
            let idx = idx.try_clone().unwrap();
            let prefix = prefix.clone();
            thread::spawn(move || {
                let (mut files, mut raw, mut ent): (HashMap<u16, File>, Vec<u8>, Vec<u8>) = Default::default();
                loop {
                    let a = next.fetch_add(CHUNK, Relaxed);
                    if a >= end {
                        break;
                    }
                    let b = (a + CHUNK).min(end);
                    ent.resize(((b - a + 1) * 6) as usize, 0);
                    idx.read_exact_at(&mut ent, a * 6).unwrap();
                    let at = |k: usize| (u16::from_be_bytes([ent[k * 6], ent[k * 6 + 1]]), u32::from_be_bytes(ent[k * 6 + 2..k * 6 + 6].try_into().unwrap()) as u64);
                    let mut local: HashMap<Address, St> = HashMap::new();
                    let cnt = (b - a) as usize;
                    let mut k = 0usize;
                    while k < cnt {
                        let (f, o) = at(k);
                        let (j, f, o, end) = if at(k + 1).0 != f {
                            (k + 1, at(k + 1).0, 0, at(k + 1).1)
                        } else {
                            let mut j = k + 1;
                            while j < cnt && at(j + 1).0 == f {
                                j += 1;
                            }
                            (j, f, o, at(j).1)
                        };
                        while read.load(Relaxed) > rate * (t0.elapsed().as_millis() as u64) / 1000 {
                            thread::sleep(Duration::from_millis(20));
                        }
                        let mut buf = vec![0u8; (end - o) as usize];
                        if !files.contains_key(&f) {
                            files.clear();
                        }
                        files.entry(f).or_insert_with(|| File::open(format!("{prefix}.{f:04}.cdat")).unwrap()).read_exact_at(&mut buf, o).unwrap();
                        read.fetch_add(end - o, Relaxed);
                        for m in k..j {
                            let s = if m == k { 0 } else { (at(m).1 - o) as usize };
                            let e = (at(m + 1).1 - o) as usize;
                            if unsnappy(&buf[s..e], &mut raw).and_then(|_| block(&raw, a + m as u64, &mut local)).is_none() {
                                bad.fetch_add(1, Relaxed);
                            }
                        }
                        k = j;
                    }
                    done.fetch_add(b - a, Relaxed);
                    let mut g = all.lock().unwrap();
                    for (v, s) in local {
                        let e = g.entry(v).or_insert_with(|| St { first: s.first, ..Default::default() });
                        e.first = e.first.min(s.first);
                        if s.last >= e.last {
                            (e.last, e.tx) = (s.last, s.tx);
                        }
                        (e.n, e.q) = (e.n + s.n, e.q + s.q);
                        for (t, c) in s.ev {
                            match e.ev.iter().position(|x| x.0 == t) {
                                Some(k) => e.ev[k].1 += c,
                                None if e.ev.len() < 4 => e.ev.push((t, c)),
                                None => {}
                            }
                        }
                    }
                }
            })
        })
        .collect();
    while hs.iter().any(|h| !h.is_finished()) {
        thread::sleep(Duration::from_secs(1));
        if t0.elapsed().as_secs() % 60 == 0 {
            let s = t0.elapsed().as_secs().max(1);
            eprintln!("{}s blocks {} of {} read {} MiB ({} MiB/s) undecodable {} venues {}", s, done.load(Relaxed), end - from, read.load(Relaxed) >> 20, (read.load(Relaxed) >> 20) / s, bad.load(Relaxed), all.lock().unwrap().len());
        }
    }
    let g = all.lock().unwrap();
    let mut v: Vec<(&Address, &St)> = g.iter().collect();
    v.sort_by_key(|x| std::cmp::Reverse((x.1.n, x.1.q)));
    let mut o = std::io::BufWriter::new(File::create(format!("census_{from}_{end}.tsv")).unwrap());
    let mut q = std::io::BufWriter::new(File::create(format!("silent_{from}_{end}.tsv")).unwrap());
    for (a, s) in v {
        let ev: Vec<String> = s.ev.iter().map(|(t, c)| format!("{t}:{c}")).collect();
        if s.n > 0 {
            writeln!(o, "{a}\t{}\t{}\t{}\t{}\t{}\t{}", s.n, s.first, s.last, s.tx, ev.join(","), s.q).unwrap();
        } else if s.q > 0 {
            writeln!(q, "{a}\t{}\t{}\t{}\t{}", s.q, s.first, s.last, s.tx).unwrap();
        }
    }
    eprintln!("done blocks {} venues {} undecodable {}", end - from, g.len(), bad.load(Relaxed));
}
