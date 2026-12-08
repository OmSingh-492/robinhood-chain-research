//! Keep enough of the local canonical subscription to reject prefetched siblings.
//! The numbered canonical store decides whether a conflicting or delayed notice is real.
use alloy_primitives::B256;
use serde_json::{Value,json};
use std::collections::VecDeque;
use std::sync::{Mutex,atomic::{AtomicU64,Ordering}};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tip { pub n: u64, pub hash: B256, pub parent: B256 }
impl Tip {
    fn number(v:&Value) -> Option<u64> { u64::from_str_radix(v["number"].as_str()?.strip_prefix("0x")?,16).ok() }
    pub fn parse(v:&Value) -> Option<Self> {
        Some(Self { n:Self::number(v)?,
            hash:v["hash"].as_str()?.parse().ok()?, parent:v["parentHash"].as_str()?.parse().ok()? })
    }
}

#[derive(Default)]
pub struct Heads {
    recent: Mutex<VecDeque<(u64,Tip)>>,
    sequence: AtomicU64,
    revision: AtomicU64,
    last_notice: AtomicU64,
}

impl Heads {
    pub fn sequence(&self) -> u64 { self.sequence.load(Ordering::Acquire) }
    pub fn revision(&self) -> u64 { self.revision.load(Ordering::Acquire) }
    pub fn silence(&self, now:u64) -> bool { now.saturating_sub(self.last_notice.load(Ordering::Relaxed)) >= 1000 }
    pub fn invalidate(&self) { self.revision.fetch_add(1,Ordering::AcqRel); }
    pub fn notice(&self, header:&Value, now:u64) -> Option<u64> {
        if let Some(head)=Tip::parse(header) {
            self.observe(head,now);
            return Some(head.n);
        }
        // Preserve a legacy height-only notification, but independently check its branch.
        let n=Tip::number(header)?;
        self.invalidate();
        Some(n)
    }
    pub fn observe(&self, head:Tip, now:u64) {
        let mut seen=self.recent.lock().unwrap();
        if let Some(&(_,last))=seen.back() {
            if last==head {return}
            if last.n.checked_add(1)!=Some(head.n) || head.parent!=last.hash { self.invalidate(); }
        }
        self.last_notice.store(now,Ordering::Relaxed);
        let sequence=self.sequence.fetch_add(1,Ordering::AcqRel)+1;
        seen.push_back((sequence,head));
        if seen.len()>16 {seen.pop_front();}
    }
    /// The hash last announced for height n, while kept.
    pub fn hash_of(&self, n:u64) -> Option<B256> {
        self.recent.lock().unwrap().iter().rev().find(|(_,h)| h.n==n).map(|(_,h)| h.hash)
    }
    pub fn conflicts(&self, n:u64, hash:B256) -> bool {
        self.recent.lock().unwrap().iter().rev().find(|(_,h)| h.n==n).is_some_and(|(_,h)|h.hash!=hash)
    }
    pub fn verified(&self, checked:u64, before:u64, canonical:Tip) -> bool {
        let mut seen=self.recent.lock().unwrap();
        if self.revision()!=checked {return false}
        // A delayed orphan may have triggered this check. Trust the independent
        // head and keep only contiguous successors announced during the RPC.
        let mut keep=VecDeque::from([(before,canonical)]);
        for &(sequence,notice) in seen.iter().filter(|(sequence,h)|*sequence>before && h.n>canonical.n) {
            let last=keep.back().unwrap().1;
            if last.n.checked_add(1)==Some(notice.n) && last.hash==notice.parent {keep.push_back((sequence,notice));}
        }
        *seen=keep;
        true
    }
}

/// Return a canonical reload height only if the current applied anchor was displaced.
pub fn reload_at(applied:(u64,B256), head:Tip, numbered:impl FnOnce(u64)->Option<B256>) -> Option<Option<u64>> {
    let (n,h)=applied;
    if head.n<n {return Some(Some(head.n))}
    let current=if head.n==n {head.hash} else {numbered(n)?};
    Some((current!=h).then_some(n))
}

pub fn verified_tip(rpc:&crate::graph::Rpc, applied:(u64,B256))->Option<(Tip,Option<u64>)> {
    let tip=Tip::parse(&rpc.call("eth_getBlockByNumber",json!(["latest",false])).ok()?)?;
    let reset=reload_at(applied,tip,|n|crate::canonical_checkpoint_hash(rpc,n))?;
    Some((tip,reset))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn h(n:u64, hash:u8, parent:u8)->Tip {Tip{n,hash:B256::repeat_byte(hash),parent:B256::repeat_byte(parent)}}
    #[test]
    fn same_height_lower_tip_duplicate_and_reconnect() {
        let x=Heads::default();let a=h(7,1,0);let b=h(7,4,0);let lower=h(6,0,8);
        x.observe(a,100);
        x.observe(a,110);assert_eq!(x.revision(),0);
        x.observe(b,120);assert_eq!(x.revision(),1);
        assert!(x.conflicts(7,a.hash));assert!(!x.conflicts(7,b.hash));
        assert_eq!(reload_at((7,a.hash),b,|_|panic!()),Some(Some(7)));
        x.observe(lower,130);assert!(!x.verified(1,0,b));
        assert_eq!(reload_at((7,b.hash),lower,|_|panic!()),Some(Some(6)));
        assert!(x.verified(2,x.sequence(),h(8,5,4))); // stale lower notice while current canonical advanced
        assert_eq!(reload_at((7,b.hash),h(8,5,4),|_|Some(b.hash)),Some(None));
        assert_eq!(reload_at((7,b.hash),h(8,9,2),|_|Some(a.hash)),Some(Some(7)));
        assert_eq!(reload_at((7,b.hash),h(8,9,2),|_|None),None);
        assert!(!x.silence(1129));assert!(x.silence(1130));
        x.invalidate();assert_eq!(x.revision(),3);
        assert_eq!(x.notice(&json!({"number":"0x8"}),1200),Some(8));assert_eq!(x.revision(),4);
        assert_eq!(x.notice(&json!({"result":"subscription id"}),1200),None);assert_eq!(x.revision(),4);
    }
    #[test]
    fn verify_preserves_notices_during_rpc_but_drops_reported_orphan() {
        let x=Heads::default();x.observe(h(7,1,0),1);x.observe(h(8,2,1),2);
        x.observe(h(9,3,2),3);
        assert!(x.verified(0,1,h(7,1,0)));assert!(x.conflicts(8,B256::ZERO));
        x.observe(h(9,4,2),4);assert!(x.verified(1,x.sequence(),h(9,3,2)));
        assert!(!x.conflicts(9,B256::repeat_byte(3)));assert!(x.conflicts(9,B256::repeat_byte(4)));
    }
    #[test]
    fn hash_of_gives_the_last_announced_hash_at_a_height() {
        let x=Heads::default();x.observe(h(7,1,0),1);x.observe(h(8,2,1),2);
        assert_eq!(x.hash_of(8),Some(B256::repeat_byte(2)));assert_eq!(x.hash_of(9),None);
        x.observe(h(8,5,1),3);assert_eq!(x.hash_of(8),Some(B256::repeat_byte(5)));
    }
}

#[cfg(test)]
#[test]
fn canonical_rpc_rewind_retry_and_stale_notification() {
    use crate::graph::{Graph,Rpc};
    use alloy_primitives::Address;
    use std::{io::{BufRead,BufReader,Read,Write},net::TcpListener};
    let header=|n:u64,k:u8|json!({"number":format!("0x{n:x}"),"hash":B256::repeat_byte(k),"parentHash":B256::repeat_byte(k-1)});
    let expected=vec![
        ("latest",header(13,9)),("latest",header(12,8)),
        ("latest",header(16,12)),("0xc",Value::Null),
        ("latest",header(16,12)),("0xc",header(12,8)),
        ("latest",header(16,12)),("0xc",header(12,10)),
    ];
    let listen=TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let rpc=Rpc::new(&format!("http://{}",listen.local_addr().unwrap()));
    std::thread::scope(|sc| {
        let worker=sc.spawn(||{
            for (tag,result) in expected {
                let (mut stream,_)=listen.accept().unwrap();
                let mut br=BufReader::new(&stream);let mut line=String::new();let mut len=0usize;
                loop {
                    line.clear();br.read_line(&mut line).unwrap();if line=="\r\n"{break}
                    if let Some((k,v))=line.split_once(':') && k.eq_ignore_ascii_case("content-length"){len=v.trim().parse().unwrap();}
                }
                let mut wire=vec![0;len];br.read_exact(&mut wire).unwrap();
                let req:Value=serde_json::from_slice(&wire).unwrap();
                assert_eq!(req["method"],"eth_getBlockByNumber");assert_eq!(req["params"],json!([tag,false]));
                let body=serde_json::to_vec(&json!({"jsonrpc":"2.0","id":req["id"],"result":result})).unwrap();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        let mut graph=Graph::default();
        let addr=Address::repeat_byte(1);let k=B256::repeat_byte(2);
        graph.block=13;graph.settle(13,addr,k,B256::repeat_byte(3));
        let (_,same)=verified_tip(&rpc,(13,B256::repeat_byte(7))).unwrap();
        assert_eq!(same,Some(13));graph.reset(same.unwrap());assert!(graph.slots.is_empty());
        let (low,rewind)=verified_tip(&rpc,(13,B256::repeat_byte(9))).unwrap();
        assert_eq!(rewind,Some(12));graph.reset(rewind.unwrap());assert_eq!(graph.block,12);
        graph.settle(12,addr,k,B256::repeat_byte(8));
        assert!(verified_tip(&rpc,(12,low.hash)).is_none()); // partial canonical store; leave warm state intact
        assert_eq!(verified_tip(&rpc,(12,low.hash)).unwrap().1,None);
        assert!(graph.slots.contains_key(&(addr,k)));
        assert_eq!(verified_tip(&rpc,(12,low.hash)).unwrap().1,Some(12));
        worker.join().unwrap();
    });
}
