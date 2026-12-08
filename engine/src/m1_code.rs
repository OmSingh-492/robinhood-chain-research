//! Account code that changes after the search first read it (owner, 2026-11-25). M1's packets carry storage words and
//! balances only, and the builder and M2 read an account's code once and hold it; but an EOA's code changes with any
//! type-4 transaction (EIP-7702), and a contract appears where an account was empty: five sends reverted through V4 pool
//! 0xb449db79, whose hook pays 0 ETH to an EOA delegated (after we held it as a plain EOA) to code that reverts unless
//! tx.origin is whitelisted. For each applied block, off M1's path (its own thread, after the hand-off): the authority of
//! every authorization of its type-4 transactions, the accounts it created or cleared (the packet's resets) and the
//! receipts' new contracts, each one's code read at that block and handed to the builder and M2 (`Ev::Code`): an account
//! they hold whose code moved is held anew, and the builder learns again every pool whose port was learned on its code
//! (`Search::code_moved`). Counted a minute (`M1 code: ...`).
use alloy_primitives::{Address, B256, U256, keccak256};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc;

/// [type-4 transactions, authorities, accounts created or cleared, codes read, codes moved (held, now other), blocks or
/// reads dropped (queue full, a read failed)]
pub static N: [AtomicU64; 6] = [const { AtomicU64::new(0) }; 6];

/// The minute's line (and the counts zeroed), with `lean`: the accounts M2 holds with an empty code or a delegation.
pub fn minute(lean: usize) -> String {
    let n: Vec<u64> = N.iter().map(|a| a.swap(0, Relaxed)).collect();
    format!("M1 code: type4 txs {}, authorities {}, code changed {}, creations {} | codes read {} dropped {} | held empty or delegated {lean}", n[0], n[1], n[4], n[2], n[3], n[5])
}

/// A block's receipts: the hashes of its type-4 transactions and the contracts its transactions created.
pub fn from_receipts(rec: &[Value]) -> (Vec<B256>, Vec<Address>) {
    let ty4 = rec.iter().filter(|r| r["type"].as_str() == Some("0x4")).filter_map(|r| r["transactionHash"].as_str()?.parse().ok()).collect();
    let made = rec.iter().filter_map(|r| r["contractAddress"].as_str()?.parse().ok()).collect();
    (ty4, made)
}

fn minimal(x: U256) -> Vec<u8> {
    x.to_be_bytes::<32>().into_iter().skip_while(|&b| b == 0).collect()
}

/// The signer of an EIP-7702 authorization: keccak256(0x05 || rlp([chain_id, address, nonce])) signed (y_parity, r, s).
/// None where the signature does not recover (such an authorization sets no code).
pub fn authority(chain_id: U256, address: Address, nonce: U256, y: u8, r: U256, s: U256) -> Option<Address> {
    let mut p = vec![];
    crate::exec::rlp(&mut p, &minimal(chain_id));
    crate::exec::rlp(&mut p, address.as_slice());
    crate::exec::rlp(&mut p, &minimal(nonce));
    let mut m = vec![0x05, 0xc0 + p.len() as u8];
    m.extend(p);
    let sig = k256::ecdsa::Signature::from_scalars(r.to_be_bytes::<32>(), s.to_be_bytes::<32>()).ok()?;
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(keccak256(&m).as_slice(), &sig, k256::ecdsa::RecoveryId::from_byte(y)?).ok()?;
    Some(Address::from_slice(&keccak256(&key.to_encoded_point(false).as_bytes()[1..])[12..]))
}

/// The authorities of a type-4 transaction (`eth_getTransactionByHash`: its `authorizationList`).
pub fn authorities(tx: &Value) -> Vec<Address> {
    let u = |v: &Value| v.as_str().and_then(|x| U256::from_str_radix(x.trim_start_matches("0x"), 16).ok());
    tx["authorizationList"].as_array().into_iter().flatten().filter_map(|a| {
        let y = u(&a["yParity"]).or_else(|| u(&a["v"]))?;
        authority(u(&a["chainId"])?, a["address"].as_str()?.parse().ok()?, u(&a["nonce"])?, y.to::<u8>(), u(&a["r"])?, u(&a["s"])?)
    }).collect()
}

/// The watcher's queue: (block, its type-4 transactions, the accounts it created or cleared).
pub struct Watch(mpsc::SyncSender<(u64, Vec<B256>, Vec<Address>)>);

impl Watch {
    /// Its thread on the node at `url`, handing each block's codes read (account, code at that block) to `give`.
    pub fn spawn(url: &str, give: impl Fn(u64, Vec<(Address, Vec<u8>)>) + Send + 'static) -> Watch {
        let (tx, rx) = mpsc::sync_channel::<(u64, Vec<B256>, Vec<Address>)>(4096);
        let url = url.to_string();
        let _ = std::thread::Builder::new().name("m1-code".into()).spawn(move || {
            let rpc = crate::graph::Rpc::new(&url);
            while let Ok((n, ty4, made)) = rx.recv() {
                let mut who: Vec<Address> = made;
                for h in ty4 {
                    match rpc.call("eth_getTransactionByHash", json!([h])) {
                        Ok(t) => {
                            let a = authorities(&t);
                            N[1].fetch_add(a.len() as u64, Relaxed);
                            who.extend(a);
                        }
                        Err(_) => _ = N[5].fetch_add(1, Relaxed),
                    }
                }
                (who.sort_unstable(), who.dedup());
                let codes: Vec<(Address, Vec<u8>)> = who.into_iter().filter_map(|a| {
                    let c = rpc.call("eth_getCode", json!([a, format!("{n:#x}")])).ok().and_then(|v| alloy_primitives::hex::decode(v.as_str()?).ok());
                    if c.is_none() {
                        N[5].fetch_add(1, Relaxed);
                    }
                    Some((a, c?))
                }).collect();
                N[3].fetch_add(codes.len() as u64, Relaxed);
                if !codes.is_empty() {
                    give(n, codes);
                }
            }
        });
        Watch(tx)
    }

    /// Block n as M1 applied it: its receipts and the accounts its packet created or cleared (`BlockWrites` resets).
    /// Never waits: a full queue drops the block (counted).
    pub fn offer(&self, n: u64, rec: &[Value], resets: &[(usize, Address, bool)]) {
        let (ty4, mut made) = from_receipts(rec);
        made.extend(resets.iter().map(|r| r.1));
        if ty4.is_empty() && made.is_empty() {
            return;
        }
        N[0].fetch_add(ty4.len() as u64, Relaxed);
        N[2].fetch_add(made.len() as u64, Relaxed);
        if self.0.try_send((n, ty4, made)).is_err() {
            N[5].fetch_add(1, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `authority` recovers the key that signed an authorization (keys made here, both parities); and the receipts'
    /// type-4 transactions and new contracts are found.
    #[test]
    fn authorities_and_receipts() {
        for k in 1..=40u8 {
            let key = k256::ecdsa::SigningKey::from_slice(&[k; 32]).unwrap();
            let me = Address::from_slice(&keccak256(&key.verifying_key().to_encoded_point(false).as_bytes()[1..])[12..]);
            let (chain, to, nonce) = (U256::from(4663u64), Address::repeat_byte(k), U256::from(k as u64 * 7));
            let mut p = vec![];
            crate::exec::rlp(&mut p, &minimal(chain));
            crate::exec::rlp(&mut p, to.as_slice());
            crate::exec::rlp(&mut p, &minimal(nonce));
            let mut m = vec![0x05, 0xc0 + p.len() as u8];
            m.extend(p);
            let (sig, rec) = key.sign_prehash_recoverable(keccak256(&m).as_slice()).unwrap();
            let (r, s) = (U256::from_be_slice(&sig.r().to_bytes()), U256::from_be_slice(&sig.s().to_bytes()));
            assert_eq!(authority(chain, to, nonce, rec.to_byte(), r, s), Some(me));
            assert_ne!(authority(chain, to, nonce + U256::from(1u8), rec.to_byte(), r, s), Some(me));
            let tx = json!({"authorizationList": [{"chainId": format!("{chain:#x}"), "address": format!("{to:#x}"), "nonce": format!("{nonce:#x}"), "yParity": format!("{:#x}", rec.to_byte()), "r": format!("{r:#x}"), "s": format!("{s:#x}")}]});
            assert_eq!(authorities(&tx), vec![me]);
        }
        let rec = vec![json!({"type": "0x2", "transactionHash": format!("{:#x}", B256::repeat_byte(1)), "contractAddress": null}), json!({"type": "0x4", "transactionHash": format!("{:#x}", B256::repeat_byte(2)), "contractAddress": null}), json!({"type": "0x2", "transactionHash": format!("{:#x}", B256::repeat_byte(3)), "contractAddress": format!("{:#x}", Address::repeat_byte(9))})];
        assert_eq!(from_receipts(&rec), (vec![B256::repeat_byte(2)], vec![Address::repeat_byte(9)]));
        // (two authorizations of type-4 transactions on chain 4663, blocks 0x75691e9 and 0x7568d39: their signers, whose
        // code at those blocks is the designator of the address authorized)
        let t = json!({"authorizationList": [
            {"chainId": "0x1237", "address": "0x77021100bd87b7008e5e1989d0eb38555d0d0000", "nonce": "0x0", "yParity": "0x0", "r": "0xf63999c2dc81fb03b3ad0c3dccf375240910a86e2b5886319cc2b00f39b646e5", "s": "0x4ee0a341c2d5102fa8990cebf73a03a83f7ba339ac3871a0355971f1326155ea"},
            {"chainId": "0x1237", "address": "0x000000009b1d0af20d8c6d0a44e162d11f9b8f00", "nonce": "0x0", "yParity": "0x1", "r": "0xaddc5fc169f672fed9399e6dfb1f4563e57d05587bbc9ca33fe793a0e08fdf4d", "s": "0x11d33f9cdfddc4b683cd7e19e512fd070158ee22fa391d41334c82eb3bd45a87"}]});
        let want: Vec<Address> = ["0x06da1df113b7d9e90590d7c7efacb7ea0d35e3f5", "0xcf772d0c8a983d1359d54720cf2862f4afe151f5"].iter().map(|a| a.parse().unwrap()).collect();
        assert_eq!(authorities(&t), want);
    }
}
