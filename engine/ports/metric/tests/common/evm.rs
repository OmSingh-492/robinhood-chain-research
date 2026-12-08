//! The chain's own bytecode on revm over a state the test builds (code files and storage words): the reference the native
//! models are fuzzed against, and the cost of the EVM path they replace.
#![allow(dead_code)]
use alloy_primitives::{Address, B256, U256, hex, keccak256};
use revm::bytecode::Bytecode;
use revm::context::TxEnv;
use revm::context_interface::result::ExecutionResult;
use revm::database_interface::{DBErrorMarker, DatabaseRef, WrapDatabaseRef};
use revm::primitives::{TxKind, hardfork::SpecId};
use revm::state::AccountInfo;
use revm::inspector::{InspectEvm, inspectors::TracerEip3155};
use revm::{Context, ExecuteEvm, MainBuilder, MainContext};
use std::collections::HashMap;

#[derive(Debug)]
pub struct Miss;
impl std::fmt::Display for Miss {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("miss")
    }
}
impl std::error::Error for Miss {}
impl DBErrorMarker for Miss {}

#[derive(Default, Clone)]
pub struct World {
    pub code: HashMap<Address, Bytecode>,
    pub store: HashMap<(Address, U256), U256>,
    pub ts: u64,
    pub l1: u64,
    pub calls: std::cell::Cell<u64>,
    /// what the last failed call returned (revert data), for the tests' messages
    pub revert: std::cell::RefCell<Vec<u8>>,
    /// storage words read (address, slot) while Some: `World::reads` collects them for one call
    pub log: std::cell::RefCell<Option<Vec<(Address, U256)>>>,
}

pub fn code_file(name: &str) -> Vec<u8> {
    hex::decode(std::fs::read_to_string(format!("{}/tests/fixtures/code/{name}.hex", env!("CARGO_MANIFEST_DIR"))).unwrap().trim().trim_start_matches("0x")).unwrap()
}

impl DatabaseRef for World {
    type Error = Miss;
    fn basic_ref(&self, a: Address) -> Result<Option<AccountInfo>, Miss> {
        Ok(Some(match self.code.get(&a) {
            Some(c) => AccountInfo { nonce: 1, code_hash: keccak256(c.original_byte_slice()), code: Some(c.clone()), ..Default::default() },
            None => AccountInfo::default(),
        }))
    }
    fn code_by_hash_ref(&self, _: B256) -> Result<Bytecode, Miss> {
        Ok(Bytecode::default())
    }
    fn storage_ref(&self, a: Address, k: U256) -> Result<U256, Miss> {
        if let Some(l) = self.log.borrow_mut().as_mut() {
            l.push((a, k));
        }
        Ok(self.store.get(&(a, k)).copied().unwrap_or_default())
    }
    fn block_hash_ref(&self, _: u64) -> Result<B256, Miss> {
        Ok(B256::ZERO)
    }
}

impl World {
    pub fn put(&mut self, a: Address, name: &str) {
        self.code.insert(a, Bytecode::new_raw(code_file(name).into()));
    }
    pub fn set(&mut self, a: Address, k: U256, v: U256) {
        self.store.insert((a, k), v);
    }
    /// A call as `from` makes it: Some(returndata) on success, None on a revert or a halt.
    pub fn call(&self, from: Address, to: Address, data: &[u8]) -> Option<Vec<u8>> {
        self.calls.set(self.calls.get() + 1);
        let mut evm = Context::mainnet()
            .with_db(WrapDatabaseRef(self))
            .modify_cfg_chained(|c| {
                c.set_spec_and_mainnet_gas_params(SpecId::OSAKA);
                c.chain_id = 4663;
                c.disable_nonce_check = true;
                c.disable_balance_check = true;
                c.disable_base_fee = true;
                c.disable_eip3607 = true;
                c.disable_block_gas_limit = true;
                c.disable_fee_charge = true;
                c.disable_eip7623 = true;
                c.tx_gas_limit_cap = Some(u64::MAX);
                c.limit_contract_code_size = Some(usize::MAX);
            })
            .modify_block_chained(|b| {
                b.number = U256::from(self.l1);
                b.timestamp = U256::from(self.ts);
                b.gas_limit = u64::MAX;
            })
            .build_mainnet();
        let tx = TxEnv { caller: from, kind: TxKind::Call(to), data: data.to_vec().into(), gas_limit: 30_000_000, chain_id: Some(4663), ..Default::default() };
        match evm.transact(tx).map(|r| r.result) {
            Ok(ExecutionResult::Success { output, .. }) => Some(output.into_data().to_vec()),
            Ok(ExecutionResult::Revert { output, .. }) => {
                *self.revert.borrow_mut() = output.to_vec();
                None
            }
            _ => None,
        }
    }
}

impl World {
    /// The distinct storage words a call reads.
    pub fn reads(&self, from: Address, to: Address, data: &[u8]) -> Vec<(Address, U256)> {
        *self.log.borrow_mut() = Some(vec![]);
        self.call(from, to, data);
        let mut v = self.log.borrow_mut().take().unwrap();
        v.sort();
        v.dedup();
        v
    }

    /// A fixture file's world: `code` (address -> file in fixtures/code), `slots` ("addr:slot" -> value), `timestamp`, `l1`.
    pub fn load(path: &str) -> World {
        let j: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let mut w = World { ts: j["timestamp"].as_u64().unwrap(), l1: j["l1"].as_u64().unwrap(), ..Default::default() };
        for (a, n) in j["code"].as_object().unwrap() {
            w.put(a.parse().unwrap(), n.as_str().unwrap());
        }
        for (k, v) in j["slots"].as_object().unwrap() {
            let (a, s) = k.split_once(':').unwrap();
            let hx = |x: &str| U256::from_str_radix(x.trim_start_matches("0x"), 16).unwrap();
            w.set(a.parse().unwrap(), hx(s), hx(v.as_str().unwrap()));
        }
        w
    }

    /// `call` under the EIP-3155 tracer (memory included): one JSON line per step into `out`.
    pub fn trace(&self, from: Address, to: Address, data: &[u8], out: Box<dyn std::io::Write>) -> Option<Vec<u8>> {
        let mut evm = Context::mainnet()
            .with_db(WrapDatabaseRef(self))
            .modify_cfg_chained(|c| {
                c.set_spec_and_mainnet_gas_params(SpecId::OSAKA);
                c.chain_id = 4663;
                c.disable_nonce_check = true;
                c.disable_balance_check = true;
                c.disable_base_fee = true;
                c.disable_eip3607 = true;
                c.disable_block_gas_limit = true;
                c.disable_fee_charge = true;
                c.disable_eip7623 = true;
                c.tx_gas_limit_cap = Some(u64::MAX);
                c.limit_contract_code_size = Some(usize::MAX);
            })
            .modify_block_chained(|b| {
                b.number = U256::from(self.l1);
                b.timestamp = U256::from(self.ts);
                b.gas_limit = u64::MAX;
            })
            .build_mainnet_with_inspector(TracerEip3155::buffered(out).with_memory().without_summary());
        let tx = TxEnv { caller: from, kind: TxKind::Call(to), data: data.to_vec().into(), gas_limit: 30_000_000, chain_id: Some(4663), ..Default::default() };
        match evm.inspect_tx(tx).map(|r| r.result) {
            Ok(ExecutionResult::Success { output, .. }) => Some(output.into_data().to_vec()),
            _ => None,
        }
    }
}
