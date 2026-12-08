use alloy_primitives::{Address, B256, U256, address, hex, keccak256};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};
use std::time::Duration;

/// Fast non-cryptographic 64-bit FxHash for internal hot-path maps keyed by on-chain addresses, storage slots, and
/// integer edge/pool IDs (processes 8-byte chunks so `(Address, B256)` hashes in 7 multiply-xors instead of SipHash).
#[derive(Default)]
pub struct FxHasher(u64);

impl FxHasher {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    #[inline]
    fn add_word(&mut self, w: u64) {
        self.0 = (self.0.rotate_left(5) ^ w).wrapping_mul(Self::K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let (chunk, rest) = bytes.split_at(8);
            self.add_word(u64::from_ne_bytes(chunk.try_into().unwrap()));
            bytes = rest;
        }
        if bytes.len() >= 4 {
            let (chunk, rest) = bytes.split_at(4);
            self.add_word(u32::from_ne_bytes(chunk.try_into().unwrap()) as u64);
            bytes = rest;
        }
        if bytes.len() >= 2 {
            let (chunk, rest) = bytes.split_at(2);
            self.add_word(u16::from_ne_bytes(chunk.try_into().unwrap()) as u64);
            bytes = rest;
        }
        if let Some(&b) = bytes.first() {
            self.add_word(b as u64);
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) { self.add_word(i as u64); }
    #[inline]
    fn write_u16(&mut self, i: u16) { self.add_word(i as u64); }
    #[inline]
    fn write_u32(&mut self, i: u32) { self.add_word(i as u64); }
    #[inline]
    fn write_u64(&mut self, i: u64) { self.add_word(i); }
    #[inline]
    fn write_usize(&mut self, i: usize) { self.add_word(i as u64); }
}

pub type FxBuildHasher = BuildHasherDefault<FxHasher>;
pub type FxMap<K, V> = HashMap<K, V, FxBuildHasher>;
pub type FxSet<K> = HashSet<K, FxBuildHasher>;

pub const DEAD: Address = address!("000000000000000000000000000000000000dEaD");
pub const NONE: u32 = u32::MAX;
/// Blocks of writes kept to roll a probe forward (~7 min of 100 ms blocks; the node keeps 30 min of state at the tip).
pub const KEEP: u64 = 4096;
/// Robinhood WETH: with native ETH, what pool capacities are valued in (`Graph::prices`)
pub const WETH: Address = address!("0bd7d308f8e1639fab988df18a8011f41eacad73");
/// Robinhood Chain's id (what transactions are signed for, and what contracts read)
pub const CHAIN: u64 = 4663;
pub const BAL: B256 = B256::repeat_byte(0xba);
/// A classed two-token pool as the pricing reads it: its index, class, tokens and measure (`Graph::meas`).
pub type Row = (u32, u8, [Address; 2], [f32; 4]);

/// Measurement and pricing heuristic for prioritising new probes. A missing valuation, old
/// sample, rounded float or unwitnessed direction cannot establish ineligibility.
pub fn live(tokens: &[Address; 2], m: [f32; 4], price: &HashMap<Address, (f64, f64)>, t: f64) -> bool {
    m[..2].iter().any(|c| c.is_infinite()) || (0..2).any(|k| price.get(&tokens[k]).is_some_and(|&(p, r)| (m[k] as f64 * p).min(r) >= t))
}

/// Per priced token: its price in wei of ETH per raw unit, and the most wei of ETH any amount of it can be sold for.
/// Prices are a monotone fixpoint: ETH and WETH are 1; in rounds, a token not yet priced takes the highest value its
/// live pools against tokens priced in earlier rounds give (the measured marginal rate), so a price never feeds back
/// on itself. A marginal rate says nothing of depth (a pool drained of a token prices it sky-high), so a token is
/// worth at most what its pools against priced tokens can pay out, each at most what that token in turn sells for:
/// taken down from infinity a few rounds, an upper bound at every round. Pools not yet classed count for nothing
/// until they are; a pool of more than two tokens (`open`: their tokens) leaves its tokens unbounded.
pub fn prices(rows: &[Row], open: &[Address], t: f64) -> HashMap<Address, (f64, f64)> {
    let base = [WETH, ETH, Address::ZERO];
    let mut price: HashMap<Address, (f64, f64)> = base.into_iter().map(|a| (a, (1.0, f64::INFINITY))).collect();
    loop {
        let mut new: HashMap<Address, f64> = HashMap::new();
        for (_, _, tk, m4) in rows {
            let m = m4.map(|x| x as f64);
            for k in 0..2 {
                let (Some(&(po, _)), None) = (price.get(&tk[1 - k]), price.get(&tk[k])) else { continue };
                // selling a unit of token k pays m[2 + k] of the other; else the inverse of buying it
                let v = if m[2 + k] > 0.0 { po * m[2 + k] } else if m[3 - k] > 0.0 { po / m[3 - k] } else { 0.0 };
                if v.is_finite() && v > 0.0 && live(tk, *m4, &price, t) {
                    let e = new.entry(tk[k]).or_insert(v);
                    *e = e.max(v);
                }
            }
        }
        if new.is_empty() {
            break;
        }
        price.extend(new.into_iter().map(|(a, v)| (a, (v, f64::INFINITY))));
    }
    for _ in 0..6 {
        let mut r: HashMap<Address, f64> = open.iter().map(|&a| (a, f64::INFINITY)).collect();
        for (_, _, tk, m) in rows {
            for k in 0..2 {
                if let Some(&(po, ro)) = price.get(&tk[1 - k]) {
                    *r.entry(tk[k]).or_default() += (m[1 - k] as f64 * po).min(ro);
                }
            }
        }
        for (a, x) in price.iter_mut().filter(|x| !base.contains(x.0)) {
            x.1 = r.get(a).copied().unwrap_or(0.0);
        }
    }
    price
}

pub const ARBOS: Address = address!("a4b05fffffffffffffffffffffffffffffffffff");
const ETH: Address = address!("EeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE");
pub const PROBE: &str = "0x608060405234801561000f575f5ffd5b5060043610610034575f3560e01c806391dd73461461004e578063ab6291fe1461004e575b5f3660606100428383610077565b80519350602001915050f35b61006161005c366004610113565b6100fe565b60405161006e9190610181565b60405180910390f35b60605f61008760208285876101b6565b610090916101dd565b6001600160a01b03166100a684602081886101b6565b6040516100b49291906101fa565b5f604051808303815f865af19150503d805f81146100ed576040519150601f19603f3d011682016040523d82523d5f602084013e6100f2565b606091505b50915050805160208201fd5b606061010a8383610077565b90505b92915050565b5f5f60208385031215610124575f5ffd5b823567ffffffffffffffff81111561013a575f5ffd5b8301601f8101851361014a575f5ffd5b803567ffffffffffffffff811115610160575f5ffd5b856020828401011115610171575f5ffd5b6020919091019590945092505050565b602081525f82518060208401528060208501604085015e5f604082850101526040601f19601f83011684010191505092915050565b5f5f858511156101c4575f5ffd5b838611156101d0575f5ffd5b5050820193919092039150565b8035602083101561010d575f19602084900360031b1b1692915050565b818382375f910190815291905056fea26469706673582212209ba79e2faf336f4dc12ac72b0e83f7648cfdec47611a5540218db74ce30a80c064736f6c634300081c0033";
pub const EKUBO: &str = "0x6080604052348015600e575f5ffd5b505f366060826020604460248584608f565b60279160b4565b6001600160a01b0316603b8460448188608f565b604051604792919060d1565b5f604051808303815f865af19150503d805f8114607e576040519150601f19603f3d011682016040523d82523d5f602084013e6083565b606091505b50915050805160208201fd5b5f5f85851115609c575f5ffd5b8386111560a7575f5ffd5b5050820193919092039150565b8035602083101560cb575f19602084900360031b1b165b92915050565b818382375f910190815291905056fea2646970667358221220ed1c3f3e1a2a89f59ac25ea368fa93f8f931ec80b9fabb5edc43311fa20da71c64736f6c634300081c0033";
const BIG: &str = "0x6080604052348015600e575f5ffd5b5060408051600160c81b60208083019190915282518083038201815291830190925280519101f3fea264697066735822122064062a00b7bf7805cbbc571825ab06d09aa1e08cdcb94bd8d7d190244ee5e71264736f6c634300081c0033";
const NEW: &[(&str, Fam, L, &[L])] = &[
    ("PairCreated(address,address,address,uint256)", Fam::V2, L::P(2), &[L::P(0), L::P(1)]),
    ("PoolCreated(address,address,address,uint256)", Fam::V2, L::P(2), &[L::P(0), L::P(1)]),
    ("PairCreated(address,address,bool,address,uint256)", Fam::V2, L::P(3), &[L::P(0), L::P(1)]),
    ("PoolCreated(address,address,bool,address,uint256)", Fam::V2, L::P(3), &[L::P(0), L::P(1)]),
    ("PoolCreated(address,address,uint24,int24,address)", Fam::V3, L::P(4), &[L::P(0), L::P(1)]),
    ("Pool(address,address,address)", Fam::V3, L::P(2), &[L::P(0), L::P(1)]),
    ("PoolCreated(address,address,int24,address)", Fam::V3, L::P(3), &[L::P(0), L::P(1)]),
    ("Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)", Fam::V4, L::E, &[L::P(1), L::P(2)]),
    ("PoolCreated(address,address,address,uint32,uint24,uint256)", Fam::Kyber, L::P(2), &[L::P(0), L::P(1)]),
    ("PoolCreated(address,address,address,uint32,uint16,uint256)", Fam::Kyber, L::P(2), &[L::P(0), L::P(1)]),
    ("DeployPool(address,address,bytes)", Fam::Trident, L::T(2), &[L::B(0), L::B(1)]),
    ("NewDVM(address,address,address,address)", Fam::Dodo, L::D(3), &[L::D(0), L::D(1)]),
    ("NewDPP(address,address,address,address)", Fam::Dodo, L::D(3), &[L::D(0), L::D(1)]),
    ("NewDSP(address,address,address,address)", Fam::Dodo, L::D(3), &[L::D(0), L::D(1)]),
    ("NewGSP(address,address,address,address)", Fam::Dodo, L::D(3), &[L::D(0), L::D(1)]),
    ("LogCreated(address,address,address,address,uint256,address,uint256,uint256)", Fam::Dodo, L::D(0), &[L::T(1), L::T(2)]),
    ("DODOBirth(address,address,address)", Fam::Dodo1, L::D(0), &[L::D(1), L::D(2)]),
    ("PoolCreated(address,address,address,uint256,address,address,address,address[],(uint256,uint256,uint256,uint256,uint256,uint256),uint256,uint256,uint256,uint256,uint24,uint24,uint24,uint24,address,int24,uint256[],uint256[])", Fam::Metric, L::T(1), &[L::T(2), L::T(3)]),
    ("LogDexDeployed(address,uint256)", Fam::Fluid, L::T(1), &[]),
    ("TwocryptoPoolDeployed(address,string,string,address[2],address,bytes32,uint256[2],uint256,uint256,uint256,uint256,address)", Fam::Curve, L::D(0), &[L::D(3), L::D(4)]),
    ("TricryptoPoolDeployed(address,string,string,address,address[3],address,bytes32,uint256,uint256,uint256,uint256,uint256,address)", Fam::Curve, L::D(0), &[L::D(4), L::D(5), L::D(6)]),
    ("NewStableSwapPair(address,address,address,address,address)", Fam::Curve, L::T(1), &[L::D(0), L::D(1), L::D(2)]),
    ("NewVault(uint256,address,address,address,address,address,address,address)", Fam::Llamma, L::D(2), &[L::T(3), L::T(2)]),
    ("NewCurve(address,bytes32,address)", Fam::Dfx, L::T(3), &[]),
    ("BoreWell(address,address,address[],(address,bytes),(address,bytes)[],bytes)", Fam::Well, L::D(0), &[L::A(2)]),
    ("PoolRegistered(bytes32,address,uint8)", Fam::BalV2, L::T(2), &[]),
    ("PoolRegistered(address,address,(address,uint8,address,bool)[],uint256,uint32,(address,address,address),(bool,bool,bool,bool,bool,bool,bool,bool,bool,bool,address),(bool,bool,bool,bool))", Fam::BalV3, L::T(1), &[L::S(0)]),
    ("LBPairCreated(address,address,uint256,address,uint256)", Fam::Lb, L::P(3), &[L::P(0), L::P(1)]),
    ("PoolCreated(address,uint8,uint256,uint256,uint256,uint256,int32,address,address,uint8,address)", Fam::Maverick, L::D(0), &[L::D(7), L::D(8)]),
    ("NewPool(address,address,uint24,uint24,address)", Fam::Izi, L::P(4), &[L::P(0), L::P(1)]),
    ("NewPool(address,address,uint16,uint24,address)", Fam::Izi, L::P(4), &[L::P(0), L::P(1)]),
    ("GridCreated(address,address,int24,address)", Fam::Grid, L::P(3), &[L::P(0), L::P(1)]),
    ("PoolInitialized(bytes32,(address,address,bytes32),int32,uint96)", Fam::Ekubo, L::E, &[L::D(1), L::D(2)]),
    ("Initialize(bytes32,address,address,address,uint24,bytes32,uint160,int24)", Fam::PcsCl, L::E, &[L::T(2), L::T(3)]),
    ("Initialize(bytes32,address,address,address,uint24,bytes32,uint24)", Fam::PcsBin, L::E, &[L::T(2), L::T(3)]),
    ("PairCreated(address,address,address,address,uint16,uint16,uint256)", Fam::Virtu, L::D(0), &[L::D(2), L::D(3)]),
    ("PoolCreated(address,address,address,address,uint16,int16,uint16)", Fam::Shark, L::D(0), &[L::T(1), L::T(2)]),
    ("LimitPoolCreated(address,address,address,address,uint16,int16,uint16)", Fam::Shark, L::D(0), &[L::T(1), L::T(2)]),
];
pub const FACTORY: [&str; 3] = ["PlainPoolDeployed(address[],uint256,uint256,address)", "PlainPoolDeployed(address[4],uint256,uint256,address)", "MetaPoolDeployed(address,address,uint256,uint256,address)"];
pub const REGISTRY: [&str; 2] = ["PoolAdded(address)", "PoolAdded(address,bytes)"];
const SENDERS: [&str; 3] = ["Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24)", "Swap(bytes32,address,int128,int128,uint160,uint128,int24,uint24,uint16)", "Swap(bytes32,address,int128,int128,uint24,uint24,uint16)"];
pub const SWAPS: [(&str, Fam); 6] = [
    ("WooSwap(address,address,uint256,uint256,address,address,address,uint256,uint256)", Fam::Woofi),
    ("Swap(address,address,address,address,uint256,uint256,uint256)", Fam::Psm3),
    ("Swap(address,address,address,uint256,uint256,address)", Fam::Wombat),
    ("TokenSwap(address,uint256,uint256,uint128,uint128)", Fam::Saddle),
    ("AddLiquidity(uint256[],uint256,address)", Fam::Well),
    ("Sync(uint256[],uint256,address)", Fam::Well),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Fam {
    V2,
    V3,
    V4,
    Kyber,
    Trident,
    Dodo,
    Dodo1,
    Fluid,
    Metric,
    Curve,
    Llamma,
    Dfx,
    Well,
    BalV2,
    BalV3,
    Woofi,
    Psm3,
    Wombat,
    Saddle,
    Lb,
    Maverick,
    Izi,
    Grid,
    Ekubo,
    PcsCl,
    PcsBin,
    Virtu,
    Shark,
}

/// Every family, at its discriminant (snapshots store the number).
pub const FAMS: [Fam; 28] = [
    Fam::V2,
    Fam::V3,
    Fam::V4,
    Fam::Kyber,
    Fam::Trident,
    Fam::Dodo,
    Fam::Dodo1,
    Fam::Fluid,
    Fam::Metric,
    Fam::Curve,
    Fam::Llamma,
    Fam::Dfx,
    Fam::Well,
    Fam::BalV2,
    Fam::BalV3,
    Fam::Woofi,
    Fam::Psm3,
    Fam::Wombat,
    Fam::Saddle,
    Fam::Lb,
    Fam::Maverick,
    Fam::Izi,
    Fam::Grid,
    Fam::Ekubo,
    Fam::PcsCl,
    Fam::PcsBin,
    Fam::Virtu,
    Fam::Shark,
];

#[derive(Clone, Copy)]
enum L {
    P(usize),
    T(usize),
    D(usize),
    E,
    A(usize),
    B(usize),
    S(usize),
}

#[derive(Clone, Debug)]
pub struct Pool {
    pub fam: Fam,
    pub addr: Address,
    pub hub: Address,
    pub id: B256,
    pub tokens: Vec<Address>,
    pub args: Vec<B256>,
    pub born: u64,
}

impl Pool {
    /// A family argument (V4 fee, tick spacing, hooks; Maverick spacing; ...), zero when the pool has none: a missing
    /// argument then fails closed (no quote, no key match) instead of panicking.
    pub fn arg(&self, i: usize) -> B256 {
        self.args.get(i).copied().unwrap_or_default()
    }
}

pub enum Probe {
    Call(Address, Address, Vec<u8>, Option<Value>),
    Slots(Address, Vec<B256>),
}

pub(crate) const MAX_MERGE_AGE: u64 = 4000;
pub type Slot = (Address, B256, B256);

#[derive(Default, Clone, Copy)]
pub struct TraceTimes {
    pub request: u64,
    pub headers: u64,
    pub body: u64,
    pub parsed: u64,
    pub mode: u8,
    pub(crate) node: Option<crate::m1_capture::NodeClock>,
}

pub struct Rpc {
    pub(crate) pinned: Option<(u64, B256)>,
    url: String,
    agent: ureq::Agent,
    /// for the search's own reads (`quick`): a node that does not answer at once is a miss, never a wait
    fast: ureq::Agent,
}

#[cfg(test)]
#[test]
fn proof_fifo_pins_only_matching_state_requests_to_the_canonical_hash() {
    let mut rpc = Rpc::new("http://localhost:1");
    let hash = B256::repeat_byte(11);
    rpc.pinned = Some((16,hash));
    let query = json!(["a","k","0x10"]);
    assert_eq!(rpc.pin_state_params("eth_getStorageAt",query)[2],json!({"blockHash":hash,"requireCanonical":true}));
    assert_eq!(rpc.pin_state_params("eth_call",json!([{},"0x10"]))[1]["blockHash"],json!(hash));
    assert_eq!(rpc.pin_state_params("eth_call",json!([{},"0xf"]))[1],"0xf");
    assert_eq!(rpc.pin_state_params("eth_getBlockByNumber",json!(["latest",false]))[0],"latest");
}
impl Rpc {
    pub fn new(url: &str) -> Rpc {
        // keep connections open for every thread that calls (ureq keeps one idle per host by default: the rest closed
        // after each call piled up in TIME-WAIT until no local port was left, 2026-11-03)
        let agent = |ms| ureq::AgentBuilder::new().timeout(Duration::from_millis(ms)).max_idle_connections(256).max_idle_connections_per_host(256).build();
        Rpc { pinned: None, url: url.into(), agent: agent(120_000), fast: agent(250) }
    }

    pub fn call(&self, m: &str, p: Value) -> Result<Value, String> {
        self.post(&self.agent, m, p)
    }

    /// `call` answered within 250 ms or not at all.
    pub fn quick(&self, m: &str, p: Value) -> Result<Value, String> {
        self.post(&self.fast, m, p)
    }

    fn post(&self, agent: &ureq::Agent, m: &str, p: Value) -> Result<Value, String> {
        let response = self.request(agent.post(&self.url), m, p)?;
        Self::result(response.into_json().map_err(|e| e.to_string())?)
    }

    fn pin_state_params(&self, method: &str, mut params: Value) -> Value {
        let Some((height, hash)) = self.pinned else { return params };
        let index = match method {
            "eth_getStorageAt" | "eth_getProof" => 2,
            "eth_getBalance" | "eth_getCode" | "eth_call" | "eth_simulateV1" | "debug_traceCall" => 1,
            _ => return params,
        };
        if params.get(index).and_then(Value::as_str).and_then(|v| v.strip_prefix("0x"))
            .and_then(|v| u64::from_str_radix(v,16).ok()) == Some(height) {
            params[index] = json!({"blockHash":hash,"requireCanonical":true});
        }
        params
    }

    fn request(&self, request: ureq::Request, method: &str, params: Value) -> Result<ureq::Response, String> {
        request.send_json(json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": self.pin_state_params(method, params)}))
            .map_err(|e| e.to_string())
    }

    fn result(mut r: Value) -> Result<Value, String> {
        match r.get("error") {
            Some(e) => Err(e.to_string()),
            None => Ok(r.get_mut("result").map(Value::take).unwrap_or_default()),
        }
    }

    /// The same packet without JSON-RPC (node M1_PACKET_HTTP=1): GET <url>/m1/packet/<height>, slim receipts (no
    /// logsBloom; logs as address, topics, data, blockNumber). A node without it answers 404.
    pub(crate) fn m1_direct(&self, height: u64) -> Result<ureq::Response, String> {
        self.fast.get(&format!("{}/m1/packet/{height}", self.url.trim_end_matches('/'))).set("Accept-Encoding", "identity").call().map_err(|e| e.to_string())
    }

    /// Local committed packet. Bound the wait so a missing publication falls back to tracing.
    pub(crate) fn m1_response(&self, height: u64) -> Result<ureq::Response, String> {
        let request = self.fast.post(&self.url).set("Accept-Encoding", "identity");
        self.request(request, "debug_m1Packet", json!([hexn(height)]))
    }

    pub fn batch(&self, calls: Vec<(&str, Value)>) -> Result<Vec<Value>, String> {
        let response = self.batch_response(calls)?;
        Ok(Self::batch_results(response.into_json().map_err(|e| e.to_string())?))
    }

    pub(crate) fn header_batch(&self, calls: Vec<(&str, Value)>) -> Result<Vec<Value>, String> {
        use std::io::Read;
        let response = self.batch_response(calls)?;
        let mut bytes = Vec::new();
        response.into_reader().read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        Ok(Self::batch_results(serde_json::from_slice(&bytes).map_err(|e| e.to_string())?))
    }

    fn batch_response(&self, calls: Vec<(&str, Value)>) -> Result<ureq::Response, String> {
        let body: Vec<Value> = calls.into_iter().enumerate().map(|(i, (m, p))| json!({"jsonrpc": "2.0", "id": i, "method": m, "params": self.pin_state_params(m,p)})).collect();
        self.agent.post(&self.url).send_json(Value::Array(body)).map_err(|e| e.to_string())
    }

    fn batch_results(mut r: Vec<Value>) -> Vec<Value> {
        r.sort_by_key(|x| x["id"].as_u64());
        r.iter_mut().map(|x| x.get_mut("result").map(Value::take).unwrap_or_default()).collect()
    }

    /// Verify each sampled word at the applied block hash. A temporarily missing
    /// response or an RPC error cannot be compared with a graph word.
    pub(crate) fn check_storage(&self, hash: B256, keys: &[Slot]) -> Vec<Option<B256>> {
        let at = json!({"blockHash":hash,"requireCanonical":true});
        let calls = keys.iter().map(|&(a,k,_)| ("eth_getStorageAt", json!([a,k,at]))).collect();
        let rows = self.batch_response(calls).ok().and_then(|r| r.into_json::<Vec<Value>>().ok()).unwrap_or_default();
        storage_answers(keys.len(), &rows)
    }
}

fn storage_answers(count: usize, rows: &[Value]) -> Vec<Option<B256>> {
    let mut values = vec![None;count];
    let mut seen = vec![false;count];
    for row in rows {
        let Some(i) = row["id"].as_u64().and_then(|v| usize::try_from(v).ok()).filter(|&i| i<count) else { return vec![None;count]; };
        if std::mem::replace(&mut seen[i],true) { return vec![None;count]; }
        if row.get("error").is_none() {
            values[i] = row["result"].as_str().and_then(|v| v.parse().ok());
        }
    }
    values
}

#[test]
fn slot_check_distinguishes_absent_from_zero_and_keeps_batch_ids() {
    let zero=json!({"id":2,"result":B256::ZERO});
    let absent=json!({"id":0,"error":{"code":-32000}});
    assert_eq!(storage_answers(3,&[zero.clone(),absent]),vec![None,None,Some(B256::ZERO)]);
    assert_eq!(storage_answers(3,&[zero.clone(),zero]),vec![None;3]);
    assert_eq!(storage_answers(1,&[json!({"id":0,"result":null})]),vec![None]);
}

pub fn sel(s: &str) -> [u8; 4] {
    keccak256(s)[..4].try_into().unwrap()
}

pub fn w(x: U256) -> [u8; 32] {
    x.to_be_bytes()
}

pub fn n(x: u64) -> [u8; 32] {
    w(U256::from(x))
}

pub fn aw(a: Address) -> [u8; 32] {
    a.into_word().0
}

pub fn int(i: i64) -> [u8; 32] {
    w(if i < 0 { U256::ZERO.wrapping_sub(U256::from(i.unsigned_abs())) } else { U256::from(i as u64) })
}

pub fn cd(s: &str, ws: &[[u8; 32]]) -> Vec<u8> {
    ws.iter().fold(sel(s).to_vec(), |mut v, x| {
        v.extend(x);
        v
    })
}

pub fn wd(d: &[u8], i: usize) -> U256 {
    d.get(i * 32..i * 32 + 32).map(U256::from_be_slice).unwrap_or_default()
}

pub fn wa(d: &[u8], i: usize) -> Address {
    Address::from_word(B256::from(wd(d, i)))
}

pub fn arr(d: &[u8], i: usize) -> Vec<U256> {
    let o = wd(d, i).saturating_to::<usize>() / 32;
    (0..wd(d, o).saturating_to::<usize>().min(64)).map(|j| wd(d, o + 1 + j)).collect()
}

fn cyc(t: &[Address]) -> Vec<(usize, usize)> {
    if t.len() < 2 { vec![] } else { (0..t.len()).map(|i| (i, (i + 1) % t.len())).collect() }
}

pub fn hexn(n: u64) -> String {
    format!("{n:#x}")
}

/// A node call that retries errors saying nothing about the call (timeouts, transport). Err is the call's own failure
/// (revert, out of gas) or a lasting node failure.
pub fn node_call(rpc: &Rpc, method: &str, p: serde_json::Value) -> Result<serde_json::Value, String> {
    let mut r = rpc.call(method, p.clone());
    for k in 1..4 {
        match &r {
            Err(e) if transient(e) => {
                std::thread::sleep(std::time::Duration::from_millis(200 * k));
                r = rpc.call(method, p.clone());
            }
            _ => break,
        }
    }
    r
}

/// A node error that is not the call's own outcome (a revert or running out of gas is).
pub fn transient(e: &str) -> bool {
    !serde_json::from_str::<serde_json::Value>(e).is_ok_and(|v| v["code"] == 3 || v["message"].as_str().is_some_and(|m| m.contains("revert") || m.contains("gas")))
}

thread_local! {
    /// a node call on this thread failed for the node's own reasons (not the call's), after retries
    static NODE_ERR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Whether a node call on this thread failed for the node's reasons since the last look (and forget it). Whatever was
/// derived from such a call is not known: callers redo the work, never keep a default.
pub fn node_failed() -> bool {
    NODE_ERR.with(|f| f.replace(false))
}

/// Whether a node call on this thread failed since the last `node_failed` (kept).
pub fn node_failing() -> bool {
    NODE_ERR.with(|f| f.get())
}

/// eth_call at block b: the returned data, None when the call reverts or returns nothing. A node failure (after retries)
/// is also None, and marks the thread (`node_failed`).
pub fn ecall(rpc: &Rpc, b: u64, to: Address, data: &[u8]) -> Option<Vec<u8>> {
    match node_call(rpc, "eth_call", json!([{"to": to, "data": hex::encode_prefixed(data)}, hexn(b)])) {
        Ok(v) => hex::decode(v.as_str()?).ok(),
        Err(e) => {
            if transient(&e) {
                NODE_ERR.with(|f| f.set(true));
            }
            None
        }
    }
}

pub fn dec(rpc: &Rpc, b: u64, t: Address) -> u32 {
    if t == ETH || t.is_zero() {
        return 18;
    }
    ecall(rpc, b, t, &sel("decimals()")).map(|d| wd(&d, 0).saturating_to::<u32>()).filter(|&x| x <= 36).unwrap_or(18)
}

fn unit(rpc: &Rpc, b: u64, t: Address, shift: i32) -> U256 {
    U256::from(10u8).pow(U256::from((dec(rpc, b, t) as i32 + shift).max(0) as u64))
}

pub fn topics() -> Vec<B256> {
    NEW.iter().map(|x| x.0).chain(FACTORY).chain(REGISTRY).chain(SWAPS.iter().map(|x| x.0)).map(keccak256).collect()
}

pub fn decode(log: &Value) -> Option<Pool> {
    let t: Vec<B256> = log["topics"].as_array()?.iter().filter_map(|x| x.as_str()?.parse().ok()).collect();
    let d = hex::decode(log["data"].as_str()?).ok()?;
    let e: Address = log["address"].as_str()?.parse().ok()?;
    let born = u64::from_str_radix(log["blockNumber"].as_str()?.trim_start_matches("0x"), 16).ok()?;
    if let Some((_, f)) = SWAPS.iter().find(|(s, _)| t.first() == Some(&keccak256(s))) {
        return Some(Pool { fam: *f, addr: e, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born });
    }
    let (_, fam, pl, tl) = NEW.iter().find(|x| t.first() == Some(&keccak256(x.0)))?;
    let k = t.len() - 1;
    let word = |i: usize| d.get(i * 32..i * 32 + 32).map(B256::from_slice);
    let num = |i: usize| word(i).map(|x| U256::from_be_bytes(x.0).saturating_to::<usize>());
    let get = |l: &L| -> Vec<B256> {
        match *l {
            L::P(i) => if i < k { t.get(i + 1).copied() } else { word(i - k) }.into_iter().collect(),
            L::T(i) => t.get(i).copied().into_iter().collect(),
            L::D(i) => word(i).into_iter().collect(),
            L::E => vec![e.into_word()],
            L::A(i) => num(i).and_then(|o| Some((0..num(o / 32)?.min(64)).filter_map(|j| word(o / 32 + 1 + j)).collect())).unwrap_or_default(),
            L::B(i) => num(0).and_then(|o| word(o / 32 + 1 + i)).into_iter().collect(),
            L::S(i) => num(i).and_then(|o| Some((0..num(o / 32)?.min(64)).filter_map(|j| word(o / 32 + 1 + 4 * j)).collect())).unwrap_or_default(),
        }
    };
    let one = |l: L| get(&l).first().copied();
    let addr = Address::from_word(one(*pl)?);
    let tokens: Vec<Address> = tl.iter().flat_map(&get).map(Address::from_word).filter(|a| !a.is_zero() || matches!(fam, Fam::V4 | Fam::Ekubo | Fam::PcsCl | Fam::PcsBin)).collect();
    let (id, hub, args) = match fam {
        Fam::V4 => (one(L::P(0))?, Address::ZERO, vec![one(L::P(3))?, one(L::P(4))?, one(L::P(5))?]),
        Fam::Maverick => (B256::ZERO, Address::ZERO, vec![one(L::D(4))?]),
        Fam::Ekubo => (one(L::D(0))?, Address::ZERO, vec![one(L::D(3))?]),
        Fam::PcsCl | Fam::PcsBin => (one(L::T(1))?, Address::ZERO, vec![one(L::D(0))?, one(L::D(1))?, one(L::D(2))?]),
        Fam::BalV2 => (one(L::T(1))?, e, vec![]),
        Fam::BalV3 => (B256::ZERO, e, vec![]),
        _ => (B256::ZERO, Address::ZERO, vec![]),
    };
    Some(Pool { fam: *fam, addr, hub, id, tokens, args, born })
}

pub fn hint(log: &Value) -> Option<(Address, Option<Address>)> {
    let t0: B256 = log["topics"][0].as_str()?.parse().ok()?;
    let e: Address = log["address"].as_str()?.parse().ok()?;
    if FACTORY.iter().any(|s| keccak256(s) == t0) {
        return Some((e, None));
    }
    REGISTRY.iter().any(|s| keccak256(s) == t0).then(|| Some((e, Some(Address::from_word(log["topics"][1].as_str()?.parse().ok()?)))))?
}

fn code(a: Address, c: &str) -> Option<Value> {
    let mut ov = Map::new();
    ov.insert(a.to_string(), json!({"code": c}));
    Some(Value::Object(ov))
}

fn lock(from: Address, hub: Address, inner: &[u8]) -> Probe {
    locked(from, hub, "unlock(bytes)", hub, inner)
}

fn locked(from: Address, to: Address, s: &str, target: Address, inner: &[u8]) -> Probe {
    Probe::Call(from, to, lockdata(s, target, inner), code(from, PROBE))
}

pub fn lockdata(s: &str, target: Address, inner: &[u8]) -> Vec<u8> {
    let pay = [&aw(target)[..], inner].concat();
    [&cd(s, &[n(0x20), n(pay.len() as u64)])[..], &pay, &vec![0u8; pay.len().next_multiple_of(32) - pay.len()]].concat()
}

fn ticks(rpc: &Rpc, b: u64, pm: Address, st: B256, ts: U256) -> Option<Probe> {
    let (st, ts) = (U256::from_be_bytes(st.0), ts.saturating_to::<i64>().max(1));
    let slot = |k: i64, m: U256| U256::from_be_bytes(keccak256([int(k), w(m)].concat()).0);
    let lo = (-887272i64).div_euclid(ts) >> 8;
    let words: Vec<U256> = (lo..=887272i64.div_euclid(ts) >> 8).map(|i| slot(i, st + U256::from(5u8))).collect();
    let d = ecall(rpc, b, pm, &cd("extsload(bytes32[])", &[&[n(0x20), n(words.len() as u64)][..], &words.iter().map(|x| w(*x)).collect::<Vec<_>>()].concat()))?;
    // A truncated or malformed packed reply must never establish a complete bitmap span.
    if d.len() != (words.len()+2)*32 || wd(&d,0) != U256::from(32) || wd(&d,1) != U256::from(words.len()) {
        return None;
    }
    let mut out: Vec<B256> = (0..4u8).map(|i| B256::from(st + U256::from(i))).collect();
    for (i, s) in words.iter().enumerate() {
        let bits = wd(&d, i + 2);
        if !bits.is_zero() {
            out.push(B256::from(*s));
            for t in (0..256usize).filter(|&j| bits.bit(j)).map(|j| slot(((lo + i as i64) * 256 + j as i64) * ts, st + U256::from(4u8))) {
                out.extend((0..3u8).map(|k| B256::from(t + U256::from(k))));
            }
        }
    }
    Some(Probe::Slots(pm, out))
}

pub type Span = ((Address, B256), (i64, i64));

/// What `Graph::foretold` replaced: each word, the slot it held (value, owner), its last write (block, value), and
/// whether it was taken as a write (else as a word keyed by the next block's number).
pub type Undo = (Vec<((Address, B256), Option<(B256, u32)>, Option<(u64, B256)>, bool)>, HashSet<u32>, HashSet<u32>);

/// Words a tick bitmap has either side of zero at most (887,272 ticks at spacing 1 are 3,466 words; one more).
const KW: i64 = 3467;

/// The slot of each word -KW..=KW of the bitmap at mapping slot `base`, and each slot's word: made once a base (pools with
/// storage of their own share a handful of bases), 64 bases at most.
fn words(base: B256) -> Option<&'static (Vec<B256>, FxMap<B256, i64>)> {
    static T: std::sync::OnceLock<std::sync::RwLock<FxMap<B256, &'static (Vec<B256>, FxMap<B256, i64>)>>> = std::sync::OnceLock::new();
    let t = T.get_or_init(Default::default);
    if let Some(&x) = t.read().unwrap().get(&base) {
        return Some(x);
    }
    let mut t = t.write().unwrap();
    if !t.contains_key(&base) {
        if t.len() >= 64 {
            return None;
        }
        let keys: Vec<B256> = (-KW..=KW).map(|k| keccak256([int(k), base.0].concat())).collect();
        let back = keys.iter().enumerate().map(|(i, k)| (*k, i as i64 - KW)).collect();
        t.insert(base, Box::leak(Box::new((keys, back))));
    }
    t.get(&base).copied()
}

/// The slot of word `k` of the bitmap at mapping slot `base`. Uses the precomputed table for `|k| <= KW`
/// (zero keccak, zero heap allocation) and stack buffer outside it.
pub fn word_key(base: B256, k: i64) -> B256 {
    if (-KW..=KW).contains(&k)
        && let Some(t) = words(base)
    {
        return t.0[(k + KW) as usize];
    }
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(&int(k));
    buf[32..].copy_from_slice(&base.0);
    keccak256(buf)
}

/// Per contract, the non-zero words of each long bitmap it holds whole (`Graph::full`): (base, first word, last word, a
/// bit a word from the first). Made on demand (`Graph::nonzero`), kept right by every change of a slot (`Graph::note`),
/// never saved; a copy of the graph starts without.
#[derive(Default)]
pub struct Nz(std::sync::RwLock<FxMap<Address, Vec<(B256, i64, i64, std::sync::Arc<Vec<u64>>)>>>);

impl Clone for Nz {
    fn clone(&self) -> Self {
        Nz::default()
    }
}

/// Slot `s` of `a` has value `v` from now: the lists of non-zero bitmap words (`Graph::nonzero`) follow.
fn note(nz: &mut Nz, a: Address, s: B256, v: B256) {
    let Some(l) = nz.0.get_mut().unwrap().get_mut(&a) else { return };
    for (base, lo, hi, bits) in l {
        if let Some(&k) = words(*base).and_then(|t| t.1.get(&s)).filter(|k| (*lo..=*hi).contains(k)) {
            let (i, b) = (((k - *lo) / 64) as usize, 1u64 << ((k - *lo) % 64));
            let bits = std::sync::Arc::make_mut(bits);
            bits[i] = if v.is_zero() { bits[i] & !b } else { bits[i] | b };
        }
    }
}

/// The slots of a span's words: (contract, slot).
pub fn span_keys(s: &Span) -> impl Iterator<Item = (Address, B256)> + '_ {
    let base = U256::from_be_bytes(s.0.1.0);
    (s.1.0..=s.1.1).map(move |k| (s.0.0, B256::from(keccak256([int(k), w(base)].concat()))))
}

/// Tick-bitmap layouts of the V3 family: Uniswap 6, PancakeSwap 7, 8, Ramses' namespaced base + 10.
fn v3_bases() -> [U256; 4] {
    let ramses = U256::from_str_radix("f047b0c59244a0faf8e48cb6b6fde518e6717176152b6dd953628cd9dccb2800", 16).unwrap();
    [U256::from(6u8), U256::from(7u8), U256::from(8u8), ramses + U256::from(10u8)]
}

/// The spans of pool `p` held in `g.full`: (base slot, first word, last word).
pub fn spans_of(g: &Graph, p: &Pool) -> Vec<(U256, i64, i64)> {
    let bases = match p.fam {
        Fam::V4 => vec![U256::from_be_bytes(keccak256([p.id.0, n(6)].concat()).0) + U256::from(5u8)],
        Fam::V3 => v3_bases().to_vec(),
        _ => vec![],
    };
    bases.into_iter().filter_map(|b| g.full.get(&(p.addr, B256::from(b))).map(|&(lo, hi)| (b, lo, hi))).collect()
}

/// The tick-bitmap words a V3/V4 pool's load read (Graph::full): the bitmap (contract, base slot) and its word interval.
/// V4: the `ticks` scan reads every word. V3: the probe swaps walk the bitmap word by word from the current tick toward
/// each price limit (until the limit, or the input runs out), so the interval is the run of words around the current
/// one the traces read. Each layout (`v3_bases`; rows of the compressed tick, or of the tick for Algebra 1.9) whose
/// current word they read gives one; every one is a fact.
pub fn span(p: &Pool, rpc: &Rpc, b: u64, calls: &[Probe], all: &[Slot]) -> Vec<Span> {
    let key = |k: i64, base: U256| B256::from(keccak256([int(k), w(base)].concat()));
    match p.fam {
        Fam::V4 if calls.iter().any(|c| matches!(c, Probe::Slots(a, _) if *a == p.addr)) => {
            let ts = wd(&p.arg(1).0, 0).saturating_to::<i64>().max(1);
            let st = U256::from_be_bytes(keccak256([p.id.0, n(6)].concat()).0);
            vec![((p.addr, B256::from(st + U256::from(5u8))), ((-887272i64).div_euclid(ts) >> 8, 887272i64.div_euclid(ts) >> 8))]
        }
        Fam::V3 => {
            let Some(ts) = ecall(rpc, b, p.addr, &cd("tickSpacing()", &[])).filter(|d| d.len() >= 32).map(|d| wd(&d, 0).saturating_to::<i64>().max(1)) else { return vec![] };
            let Some(s0) = all.iter().find(|x| x.0 == p.addr && x.1 == B256::ZERO).map(|x| U256::from_be_bytes(x.2.0)) else { return vec![] };
            let read: HashSet<B256> = all.iter().filter(|x| x.0 == p.addr).map(|x| x.1).collect();
            let tick = ((((s0 >> 160usize) & U256::from(0xffffffu32)).to::<u32>() << 8) as i32 >> 8) as i64;
            let mut out: Vec<Span> = vec![];
            for base in v3_bases() {
                if let Some(wc) = [tick.div_euclid(ts) >> 8, tick >> 8].into_iter().find(|&wc| read.contains(&key(wc, base))) {
                    let (mut lo, mut hi) = (wc, wc);
                    while read.contains(&key(lo - 1, base)) {
                        lo -= 1;
                    }
                    while read.contains(&key(hi + 1, base)) {
                        hi += 1;
                    }
                    out.push(((p.addr, B256::from(base)), (lo, hi)));
                }
            }
            out
        }
        _ => vec![],
    }
}

pub fn qbs(id: B256, amt: U256, a: Address, c: Address) -> Vec<u8> {
    let (z, o) = (n(0), n(1));
    cd("queryBatchSwap(uint8,(bytes32,uint256,uint256,uint256,bytes)[],address[],(address,bool,address,bool))", &[z, n(0xe0), n(0x1e0), aw(DEAD), z, aw(DEAD), z, o, n(0x20), id.0, z, o, w(amt), n(0xa0), z, n(2), aw(a), aw(c)])
}

pub fn v3swap(pool: Address, a: Address, c: Address, amt: U256) -> Vec<u8> {
    cd("swap((uint8,address,address,address,uint256,uint256,bytes))", &[n(0x20), n(0), aw(pool), aw(a), aw(c), w(amt), n(0), n(0xe0), n(0)])
}

pub fn probes(p: &Pool, rpc: &Rpc, b: u64) -> (Vec<Probe>, Vec<Address>) {
    let lim = |x: bool| if x { U256::from(4295128740u64) } else { U256::from_str_radix("1461446703485210103287273052203988822378723970341", 10).unwrap() };
    let e = |x: u8| U256::from(10u8).pow(U256::from(x));
    let (z, o, one) = (n(0), n(1), U256::from(1u8));
    let max = (one << 127usize) - one;
    let from = p.args.get(3).map(|x| Address::from_word(*x)).unwrap_or(DEAD);
    let at = |d: Vec<u8>| Probe::Call(DEAD, p.addr, d, None);
    let get = |s: &str, args: &[[u8; 32]]| ecall(rpc, b, p.addr, &cd(s, args)).unwrap_or_default();
    let i64of = |d: Vec<u8>| (d.len() >= 32).then(|| wd(&d, 0).as_limbs()[0] as i64);
    let mut tk = p.tokens.clone();
    let v: Vec<Probe> = match p.fam {
        Fam::V2 | Fam::Kyber => {
            let h = w(one << 200usize);
            let mut v = vec![at(cd("swap(uint256,uint256,address,bytes)", &[h, z, aw(DEAD), n(0x80), z])), at(cd("swap(uint256,uint256,address,bytes)", &[z, h, aw(DEAD), n(0x80), z]))];
            v.extend(tk.iter().map(|&t| at(cd("getAmountOut(uint256,address)", &[w(e(18)), aw(t)]))));
            v.push(at(cd("getReserves()", &[])));
            if p.fam == Fam::Kyber {
                v.push(at(cd("getTradeInfo()", &[])));
            }
            v
        }
        Fam::V3 => [true, false]
            .into_iter()
            .flat_map(|x| {
                let f = if x { o } else { z };
                [at(cd("swap(address,bool,int256,uint160,bytes)", &[aw(DEAD), f, w(e(40)), w(lim(x)), n(0xa0), z])), at(cd("swap(address,int256,bool,uint160,bytes)", &[aw(DEAD), w(e(40)), f, w(lim(x)), n(0xa0), z]))]
            })
            .collect(),
        Fam::V4 => {
            let key = [aw(tk[0]), aw(tk[1]), p.arg(0).0, p.arg(1).0, p.arg(2).0];
            let swap = |x: bool, amt: U256| lock(from, p.addr, &cd("swap((address,address,uint24,int24,address),(bool,int256,uint160),bytes)", &[&key[..], &[if x { o } else { z }, w(U256::ZERO.wrapping_sub(amt)), w(lim(x)), n(0x120), z]].concat()));
            let mut v: Vec<Probe> = [true, false].into_iter().map(|x| swap(x, max)).collect();
            v.extend([true, false].into_iter().map(|x| swap(x, unit(rpc, b, tk[!x as usize], 0))));
            v.extend(ticks(rpc, b, p.addr, keccak256([p.id.0, n(6)].concat()), wd(&p.arg(1).0, 0)));
            v
        }
        Fam::Trident => {
            let bento = wa(&get("bento()", &[]), 0);
            let mut v: Vec<Probe> = tk.iter().map(|&t| at(cd("getAmountOut(bytes)", &[n(0x20), n(0x40), aw(t), w(unit(rpc, b, t, -3).max(U256::from(1000u64)))]))).collect();
            v.extend(tk.iter().map(|&t| Probe::Call(DEAD, bento, cd("toShare(address,uint256,bool)", &[aw(t), w(unit(rpc, b, t, 0)), z]), None)));
            v
        }
        Fam::Dodo => vec![at(cd("querySellBase(address,uint256)", &[aw(DEAD), o])), at(cd("querySellQuote(address,uint256)", &[aw(DEAD), o]))],
        Fam::Dodo1 => vec![at(cd("sellBaseToken(uint256,uint256,bytes)", &[n(1000), z, n(0x60), z])), at(cd("buyBaseToken(uint256,uint256,bytes)", &[n(1000), w(one << 255usize), n(0x60), z]))],
        Fam::Shark => [(true, "minPrice()"), (false, "maxPrice()")].into_iter().map(|(x, s)| at(cd("quote((uint160,uint128,bool,bool))", &[w(wd(&get(s, &[]), 0)), w((one << 127usize) - one), o, if x { o } else { z }]))).collect(),
        Fam::Virtu => {
            if tk.len() < 2 {
                tk = ["token0()", "token1()"].iter().map(|s| wa(&get(s, &[]), 0)).filter(|a| !a.is_zero()).collect();
            }
            ["getBalances()", "fee()", "vFee()"].iter().map(|s| at(cd(s, &[]))).collect()
        }
        Fam::Fluid => {
            let c = get("constantsView()", &[]);
            tk = vec![wa(&c, 9), wa(&c, 10)];
            [0, 1].iter().map(|&i| at(cd("swapIn(bool,uint256,uint256,address)", &[n(1 - i as u64), w(unit(rpc, b, tk[i], -3)), z, aw(DEAD)]))).collect()
        }
        Fam::Metric => {
            let (im, pr) = (get("getImmutables()", &[]), get("getSellAndBuyPrices()", &[]));
            let cap = |s: U256| if s.is_zero() { U256::ZERO } else { ((one << 128usize) - one) / s }.min((one << 127usize) - one);
            let (sell, buy) = (wd(&pr, 0), wd(&pr, 1));
            let mut v: Vec<Probe> = [(true, wd(&im, 3)), (false, wd(&im, 4))]
                .into_iter()
                .flat_map(|(x, s)| {
                    let (f, a) = (if x { o } else { z }, w(cap(s)));
                    [
                        at(cd("swap(address,bool,int128,uint128,bytes,bytes)", &[aw(DEAD), f, a, z, n(0xc0), n(0xe0), z, z])),
                        at(cd("simulateSwapAndRevert(address,address,bool,int128,uint128,uint128,uint128,uint128,bytes)", &[aw(DEAD), aw(DEAD), f, a, z, w(sell), w(buy), w((sell + buy) >> 1usize), n(0x120), z])),
                    ]
                })
                .collect();
            let (lo, hi) = (wd(&im, 9).as_limbs()[0] as i64, wd(&im, 10).as_limbs()[0] as i64);
            if im.len() >= 352 && hi >= lo && hi - lo <= 512 {
                v.push(Probe::Slots(p.addr, (lo..=hi).map(|i| keccak256([int(i), n(4)].concat())).collect()));
            }
            v
        }
        Fam::Curve => {
            let coin = |i: u64| [("coins(uint256)", i), ("coins(int128)", i)].iter().map(|(s, i)| get(s, &[n(*i)])).find(|d| d.len() >= 32).map(|d| wa(&d, 0));
            tk = (0..8).map_while(coin).filter(|a| !a.is_zero()).collect();
            if tk.is_empty() {
                vec![]
            } else {
                let dx = w(unit(rpc, b, tk[0], 0));
                vec![
                    at(cd("get_dy(int128,int128,uint256)", &[z, o, dx])),
                    at(cd("get_dy(uint256,uint256,uint256)", &[z, o, dx])),
                    at(cd("get_dy_underlying(int128,int128,uint256)", &[o, z, w(e(6))])),
                    at(cd("get_dy_underlying(int128,int128,uint256)", &[z, o, dx])),
                ]
            }
        }
        Fam::Llamma => {
            tk = (0..2).map(|i| get("coins(uint256)", &[n(i)])).filter(|d| d.len() >= 32).map(|d| wa(&d, 0)).collect();
            let big = w(one << 100usize);
            let mut v = vec![at(cd("get_dy(uint256,uint256,uint256)", &[z, o, big])), at(cd("get_dy(uint256,uint256,uint256)", &[o, z, big]))];
            if let (Some(lo), Some(hi)) = (i64of(get("min_band()", &[])), i64of(get("max_band()", &[])))
                && hi >= lo
                && hi - lo <= 4096
            {
                v.push(Probe::Slots(p.addr, (lo..=hi).flat_map(|i| [keccak256([n(15), int(i)].concat()), keccak256([n(16), int(i)].concat())]).collect()));
            }
            v
        }
        Fam::Dfx => {
            tk = (0..2).map(|i| wa(&get("derivatives(uint256)", &[n(i)]), 0)).filter(|a| !a.is_zero()).collect();
            cyc(&tk).into_iter().map(|(i, j)| at(cd("viewOriginSwap(address,address,uint256)", &[aw(tk[i]), aw(tk[j]), w(unit(rpc, b, tk[i], 0))]))).collect()
        }
        Fam::Well => {
            if tk.len() < 2 {
                tk = arr(&get("tokens()", &[]), 0).into_iter().map(|x| Address::from_word(B256::from(x))).collect();
            }
            cyc(&tk).into_iter().map(|(i, j)| at(cd("getSwapOut(address,address,uint256)", &[aw(tk[i]), aw(tk[j]), w(unit(rpc, b, tk[i], 0))]))).collect()
        }
        Fam::BalV2 => {
            let r = ecall(rpc, b, p.hub, &cd("getPoolTokens(bytes32)", &[p.id.0])).unwrap_or_default();
            tk = arr(&r, 0).into_iter().map(|x| Address::from_word(B256::from(x))).collect();
            let bal = arr(&r, 1);
            cyc(&tk)
                .into_iter()
                .map(|(i, j)| {
                    let amt = if tk[i] == p.addr { e(12) } else { (bal.get(i).copied().unwrap_or_default() / U256::from(1000u64)).max(one) };
                    Probe::Call(DEAD, p.hub, qbs(p.id, amt, tk[i], tk[j]), None)
                })
                .collect()
        }
        Fam::BalV3 => {
            let bal = arr(&ecall(rpc, b, p.hub, &cd("getPoolTokenInfo(address)", &[aw(p.addr)])).unwrap_or_default(), 2);
            cyc(&tk)
                .into_iter()
                .map(|(i, j)| {
                    let amt = (bal.get(i).copied().unwrap_or_default() / U256::from(1000u64)).max(one);
                    lock(DEAD, p.hub, &v3swap(p.addr, tk[i], tk[j], amt))
                })
                .collect()
        }
        Fam::Woofi => {
            let q = wa(&get("quoteToken()", &[]), 0);
            let logs = rpc.call("eth_getLogs", json!([{"address": p.addr, "topics": [keccak256(SWAPS[0].0)], "fromBlock": hexn(b.saturating_sub(200_000)), "toBlock": hexn(b)}])).unwrap_or_default();
            let mut s: Vec<Address> = logs.as_array().into_iter().flatten().flat_map(|l| [1, 2].map(|i| l["topics"][i].as_str().and_then(|x| x.parse::<B256>().ok()).map(Address::from_word))).flatten().filter(|&t| t != q).collect();
            s.sort();
            s.dedup();
            tk = std::iter::once(q).chain(s).collect();
            if q.is_zero() { vec![] } else { tk[1..].iter().flat_map(|&t| [at(cd("query(address,address,uint256)", &[aw(t), aw(q), w(unit(rpc, b, t, -3))])), at(cd("query(address,address,uint256)", &[aw(q), aw(t), w(unit(rpc, b, q, 0))]))]).collect() }
        }
        Fam::Psm3 => {
            tk = ["usdc()", "usds()", "susds()"].iter().map(|s| wa(&get(s, &[]), 0)).filter(|a| !a.is_zero()).collect();
            let mut v: Vec<Probe> = tk.iter().flat_map(|&a| tk.iter().filter(move |&&c| c != a).map(move |&c| (a, c))).map(|(a, c)| at(cd("previewSwapExactIn(address,address,uint256)", &[aw(a), aw(c), w(unit(rpc, b, a, 0))]))).collect();
            v.extend(tk.iter().map(|&t| Probe::Call(DEAD, t, cd("balanceOf(address)", &[aw(p.addr)]), None)));
            v.push(at(cd("pocket()", &[])));
            v
        }
        Fam::Wombat => {
            let r = get("getTokens()", &[]);
            tk = arr(&r, 0).into_iter().map(|x| Address::from_word(B256::from(x))).collect();
            tk.iter().flat_map(|&a| tk.iter().filter(move |&&c| c != a).map(move |&c| (a, c))).map(|(a, c)| at(cd("quotePotentialSwap(address,address,int256)", &[aw(a), aw(c), w(e(30))]))).collect()
        }
        Fam::Saddle => {
            tk = (0..8).map_while(|i| Some(get("getToken(uint8)", &[n(i)])).filter(|d| d.len() >= 32).map(|d| wa(&d, 0))).collect();
            cyc(&tk).into_iter().map(|(i, j)| at(cd("calculateSwap(uint8,uint8,uint256)", &[n(i as u64), n(j as u64), w(unit(rpc, b, tk[i], 0))]))).collect()
        }
        Fam::Lb => [true, false]
            .into_iter()
            .flat_map(|y| {
                let f = if y { o } else { z };
                [at(cd("getSwapOut(uint128,bool)", &[w((one << 128usize) - one), f])), Probe::Call(DEAD, p.addr, cd("swap(bool,address)", &[f, aw(DEAD)]), code(tk[if y { 0 } else { 1 }], BIG))]
            })
            .collect(),
        Fam::Maverick => {
            let act = wd(&get("getState()", &[]), 5).as_limbs()[0] as i32 as i64;
            let max = 322378 / (wd(&p.arg(0).0, 0).saturating_to::<i64>().max(1));
            [(true, (act + 15000).min(max)), (false, (act - 15000).max(-max))]
                .into_iter()
                .map(|(a, t)| at(cd("swap(address,(uint256,bool,bool,int32),bytes)", &[aw(DEAD), w(one << 127usize), if a { o } else { z }, z, int(t), n(0xc0), o, z])))
                .collect()
        }
        Fam::Izi => vec![
            at(cd("swapY2X(address,uint128,int24,bytes)", &[aw(DEAD), w(one << 127usize), int(800000), n(0x80), o, z])),
            at(cd("swapX2Y(address,uint128,int24,bytes)", &[aw(DEAD), w(one << 127usize), int(-800000), n(0x80), o, z])),
        ],
        Fam::Grid => {
            let price = wd(&get("slot0()", &[]), 0).max(one);
            let top = (one << 255usize) - one;
            vec![
                at(cd("swap(address,bool,int256,uint160,bytes)", &[aw(DEAD), o, w(((one << 254usize) / price).min(top)), n(989315), n(0xa0), o, z])),
                at(cd("swap(address,bool,int256,uint160,bytes)", &[aw(DEAD), z, w(price.checked_shl(62).unwrap_or(top).min(top)), w(U256::from_str_radix("1461300573427867316570072651998408279850435624080", 10).unwrap()), n(0xa0), o, z])),
            ]
        }
        Fam::Ekubo => [(false, U256::from(4611797791050542631u64)), (true, U256::from_str_radix("79227682466138141934206691491", 10).unwrap())]
            .into_iter()
            .map(|(t1, limit)| {
                let params = (limit << 160usize) | (((one << 127usize) - one) << 32usize) | (U256::from(t1 as u8) << 31usize) | U256::from(0x7fffffffu64);
                let data = [&sel("lock()")[..], &aw(p.addr), &[0u8; 4], &aw(tk[0]), &aw(tk[1]), &p.arg(0).0, &w(params)].concat();
                Probe::Call(DEAD, p.addr, data, code(DEAD, EKUBO))
            })
            .collect(),
        Fam::PcsCl | Fam::PcsBin => {
            let vault = wa(&get("vault()", &[]), 0);
            let key = [aw(tk[0]), aw(tk[1]), p.arg(0).0, aw(p.addr), p.arg(1).0, p.arg(2).0];
            [true, false]
                .into_iter()
                .map(|x| {
                    let f = if x { o } else { z };
                    let inner = if p.fam == Fam::PcsCl {
                        cd("swap((address,address,address,address,uint24,bytes32),(bool,int256,uint160),bytes)", &[&key[..], &[f, w(U256::ZERO.wrapping_sub(max)), w(lim(x)), n(0x140), z]].concat())
                    } else {
                        cd("swap((address,address,address,address,uint24,bytes32),bool,int128,bytes)", &[&key[..], &[f, w(U256::ZERO.wrapping_sub(max)), n(0x120), z]].concat())
                    };
                    locked(from, vault, "lock(bytes)", p.addr, &inner)
                })
                .collect()
        }
    };
    (v, tk)
}

pub fn run(rpc: &Rpc, b: u64, calls: &[Probe]) -> (Vec<Slot>, String) {
    let (mut all, mut err) = (vec![], String::new());
    for c in calls {
        match c {
            Probe::Call(from, to, data, ov) => match reads(rpc, b, *from, *to, data, ov) {
                Ok(r) => all.extend(r),
                Err(e) => err = e,
            },
            // bulk scans (ticks, bands, bins): every value read is kept, zeros too (a quote that reads them must not miss);
            // the bitmap words they skip are covered by spans
            Probe::Slots(a, ss) => {
                for ch in ss.chunks(256) {
                    match rpc.batch(ch.iter().map(|s| ("eth_getStorageAt", json!([a, s, hexn(b)]))).collect()) {
                        Ok(r) if r.len() == ch.len() => {
                            for (s, v) in ch.iter().zip(r) {
                                match v.as_str().and_then(|x| x.parse::<B256>().ok()) {
                                    Some(v) => all.push((*a, *s, v)),
                                    None => err = format!("storage read failed at {a} {s}"),
                                }
                            }
                        }
                        Ok(r) => err = format!("{} of {} storage reads answered", r.len(), ch.len()),
                        Err(e) => err = e,
                    }
                }
            }
        }
    }
    (all, err)
}

/// Addresses whose writes the mirror does not follow: our simulation sender and the precompiles. ArbOS state (block
/// hashes, L1 pricing) and the zero address are followed like any contract: quotes read them (BLOCKHASH, balances).
pub(crate) fn system(a: &Address) -> bool {
    *a == DEAD || !a.is_zero() && *a != ARBOS && a.0[..18].iter().all(|&b| b == 0)
}

fn storage(r: &Value) -> Vec<Slot> {
    let mut out = vec![];
    for (a, v) in r.as_object().into_iter().flatten() {
        let (Ok(a), Some(m)) = (a.parse::<Address>(), v["storage"].as_object()) else { continue };
        if system(&a) {
            continue;
        }
        out.extend(m.iter().filter_map(|(s, x)| Some((a, s.parse().ok()?, x.as_str()?.parse().ok()?))));
    }
    out
}

fn balances(r: &Value) -> Vec<Slot> {
    r.as_object().into_iter().flatten().filter_map(|(a, v)| Some((a.parse::<Address>().ok().filter(|a| !system(a))?, BAL, B256::from(U256::from_str_radix(v["balance"].as_str()?.trim_start_matches("0x"), 16).ok()?)))).collect()
}

pub fn reads(rpc: &Rpc, block: u64, from: Address, to: Address, data: &[u8], ov: &Option<Value>) -> Result<Vec<Slot>, String> {
    let mut cfg = json!({"tracer": "prestateTracer", "tracerConfig": {"disableCode": true}, "timeout": "60s"});
    if let Some(o) = ov {
        cfg["stateOverrides"] = o.clone();
    }
    let r = rpc.call("debug_traceCall", json!([{"from": from, "to": to, "data": hex::encode_prefixed(data), "gas": "0x1dcd6500"}, hexn(block), cfg]))?;
    Ok(storage(&r).into_iter().chain(balances(&r)).collect())
}

pub fn writes(tx: &Value) -> Result<Vec<Slot>, String> {
    let result = &tx["result"];
    if tx.get("error").is_some() || result.get("error").is_some() || result.is_null() {
        return Err(format!("trace failed: {}", tx.to_string().chars().take(200).collect::<String>()));
    }
    let (pre, post) = (&result["pre"], &result["post"]);
    let mut updated = Vec::new();
    let mut balances = Vec::new();
    let mut malformed_post_value = false;
    for (name, after) in post.as_object().into_iter().flatten() {
        let Ok(a) = name.parse::<Address>() else { continue };
        if system(&a) { continue }
        if let Some(balance) = after["balance"].as_str().and_then(|v| U256::from_str_radix(v.trim_start_matches("0x"), 16).ok()) {
            balances.push((a, BAL, B256::from(balance)));
        }
        for (key, value) in after["storage"].as_object().into_iter().flatten() {
            let Ok(key) = key.parse::<B256>() else { continue };
            if let Some(value) = value.as_str().and_then(|v| v.parse::<B256>().ok()) {
                updated.push((a, key, value));
            } else {
                malformed_post_value = true;
            }
        }
    }

    // An omitted post slot is a clear. For the usual unchanged key spelling,
    // skip decoding both pre words when a valid post already supplied the slot.
    let mut cleared = Vec::new();
    for (name, before) in pre.as_object().into_iter().flatten() {
        let Some(slots) = before["storage"].as_object() else { continue };
        let Ok(a) = name.parse::<Address>() else { continue };
        if system(&a) { continue }
        let after = post.get(name).and_then(|account| account["storage"].as_object());
        for (key, value) in slots {
            if !malformed_post_value && after.is_some_and(|m| m.contains_key(key)) { continue }
            let Ok(key) = key.parse::<B256>() else { continue };
            if value.as_str().is_some_and(|v| v.parse::<B256>().is_ok()) {
                cleared.push((a, key, B256::ZERO));
            }
        }
    }
    if !cleared.is_empty() {
        cleared.append(&mut updated);
        updated = cleared;
    }
    // Match the original normalized-key map even if text keys use different
    // case or prefixes. Stable sorting leaves the last valid post value last.
    updated.sort_by_key(|s| (s.0, s.1));
    updated.dedup_by(|later, earlier| {
        if (earlier.0, earlier.1) != (later.0, later.1) { return false }
        earlier.2 = later.2;
        true
    });
    updated.extend(balances);
    Ok(updated)
}

#[test]
fn trace_writes_preserve_alias_order_and_clears() {
    let address = "0xabababababababababababababababababababab";
    let account = address.parse::<Address>().unwrap();
    let first = format!("0x{:064x}", 1);
    let second = format!("0x{:064x}", 2);
    let third = format!("0x{:064x}", 3);
    let key = format!("0x{:064x}", 0xab);
    let alias = key.to_uppercase().replace("0X", "0x");
    let tx = json!({"result":{
        "pre": {address:{"storage":{&first:&third,&second:&third,&third:false}}},
        "post": {address:{"storage":{&second:"bad",&alias:&first,&key:&second},"balance":"0x3"}}
    }});
    let zero = B256::ZERO;
    assert_eq!(writes(&tx).unwrap(), vec![
        (account, first.parse().unwrap(), zero),
        (account, second.parse().unwrap(), zero),
        (account, key.parse().unwrap(), second.parse().unwrap()),
        (account, BAL, third.parse().unwrap()),
    ]);
}

pub fn diff(rpc: &Rpc, block: u64) -> Result<Vec<Vec<Slot>>, String> {
    diff_raw(rpc,block,false).0
}

fn decode_trace(response: ureq::Response, times: &mut TraceTimes) -> Result<Value, String> {
    use std::io::Read;
    let envelope = if times.mode != 0 {
        let mut bytes = Vec::new();
        response.into_reader().read_to_end(&mut bytes).map_err(|e| e.to_string())?;
        times.body = super::ms();
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?
    } else {
        response.into_json().map_err(|e| e.to_string())?
    };
    times.parsed = super::ms();
    Rpc::result(envelope)
}

#[cfg(test)]
#[test]
fn buffered_trace_matches_streaming_decoder() {
    let pref = r#"{"jsonrpc":"2.0","id":1,"result":[{"result":{"pre":{},"post":{}}}]}"#;
    let error = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"unavailable"}}"#;
    for payload in [pref, error, r#"{"result":null}"#, r#"{"result":[]}"#, r#"{"result":["#] {
        let read = |buffered| {
            let mut times = TraceTimes { mode: u8::from(buffered), ..Default::default() };
            decode_trace(ureq::Response::new(200, "OK", payload).unwrap(), &mut times)
        };
        let (old, new) = (read(false), read(true));
        assert_eq!(old.is_ok(), new.is_ok());
        if old.is_ok() || payload == error { assert_eq!(old, new); }
    }
}

pub fn diff_raw(rpc: &Rpc, block: u64, keep: bool) -> (Result<Vec<Vec<Slot>>,String>, Option<Value>, TraceTimes) {
    let tracer = json!({"tracer":"prestateTracer", "tracerConfig":{"diffMode":true,"disableCode":true}});
    let (trace, times) = read_block_trace(rpc, "debug_traceBlockByNumber", json!([hexn(block),tracer]));
    let value = match trace { Ok(r) => r, Err(e) => return (Err(e), None, times) };
    let result = value.as_array().ok_or_else(|| "no transactions".to_owned()).and_then(|txs| txs.iter().map(writes).collect());
    (result, keep.then_some(value), times)
}

// ArbOS credits fee accounts outside ordinary EVM opcode tracing. The in-process
// hooks record original balances and read the actual post-revert balance at tx end.
const BALANCE_TRACER: &str = r#"{
    seen: {}, fault: function() {},
    onBalanceChange: function(change) {
        var addr = change.addr.toLowerCase();
        if (this.seen[addr] === undefined) this.seen[addr] = change.prev.toString();
    },
    result: function(ctx, db) {
        var balances = {};
        for (var addr in this.seen) {
            var finalValue = db.getBalance(toAddress(addr));
            if (finalValue.toString(10) !== this.seen[addr]) balances[addr] = finalValue.toString(16);
        }
        return balances;
    }
}"#;

#[path = "m1_native.rs"]
mod m1_native;
pub(crate) use m1_native::BlockWrites;

pub(crate) fn canonical_diff(rpc: &Rpc, hash: B256, header: &Value, keep: bool, native: bool)
    -> (Result<BlockWrites,String>, Option<Value>, TraceTimes) {
    if native && !keep {
        let (writes, times) = m1_native::trace(rpc, hash, header);
        // An older node hands an unregistered tracer name to Goja. Other errors
        // (including malformed or partial native results) must retry the canonical block.
        if !writes.as_ref().is_err_and(|e| e.contains("ReferenceError: m1WritesTracer is not defined")) {
            return (writes, None, times);
        }
    }
    let (writes, raw, times) = diff_hash(rpc, hash, header, keep);
    (writes.map(BlockWrites::from), raw, times)
}

pub(crate) fn diff_hash(rpc: &Rpc, hash: B256, header: &Value, keep: bool) -> (Result<Vec<Vec<Slot>>, String>, Option<Value>, TraceTimes) {
    let tracer = json!({"tracer":"muxTracer", "tracerConfig":{
        "prestateTracer":{"diffMode":true,"disableCode":true}, (BALANCE_TRACER):{}
    }});
    let (response, times) = read_block_trace(rpc, "debug_traceBlockByHash", json!([hash,tracer]));
    let decoded = response.and_then(|r| unpack_canonical_trace(r, header, keep));
    match decoded { Ok((words, raw)) => (Ok(words), raw, times), Err(e) => (Err(e), None, times) }
}

fn unpack_canonical_trace(mut response: Value, header: &Value, keep: bool) -> Result<(Vec<Vec<Slot>>, Option<Value>), String> {
    let txs = response.as_array_mut().ok_or("missing canonical traces")?;
    let expected = header["transactions"].as_array().ok_or("missing transaction hashes")?;
    if txs.len() != expected.len() { return Err("canonical trace count mismatch".into()); }
    let mut per_tx = Vec::with_capacity(txs.len());
    for (tx, hash) in txs.iter_mut().zip(expected) {
        if tx.get("error").is_some() || tx["txHash"] != *hash { return Err("canonical trace identity mismatch".into()); }
        let results = tx["result"].as_object_mut().ok_or("missing canonical trace result")?;
        let storage = results.remove("prestateTracer").ok_or("missing prestate trace")?;
        let native = results.remove(BALANCE_TRACER).ok_or("missing native balance trace")?;
        let native = native.as_object().ok_or("invalid native balance trace")?;
        tx["result"] = storage;
        let mut words = writes(tx)?;
        let mut tracked = std::collections::BTreeMap::new();
        for (addr, balance) in native {
            let addr: Address = addr.parse().map_err(|_| "invalid balance account")?;
            let balance = U256::from_str_radix(balance.as_str().ok_or("invalid native balance")?,16).map_err(|_| "invalid native balance")?;
            if !system(&addr) { tracked.insert(addr, B256::from(balance)); }
        }
        // Both tracers describe the same poststate. Keep standard trace-only changes
        // as well (e.g. a hook omitted by an older node). Storage order stays unchanged.
        let post_balances = balances(&tx["result"]["post"]);
        words.truncate(words.len() - post_balances.len());
        for (addr,_,value) in post_balances {
            if tracked.insert(addr,value).is_some_and(|other| other != value) {
                return Err("canonical balance observations disagree".into());
            }
        }
        words.extend(tracked.into_iter().map(|(a,v)| (a,BAL,v)));
        per_tx.push(words);
    }
    Ok((per_tx, keep.then_some(response)))
}

#[test]
fn canonical_fallback_preserves_native_fees_zero_and_raw_trace() {
    let tx=B256::repeat_byte(1);let a=Address::repeat_byte(5);let fee=Address::repeat_byte(7);let cleared=Address::repeat_byte(8);
    let header=json!({"transactions":[tx]});
    let normal=json!({"pre":{},"post":{a.to_string():{"balance":"0x9"}}});
    let row=json!({"txHash":tx,"result":{"prestateTracer":normal,(BALANCE_TRACER):{a.to_string():"9",fee.to_string():"a",cleared.to_string():"0"}}});
    let (writes,raw)=unpack_canonical_trace(json!([row]),&header,true).unwrap();
    assert_eq!(writes[0],vec![(a,BAL,B256::from(U256::from(9))), (fee,BAL,B256::from(U256::from(10))), (cleared,BAL,B256::ZERO)]);
    assert_eq!(raw.unwrap()[0],json!({"txHash":tx,"result":normal}));
    let mut wrong=row.clone();wrong["result"][BALANCE_TRACER][a.to_string()] = json!("b");
    assert!(unpack_canonical_trace(json!([wrong]),&header,false).is_err());
    assert!(unpack_canonical_trace(json!([row]),&json!({"transactions":[B256::ZERO]}),false).is_err());
}

fn read_block_trace(rpc: &Rpc, method: &str, params: Value) -> (Result<Value, String>, TraceTimes) {
    let mut times = TraceTimes { request: super::ms(), mode: super::M1_BUFFER.load(std::sync::atomic::Ordering::Relaxed), ..Default::default() };
    let value = (|| {
        let mut request = rpc.agent.post(&rpc.url);
        if times.mode == 2 { request = request.set("Accept-Encoding", "identity"); }
        let response = rpc.request(request, method, params)?;
        times.headers = super::ms();
        decode_trace(response, &mut times)
    })();
    (value, times)
}

#[derive(Default, Clone)]
pub struct Graph {
    /// Runtime-only. The B73A pool's entire V4 range was authenticated at a canonical
    /// checkpoint and kept as explicit storage keys through every subsequent block.
    pub(crate) b73a_verified: bool,
    pub pools: Vec<Pool>,
    pub at: Vec<u64>,
    /// (written only here in graph.rs, each write followed by `note`: the lists of non-zero bitmap words rest on it)
    pub slots: FxMap<(Address, B256), (B256, u32)>,
    pub more: FxMap<(Address, B256), Vec<u32>>,
    /// words bounds read that a write to would not mark their pools changed otherwise (`watch`): it changes them
    pub dep: FxMap<(Address, B256), Vec<u32>>,
    pub home: FxMap<Address, u32>,
    pub tokens: HashSet<Address>,
    pub ids: FxMap<(Address, B256), u32>,
    /// Receipts emitted elsewhere cannot identify a pool through the ID index.
    id_hubs: HashSet<Address>,
    /// Tick bitmaps (contract, base slot) read whole over a word interval at load (`span`): every non-empty word there is
    /// kept and every write since applied, so a word of the interval absent from the mirror is zero
    pub full: FxMap<(Address, B256), (i64, i64)>,
    // Last storage reset and last account removal, by account. Used by delayed worker reads.
    account_resets: FxMap<Address, (u64, u64)>,
    recent: FxMap<(Address, B256), (u64, B256)>,
    recent_at: FxMap<Address, Vec<(u64, B256)>>,
    pub block: u64,
    /// pools the last `apply` marked changed only through a slot another pool owns (`more`), or only through a word a
    /// bound of theirs read (`dep`: bounded again, an anchor only where that changed their bound)
    pub shared: HashSet<u32>,
    pub watched: HashSet<u32>,
    /// each V4 pool's own slot0 and liquidity slots in its manager (by layout), and the pool count it was built for
    v4own: FxMap<Address, FxMap<B256, u32>>,
    v4own_n: usize,
    /// the block of the last reset: a value read before it (in flight then) is never kept
    pub base: u64,
    /// words keyed by a block's number (`number`), by the block they were read at: dropped 64 blocks on
    numbered: std::collections::VecDeque<(u64, Vec<(Address, B256)>)>,
    nz: Nz,
    /// per pool: 0 not probed yet, 1 mirrored, 2 watched (empty: largest output under the threshold), 3+ failed probe
    /// (3 fewer than two tokens, 4 no reads from the pool, 5 other); and its measure, the largest output of token0 and of
    /// token1 (raw units, infinite: not measured, kept as live) and the rates token0 -> token1, token1 -> token0 at the
    /// smallest input that pays (`main::measure`)
    pub cls: Vec<u8>,
    pub meas: Vec<[f32; 4]>,
    /// per-contract slot mutation counter and global reset counter (used to skip unchanged re-bounds soundly)
    cgen: HashMap<Address, u64>,
    global_gen: u64,
}

impl Graph {
    pub fn add(&mut self, p: Pool) -> u32 {
        let i = self.pools.len() as u32;
        let identity = match p.fam {
            Fam::V4 | Fam::Ekubo | Fam::PcsCl | Fam::PcsBin => Some((p.addr, p.id)),
            Fam::BalV2 => Some((p.hub, p.id)),
            Fam::BalV3 => Some((p.hub, p.addr.into_word())),
            _ => None,
        };
        if let Some((hub, id)) = identity {
            self.ids.insert((hub, id), i);
            self.id_hubs.insert(hub);
        }
        self.tokens.extend(&p.tokens);
        self.pools.push(p);
        self.at.push(0);
        self.cls.push(0);
        self.meas.push([0.0; 4]);
        (self.pools.len() - 1) as u32
    }

    /// Snapshot of the whole graph at its block (snap.rs); the slots kept.
    pub fn save(&self, path: &str) -> std::io::Result<usize> {
        self.save_checkpoint(path, None)
    }

    pub fn save_checkpoint(&self, path: &str, hash: Option<B256>) -> std::io::Result<usize> {
        self.save_checkpoint_bound(path,hash,None)
    }

    pub(crate) fn save_checkpoint_bound(&self,path:&str,hash:Option<B256>,cursor:Option<crate::m1_chain::Binding>)->std::io::Result<usize> {
        use crate::snap::Bin;
        // slots fetched on demand with no pool reading them in its load (NONE: misses, learning references) are not saved:
        // they come back on the next miss, and keeping them made the snapshot slow enough to lose sync on restart. Kept
        // are the watched (`dep`) and those at a contract with a span (a manager's tick-bitmap word written after its pool's
        // load must survive: the span reads an absent word as zero)
        let spans: HashSet<Address> = self.full.keys().map(|k| k.0).collect();
        let mut kept = 0u64;
        crate::snap::save_graph_bound(path, hash.map(|h| (self.block, h)), cursor, |w| {
            self.pools.put(w);
            self.at.put(w);
            let count_at = w.len();
            0u64.put(w);
            for (key, value) in &self.slots {
                if value.1 != NONE || self.dep.contains_key(key) || spans.contains(&key.0) {
                    key.put(w);
                    value.put(w);
                    kept += 1;
                }
            }
            w[count_at..count_at + size_of::<u64>()].copy_from_slice(&kept.to_le_bytes());
            self.more.put(w);
            self.dep.put(w);
            self.home.put(w);
            self.tokens.put(w);
            self.ids.put(w);
            self.full.put(w);
            self.recent.put(w);
            self.recent_at.put(w);
            self.block.put(w);
        })
        .map(|_| kept as usize)
    }

    /// The snapshot at `path`.
    pub fn load(path: &str) -> Option<Graph> {
        crate::snap::load(path, b"V2GRAPH2", Self::decode_snapshot)
    }

    pub fn load_checkpoint(path: &str) -> Option<(Graph, Option<B256>)> {
        let (graph, anchor) = crate::snap::load_graph(path, Self::decode_snapshot)?;
        let hash = anchor.filter(|&(height, _)| height == graph.block).map(|(_, hash)| hash);
        Some((graph, hash))
    }

    fn decode_snapshot(r: &mut &[u8]) -> Option<Graph> {
        use crate::snap::Bin;
        let (pools, at, slots, more, dep): (Vec<Pool>, _, _, _, _) = (Bin::get(r)?, Bin::get(r)?, Bin::get(r)?, Bin::get(r)?, Bin::get(r)?);
        let (cls, meas) = (vec![0; pools.len()], vec![[0.0; 4]; pools.len()]);
        let (home, tokens, ids): (_, _, FxMap<(Address, B256), u32>) = (Bin::get(r)?, Bin::get(r)?, Bin::get(r)?);
        let id_hubs = ids.keys().map(|(hub, _)| *hub).collect();
        Some(Graph { b73a_verified:false, pools, at, slots, more, dep, home, tokens, ids, id_hubs, full: Bin::get(r)?, recent: Bin::get(r)?, recent_at: Bin::get(r)?, block: Bin::get(r)?, account_resets: Default::default(), shared: HashSet::new(), watched: HashSet::new(), v4own: FxMap::default(), v4own_n: 0, base: 0, numbered: Default::default(), nz: Default::default(), cls, meas, cgen: HashMap::new(), global_gen: 0 })
    }

    /// The pools' classes and measures (`cls`, `meas`) at the graph's block, by pool key (indices differ across cold starts).
    pub fn save_class(&self, path: &str) -> std::io::Result<()> {
        use crate::snap::Bin;
        crate::snap::save(path, b"V2CLASS1", |w| {
            self.block.put(w);
            let k: Vec<usize> = (0..self.pools.len()).filter(|&i| self.cls[i] != 0).collect();
            (k.len() as u64).put(w);
            for i in k {
                ((self.pools[i].addr, self.pools[i].id), self.cls[i]).put(w);
                self.meas[i].iter().for_each(|x| x.put(w));
            }
        })
    }

    /// The classes saved at `path` taken for the pools known (`seen`): the block they were saved at, None without a file.
    pub fn load_class(&mut self, path: &str, seen: &HashMap<(Address, B256), u32>) -> Option<u64> {
        use crate::snap::Bin;
        let (b, v) = crate::snap::load(path, b"V2CLASS1", |r| {
            let (b, n) = (u64::get(r)?, u64::get(r)?);
            let v: Option<Vec<(((Address, B256), u8), [f32; 4])>> = (0..n).map(|_| Some((Bin::get(r)?, [f32::get(r)?, f32::get(r)?, f32::get(r)?, f32::get(r)?]))).collect();
            Some((b, v?))
        })?;
        for ((k, c), m) in v {
            if let Some(&i) = seen.get(&k) {
                (self.cls[i as usize], self.meas[i as usize]) = (c, m);
            }
        }
        Some(b)
    }

    /// The pools a class file at `path` holds as mirrored (class 1), by address and id; none without a readable file.
    pub fn mirrored_in(path: &str) -> Vec<(Address, B256)> {
        use crate::snap::Bin;
        crate::snap::load(path, b"V2CLASS1", |r| {
            let (_block, n) = (u64::get(r)?, u64::get(r)?);
            let v: Option<Vec<(((Address, B256), u8), [f32; 4])>> = (0..n).map(|_| Some((Bin::get(r)?, [f32::get(r)?, f32::get(r)?, f32::get(r)?, f32::get(r)?]))).collect();
            Some(v?.into_iter().filter(|x| x.0.1 == 1).map(|x| x.0.0).collect::<Vec<_>>())
        })
        .unwrap_or_default()
    }

    /// The classed pools as `prices` reads them, a copy another thread can work on: those of two tokens, and the tokens
    /// of the rest.
    pub fn rows(&self) -> (Vec<Row>, Vec<Address>) {
        let (mut rows, mut open) = (vec![], vec![]);
        self.rows_into(0..self.pools.len(), &mut rows, &mut open);
        (rows, open)
    }

    /// `rows` of the pools in `range` only, appended (M1 builds them a slice a pass: whole, 2.1M pools held its thread
    /// 87 ms p50 and up to 1.2 s each minute, every block behind it waiting).
    pub fn rows_into(&self, range: std::ops::Range<usize>, rows: &mut Vec<Row>, open: &mut Vec<Address>) {
        for i in range.filter(|&i| matches!(self.cls[i], 1 | 2)) {
            let q = &self.pools[i];
            if q.tokens.len() == 2 { rows.push((i as u32, self.cls[i], [q.tokens[0], q.tokens[1]], self.meas[i])) } else { open.extend(&q.tokens) }
        }
    }

    /// Whether a word of `d` (read at block `at`) was written since, or that cannot be told (before the last reset, or
    /// older than the writes kept).
    fn reset_after(&self, a: Address, k: B256, b: u64) -> bool {
        self.account_resets.get(&a).is_some_and(|x| (if k == BAL { x.1 } else { x.0 }) > b)
    }

    pub fn stale(&self, d: &[(Address, B256, B256)], at: u64) -> bool {
        !d.is_empty() && (at < self.base || at + KEEP < self.block || d.iter().any(|&(a, k, _)| self.reset_after(a, k, at) || self.recent.get(&(a, k)).is_some_and(|x| x.0 > at)))
    }

    /// A bound of pool p made at block `at` read the words `d` (`search::deps`): from now a write to any changes p, each
    /// kept as read where the mirror lacks it. Whether the bound is stale already (`stale`).
    /// Its contracts are homed (not tokens): their new slots are kept from now (an oracle's next entry is mirrored before
    /// a quote asks for it). Nothing from before the last reset.
    pub fn watch(&mut self, p: u32, at: u64, d: &[(Address, B256, B256)]) -> bool {
        let stale = self.stale(d, at);
        if at < self.base {
            return stale;
        }
        for &(a, k, v) in d {
            self.settle(at, a, k, v);
            if !self.tokens.contains(&a) {
                self.home.entry(a).or_insert(NONE);
            }
            let ps = self.dep.entry((a, k)).or_default();
            if !ps.contains(&p) {
                ps.push(p);
            }
        }
        stale
    }

    /// Mapping entries keyed by block n + 1's number, read at block n (`kv`): what a quote for the next block reads where a
    /// contract keeps a word per block (a Slipstream hook's fee for the block). Kept as any value read; those read 64
    /// blocks back are dropped with their watches (their key is their block: nothing reads them again, and one a block
    /// they would grow the mirror without end).
    pub fn number(&mut self, n: u64, kv: &[((Address, B256), B256)]) {
        for &((a, k), v) in kv {
            self.settle(n, a, k, v);
        }
        if !kv.is_empty() {
            self.numbered.push_back((n, kv.iter().map(|x| x.0).collect()));
        }
        while self.numbered.front().is_some_and(|x| x.0 + 64 < n) {
            for k in self.numbered.pop_front().unwrap().1 {
                if self.b73a_verified && k.0==crate::quote::EMPTY_V4_MANAGER && crate::quote::b73a_word(k.1) {
                    self.b73a_verified=false;
                }
                (self.slots.remove(&k), self.more.remove(&k), self.dep.remove(&k));
                note(&mut self.nz, k.0, k.1, B256::ZERO);
                let g = self.cgen.entry(k.0).or_insert(0); *g = g.wrapping_add(1);
            }
        }
    }

    pub fn reset(&mut self, n: u64) {
        self.b73a_verified = false;
        // spans go with the slots: a word is zero only once its pool is loaded again
        (self.slots, self.more, self.dep, self.home, self.full, self.recent, self.recent_at) = Default::default();
        self.nz = Nz::default();
        self.numbered.clear();
        self.account_resets.clear();
        self.cgen.clear();
        self.global_gen = self.global_gen.wrapping_add(1);
        self.at.iter_mut().for_each(|x| *x = 0);
        (self.block, self.base) = (n, n);
    }

    /// Monotonic contract slot-mutation counter (plus global reset counter).
    pub(crate) fn epoch(&self) -> u64 { self.global_gen }

    /// A word set straight into the replica (tests), its contract's change count moved as every replica write moves it.
    #[cfg(test)]
    pub fn poke(&mut self, k: (Address, B256), v: (B256, u32)) {
        self.slots.insert(k, v);
        let g = self.cgen.entry(k.0).or_insert(0);
        *g = g.wrapping_add(1);
    }

    pub fn contract_gen(&self, a: Address) -> (u64, u64) {
        (self.global_gen, self.cgen.get(&a).copied().unwrap_or(0))
    }

    /// The non-zero words of the bitmap at mapping slot `base` of `a`, held whole over lo..=hi: a bit a word from `lo`
    /// (a walk over empty words asks thousands, each a hash and three lookups: a direction without liquidity at tick
    /// spacing 1 took a quote 2-3 ms, run 236). Only a pool's own contract (a hub's pools have a base each), the
    /// interval a pool can have, 64 bases. None: not listed, each word is read.
    pub fn nonzero(&self, a: Address, base: B256, lo: i64, hi: i64) -> Option<std::sync::Arc<Vec<u64>>> {
        if let Some(x) = self.nz.0.read().unwrap().get(&a).and_then(|l| l.iter().find(|x| (x.0, x.1, x.2) == (base, lo, hi))) {
            return Some(x.3.clone());
        }
        if lo < -KW || hi > KW || lo > hi || !self.home.get(&a).is_some_and(|&p| p != NONE) {
            return None;
        }
        let keys = &words(base)?.0;
        let mut bits = vec![0u64; ((hi - lo) / 64 + 1) as usize];
        for k in lo..=hi {
            if self.slots.get(&(a, keys[(k + KW) as usize])).is_some_and(|x| !x.0.is_zero()) {
                bits[((k - lo) / 64) as usize] |= 1 << ((k - lo) % 64);
            }
        }
        let bits = std::sync::Arc::new(bits);
        let mut nz = self.nz.0.write().unwrap();
        let l = nz.entry(a).or_default();
        l.retain(|x| x.0 != base);
        l.push((base, lo, hi, bits.clone()));
        Some(bits)
    }

    /// Where no interval of the bitmap at `base` of `a` is recorded as held whole (`full`; layouts its load did not
    /// know: Slipstream's, Solidly's): the run of words around word `k` that the mirror holds every one of, with their
    /// list (`nonzero`), if 256 or more. Every word in it is a known value, so the list answers as the slots would
    /// (a bitmap's words are never dropped; a reset drops the lists). Run 237: such pools' walks cost 10 ms a bound.
    pub fn run(&self, a: Address, base: B256, k: i64) -> Option<(i64, i64, std::sync::Arc<Vec<u64>>)> {
        self.run_or_bounds(a, base, k).ok()
    }

    /// Like `run`, but on a negative result returns `Err((lo, hi))` covering the contiguous interval around `k`
    /// proven not to qualify (`hi - lo < 256`, missing `k`, or uncached base/contract) so `Mirror::span_at`
    /// caches the miss and avoids O(N^2) rescans across every word of a walk (the m4x `clpools` regression).
    pub fn run_or_bounds(&self, a: Address, base: B256, k: i64) -> Result<(i64, i64, std::sync::Arc<Vec<u64>>), (i64, i64)> {
        if let Some(x) = self.nz.0.read().unwrap().get(&a).and_then(|l| l.iter().find(|x| x.0 == base && (x.1..=x.2).contains(&k))) {
            return Ok((x.1, x.2, x.3.clone()));
        }
        if !self.home.get(&a).is_some_and(|&p| p != NONE) {
            return Err((i64::MIN, i64::MAX));
        }
        if !(-KW..=KW).contains(&k) {
            return Err((k, k));
        }
        let Some(t) = words(base) else { return Err((i64::MIN, i64::MAX)) };
        let keys = &t.0;
        let has = |k: i64| self.slots.contains_key(&(a, keys[(k + KW) as usize]));
        let (mut lo, mut hi) = (k, k);
        if !has(k) {
            return Err((k, k));
        }
        while lo > -KW && has(lo - 1) {
            lo -= 1;
        }
        while hi < KW && has(hi + 1) {
            hi += 1;
        }
        if hi - lo >= 256
            && let Some(b) = self.nonzero(a, base, lo, hi)
        {
            Ok((lo, hi, b))
        } else {
            Err((lo, hi))
        }
    }

    /// A value read at block b kept where the mirror lacks it (its last write since, if any): only from blocks whose
    /// writes since are all known (the last 256, none before the last reset).
    pub fn settle(&mut self, b: u64, a: Address, k: B256, v: B256) {
        if b >= self.base && b + KEEP >= self.block && !self.slots.contains_key(&(a, k)) {
            if self.b73a_verified && a==crate::quote::EMPTY_V4_MANAGER && crate::quote::b73a_word(k) {
                self.b73a_verified=false;
            }
            let v = self.recent.get(&(a, k)).filter(|x| x.0 > b)
                .map_or_else(|| if self.reset_after(a, k, b) { B256::ZERO } else { v }, |x| x.1);
            self.slots.insert((a, k), (v, NONE));
            note(&mut self.nz, a, k, v);
            let g = self.cgen.entry(a).or_insert(0); *g = g.wrapping_add(1);
        }
    }

    pub fn apply(&mut self, n: u64, writes: &[Slot]) -> Vec<u32> {
        if n.checked_sub(1) != Some(self.block) { self.b73a_verified = false; }
        let ch = self.put(n, writes);
        if n % 64 == 0 {
            self.account_resets.retain(|_, mark| n.saturating_sub(mark.0) <= MAX_MERGE_AGE);
            self.recent.retain(|_, x| x.0 + KEEP > n);
            self.recent_at.retain(|_, v| {
                v.retain(|x| x.0 + KEEP > n);
                !v.is_empty()
            });
        }
        ch
    }

    /// Pool indices are append-only. Size each manager's table once on cold start.
    pub fn prepare_v4_ownership(&mut self) {
        if self.v4own_n != self.pools.len() {
            if self.v4own_n == 0 {
                let mut counts = FxMap::<Address, usize>::default();
                for pool in self.pools.iter().filter(|p| p.fam == Fam::V4) {
                    *counts.entry(pool.addr).or_default() += 1;
                }
                for (manager, count) in counts {
                    self.v4own.entry(manager).or_default().reserve(count);
                }
            }
            let mut input = [0u8; 64];
            input[63] = 6;
            for (i, pool) in self.pools.iter().enumerate().skip(self.v4own_n).filter(|(_, p)| p.fam == Fam::V4) {
                input[..32].copy_from_slice(pool.id.as_slice());
                self.v4own.entry(pool.addr).or_default().insert(keccak256(input), i as u32);
            }
            self.v4own_n = self.pools.len();
        }
    }

    /// `apply` but for dropping the last writes older than 256 blocks (a foretold block is put back as it was).
    fn put(&mut self, n: u64, writes: &[Slot]) -> Vec<u32> {
        self.prepare_v4_ownership();
        let (mut ch, mut sh, mut dh) = (HashSet::new(), HashSet::new(), HashSet::new());
        for &(a, s, v) in writes {
            // ArbOS state (block hashes, L1 pricing) moves every block: its mirrored values follow, but it changes no pool
            // (quotes reading it read the clock: they are bounded again as the second or L1 block moves)
            // (its writes are recent writes too: a pool read made at an older block must not put back an older value)
            if a == ARBOS {
                if let Some(e) = self.slots.get_mut(&(a, s)) {
                    if e.0 != v {
                        e.0 = v;
                        note(&mut self.nz, a, s, v);
                        let g = self.cgen.entry(a).or_insert(0); *g = g.wrapping_add(1);
                    }
                }
                self.recent.insert((a, s), (n, v));
                self.recent_at.entry(a).or_default().push((n, s));
                continue;
            }
            self.recent.insert((a, s), (n, v));
            self.recent_at.entry(a).or_default().push((n, s));
            // a slot no pool owns (first written before any pool read it, and not kept in snapshots) at a reader's own or hub
            // contract (any family: a V4 or Ekubo manager, a Balancer vault) is that reader's state: the reader changed
            let own = |r: u32, o: u32| o == NONE && s != BAL && self.pools.get(r as usize).is_some_and(|q| q.addr == a || q.hub == a);
            // a V4 pool's own state by its layout (slot0 and liquidity at keccak(id, 6) and +3 in its manager): changed,
            // whichever pool read the slot first
            if let Some(r) = self.v4_owner(a, s) {
                ch.insert(r);
            }
            dh.extend(self.dep.get(&(a, s)).into_iter().flatten());
            if self.slots.contains_key(&(a, s)) || self.home.contains_key(&a) {
                note(&mut self.nz, a, s, v);
            }
            let mut changed_val = false;
            match self.slots.get_mut(&(a, s)) {
                Some(e) => {
                    changed_val = e.0 != v;
                    e.0 = v;
                    ch.insert(e.1);
                    for &r in self.more.get(&(a, s)).into_iter().flatten() {
                        if own(r, e.1) { ch.insert(r) } else { sh.insert(r) };
                    }
                }
                None => {
                    if let Some(&p) = self.home.get(&a) {
                        changed_val = true;
                        self.slots.insert((a, s), (v, p));
                        ch.insert(p);
                        for &r in self.more.get(&(a, s)).into_iter().flatten() {
                            if own(r, p) { ch.insert(r) } else { sh.insert(r) };
                        }
                    }
                }
            }
            if changed_val {
                let g = self.cgen.entry(a).or_insert(0); *g = g.wrapping_add(1);
            }
        }
        ch.remove(&NONE);
        sh.remove(&NONE);
        self.shared = sh.difference(&ch).copied().collect();
        ch.extend(&self.shared);
        self.watched = dh.difference(&ch).copied().collect();
        ch.extend(&self.watched);
        self.block = n;
        ch.into_iter().collect()
    }

    /// Block n's writes as foretold from the feed (`main::foretell`), and the words keyed by the next block's number, taken
    /// as `apply` and `number` would take them ahead of the node: the pools changed, and what the words (and the pools
    /// marked through others' slots) were before, for `untell` to put back.
    pub fn foretold(&mut self, n: u64, writes: &[Slot], nk: &[((Address, B256), B256)]) -> (Vec<u32>, Undo) {
        self.b73a_verified = false;
        let mut seen = HashSet::new();
        let mut undo: Undo = (writes.iter().map(|x| (x.0, x.1)).filter(|k| seen.insert(*k)).map(|k| (k, self.slots.get(&k).copied(), self.recent.get(&k).copied(), true)).collect(), self.shared.clone(), self.watched.clone());
        let ch = self.put(n, writes);
        for &(k, v) in nk {
            if !self.slots.contains_key(&k) {
                undo.0.push((k, None, None, false));
                self.slots.insert(k, (v, NONE));
                note(&mut self.nz, k.0, k.1, v);
                let g = self.cgen.entry(k.0).or_insert(0); *g = g.wrapping_add(1);
            }
        }
        (ch, undo)
    }

    /// The replica as before `foretold` took block n: each word, its last write, the pools marked and the block put back.
    pub fn untell(&mut self, n: u64, undo: Undo) {
        self.b73a_verified = false;
        (self.shared, self.watched) = (undo.1, undo.2);
        for (k, old, last, wrote) in undo.0 {
            let g = self.cgen.entry(k.0).or_insert(0); *g = g.wrapping_add(1);
            match old {
                Some(e) => _ = self.slots.insert(k, e),
                None => {
                    self.slots.remove(&k);
                    // (a list made over a run of held words, `run`, ends where one is held no more: only an interval read
                    // whole says an absent word is zero)
                    if let Some(l) = self.nz.0.get_mut().unwrap().get_mut(&k.0) {
                        l.retain(|x| self.full.contains_key(&(k.0, x.0)) || !words(x.0).is_some_and(|t| t.1.get(&k.1).is_some_and(|i| (x.1..=x.2).contains(i))));
                    }
                }
            }
            note(&mut self.nz, k.0, k.1, old.map_or(B256::ZERO, |e| e.0));
            if wrote {
                match last {
                    Some(r) => _ = self.recent.insert(k, r),
                    None => _ = self.recent.remove(&k),
                }
                // (block n's entries are a contract's last)
                if let Some(v) = self.recent_at.get_mut(&k.0) {
                    v.truncate(v.iter().rposition(|x| x.0 != n).map_or(0, |i| i + 1));
                    if v.is_empty() {
                        self.recent_at.remove(&k.0);
                    }
                }
            }
        }
        self.block = n - 1;
    }

    pub(crate) fn retry_reset_load(&self, b: u64, reads: &[Slot], spans: &[Span], pool: &Pool) -> bool {
        let reset = |a: Address| self.account_resets.get(&a).is_some_and(|m| m.0 > b);
        !self.account_resets.is_empty() && (reset(pool.addr) || reset(pool.hub)
            || spans.iter().any(|s| reset(s.0.0)) || reads.iter().any(|&(a,k,_)| self.reset_after(a,k,b)))
    }

    pub fn merge(&mut self, p: u32, b: u64, reads: &[Slot], bad: &mut Vec<(Address, B256, B256, B256)>, miss: &mut Vec<Slot>) {
        if b < self.base || self.block.saturating_sub(b) > MAX_MERGE_AGE || self.retry_reset_load(b, reads, &[], &self.pools[p as usize]) { return; }
        let (q, own) = (self.pools[p as usize].addr, if matches!(self.pools[p as usize].fam, Fam::V4 | Fam::Ekubo | Fam::PcsCl | Fam::PcsBin) { NONE } else { p });
        let mut new: Vec<Address> = reads.iter().map(|x| x.0).filter(|a| *a == q || !self.tokens.contains(a)).collect();
        new.sort();
        new.dedup();
        new.retain(|a| !self.home.contains_key(a));
        for &a in &new {
            let o = if a == q { own } else { NONE };
            self.home.insert(a, o);
            for &(n, s) in self.recent_at.get(&a).into_iter().flatten() {
                if n > b && !self.slots.contains_key(&(a, s)) {
                    let v = self.recent[&(a, s)].1;
                    self.slots.insert((a, s), (v, o));
                    note(&mut self.nz, a, s, v);
                    let g = self.cgen.entry(a).or_insert(0); *g = g.wrapping_add(1);
                }
            }
        }
        for &(a, s, v) in reads {
            let v = match self.recent.get(&(a, s)) {
                Some(&(n, x)) if n > b => x,
                _ => v,
            };
            note(&mut self.nz, a, s, v);
            let mut changed_val = false;
            match self.slots.get_mut(&(a, s)) {
                Some(e) => {
                    if e.0 != v {
                        // This is an asynchronous worker correction, outside the ordered feed.
                        if self.b73a_verified && a==crate::quote::EMPTY_V4_MANAGER && crate::quote::b73a_word(s) {
                            self.b73a_verified=false;
                        }
                        bad.push((a, s, e.0, v));
                        e.0 = v;
                        changed_val = true;
                    }
                    if e.1 != p && s != BAL {
                        let m = self.more.entry((a, s)).or_default();
                        if !m.contains(&p) {
                            m.push(p);
                        }
                    }
                }
                // every value read is kept, zeros too (the worker left out only the zero words of spans, which are zero
                // where absent); a miss is a non-zero value the mirror lacked
                None => {
                    if !v.is_zero() || s == BAL {
                        miss.push((a, s, v));
                    }
                    self.slots.insert((a, s), (v, if s == BAL { NONE } else { p }));
                    changed_val = true;
                }
            }
            if changed_val {
                let g = self.cgen.entry(a).or_insert(0); *g = g.wrapping_add(1);
            }
        }
        self.at[p as usize] = self.block;
    }
}

impl Graph {
    fn v4_owner(&self, manager: Address, slot: B256) -> Option<u32> {
        let pools = self.v4own.get(&manager)?;
        let base = B256::from(U256::from_be_bytes(slot.0).wrapping_sub(U256::from(3)));
        // A slot can coincide with another pool's liquidity word. The last pool
        // inserted used to own that slot in the two-entry index.
        pools.get(&slot).max(pools.get(&base)).copied()
    }

    /// Pool indices that a write to this key can mark in `put`. Includes shared readers
    /// and singleton layout owners. The receipt-shadow caller deduplicates per pool.
    pub fn write_pools(&self, key: &(Address, B256)) -> impl Iterator<Item = u32> + '_ {
        self.slots.get(key).map(|x| x.1).into_iter()
            .chain(self.v4_owner(key.0, key.1))
            .chain(self.more.get(key).into_iter().flatten().copied())
            .chain(self.dep.get(key).into_iter().flatten().copied())
            .filter(|&p| p != NONE)
    }

    /// Dormant dedicated-address pools can regain capacity on a transfer of either registered
    /// asset, including transfers that change only ERC20 storage. Manager addresses need a pool ID.
    pub fn direct_receipt_candidates(&self, receipts: &[Value], by_addr: &HashMap<Address, Vec<u32>>) -> HashSet<u32> {
        static TRANSFER: std::sync::LazyLock<B256> = std::sync::LazyLock::new(|| keccak256("Transfer(address,address,uint256)"));
        let mut out = HashSet::new();
        let mut mark = |a: Address, asset: Option<Address>| {
            if self.id_hubs.contains(&a) { return; }
            if let Some(ps) = by_addr.get(&a) {
                out.extend(ps.iter().copied().filter(|&p| {
                    let i = p as usize;
                    self.at[i] == 0 && asset.is_none_or(|t| self.pools[i].tokens.contains(&t))
                }));
            }
        };
        for l in receipts.iter().flat_map(|r| r["logs"].as_array().into_iter().flatten()) {
            let Some(a) = l["address"].as_str().and_then(|a| a.parse::<Address>().ok()) else { continue };
            mark(a, None);
            let Some(ts) = l["topics"].as_array().filter(|ts| ts.len() == 3) else { continue };
            if ts[0].as_str().and_then(|v| v.parse::<B256>().ok()) != Some(*TRANSFER)
                || l["data"].as_str().and_then(|v| v.parse::<B256>().ok()).is_none() { continue; }
            for t in ts[1..].iter().filter_map(|v| v.as_str()?.parse::<B256>().ok()) {
                if t[..12] == [0; 12] { mark(Address::from_word(t), Some(a)); }
            }
        }
        out
    }

    pub fn touched(&self, r: &Value) -> Vec<(Address, u32)> {
        let mut out = vec![];
        for l in r["logs"].as_array().into_iter().flatten() {
            let Some(hub) = l["address"].as_str().and_then(|x| x.parse::<Address>().ok()) else { continue };
            if !self.id_hubs.contains(&hub) {
                continue;
            }
            let t1 = l["topics"].get(1).and_then(|x| x.as_str()?.parse::<B256>().ok());
            let d = l["data"].as_str().and_then(|x| hex::decode(x).ok()).unwrap_or_default();
            for id in t1.into_iter().chain([0, 20, 32, 64].into_iter().filter_map(|o| d.get(o..o + 32).map(B256::from_slice))) {
                if let Some(&p) = self.ids.get(&(hub, id))
                    && !out.contains(&(hub, p))
                {
                    out.push((hub, p));
                }
            }
        }
        out
    }

    pub fn liquidity(&self, l: &Value) -> Option<u32> {
        let t0: B256 = l["topics"][0].as_str()?.parse().ok()?;
        if t0 != keccak256("ModifyLiquidity(bytes32,address,int24,int24,int256,bytes32)") {
            return None;
        }
        self.ids.get(&(l["address"].as_str()?.parse().ok()?, l["topics"][1].as_str()?.parse().ok()?)).copied()
    }

    pub fn sender(&mut self, l: &Value) -> Option<u32> {
        static EVENTS: std::sync::LazyLock<[B256; 3]> = std::sync::LazyLock::new(|| SENDERS.map(keccak256));
        let mut topics = l["topics"].as_array()?.iter().filter_map(|topic| topic.as_str()?.parse::<B256>().ok());
        if !EVENTS.contains(&topics.next()?) { return None; }
        let id = topics.next()?;
        let sender = topics.next()?;
        let p = *self.ids.get(&(l["address"].as_str()?.parse().ok()?, id))?;
        let args = &mut self.pools[p as usize].args;
        (args.len() == 3).then(|| {
            args.push(sender);
            p
        })
    }

    pub fn own(&mut self, writes: &[Slot], touched: &[(Address, u32)]) {
        for &(address, slot, _) in writes {
            let key = (address, slot);
            let mut pools = touched.iter().filter(|(hub, _)| *hub == address).map(|(_, pool)| *pool);
            let Some(first) = pools.next() else { continue };
            let Some(entry) = self.slots.get_mut(&key) else { continue };
            if entry.1 == NONE {
                entry.1 = first;
                if let Some(second) = pools.next() {
                    self.more.entry(key).or_default().extend(std::iter::once(second).chain(pools));
                }
            }
        }
    }
}

pub fn venues(r: &Value) -> Vec<Address> {
    let (t, dep, wd) = (keccak256("Transfer(address,address,uint256)"), keccak256("Deposit(address,uint256)"), keccak256("Withdrawal(address,uint256)"));
    let weth = WETH;
    let ends: Vec<Address> = ["from", "to"].iter().filter_map(|k| r[*k].as_str()?.parse().ok()).collect();
    let mut flow: HashMap<(Address, Address), (U256, U256)> = HashMap::new();
    for l in r["logs"].as_array().into_iter().flatten() {
        let (Some(tok), Some(ts), Some(d)) = (l["address"].as_str().and_then(|x| x.parse::<Address>().ok()), l["topics"].as_array(), l["data"].as_str().and_then(|x| hex::decode(x).ok())) else { continue };
        let ts: Vec<B256> = ts.iter().filter_map(|x| x.as_str()?.parse().ok()).collect();
        if d.len() < 32 || ts.is_empty() {
            continue;
        }
        let v = U256::from_be_slice(&d[..32]);
        let mut mv = |from: Address, to: Address| {
            let e = flow.entry((to, tok)).or_default();
            e.0 = e.0.saturating_add(v);
            let e = flow.entry((from, tok)).or_default();
            e.1 = e.1.saturating_add(v);
        };
        if ts[0] == t && ts.len() == 3 {
            let (f, to) = (Address::from_word(ts[1]), Address::from_word(ts[2]));
            mv(if f.is_zero() { tok } else { f }, if to.is_zero() { tok } else { to });
        } else if tok == weth && ts.len() == 2 && (ts[0] == dep || ts[0] == wd) {
            let a = Address::from_word(ts[1]);
            if ts[0] == dep { mv(weth, a) } else { mv(a, weth) }
        }
    }
    let mut side: HashMap<Address, (bool, bool)> = HashMap::new();
    for ((a, _), (i, o)) in flow {
        let e = side.entry(a).or_default();
        e.0 |= i > o;
        e.1 |= o > i;
    }
    let mut out: Vec<Address> = side.into_iter().filter(|(a, (g, l))| *g && *l && !ends.contains(a)).map(|(a, _)| a).collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn manager_index_preserves_overlapping_and_wrapping_slots() {
        let mut graph = Graph::default();
        let manager = Address::repeat_byte(9);
        let entries = graph.v4own.entry(manager).or_default();
        entries.insert(B256::ZERO, 3);
        entries.insert(B256::from(U256::from(3)), 1);
        entries.insert(B256::from(U256::MAX), 4);
        assert_eq!(graph.v4_owner(manager,B256::from(U256::from(3))), Some(3));
        assert_eq!(graph.v4_owner(manager,B256::from(U256::from(2))), Some(4));
        assert_eq!(graph.v4_owner(Address::ZERO,B256::ZERO), None);
    }

    #[test]
    fn receipt_hub_ownership_survives_snapshot() {
        let hub = Address::repeat_byte(11);
        let account = Address::repeat_byte(12);
        let first = B256::repeat_byte(1);
        let second = B256::repeat_byte(2);
        let mut graph = Graph::default();
        for id in [first, second] {
            graph.add(Pool { fam: Fam::BalV2, addr: account, hub, id, tokens: vec![], args: vec![], born: 0 });
        }
        let log = |address: Address, id: B256| json!({"address": address, "topics": [B256::ZERO, id], "data": "0x"});
        let receipt = json!({"logs": [log(account, first), log(hub, second), log(hub, first), log(hub, second)]});
        let expected = vec![(hub, 1), (hub, 0)];
        assert_eq!(graph.touched(&receipt), expected);
        let path = std::env::temp_dir().join(format!("m1-receipt-hubs-{}", std::process::id()));
        graph.save(path.to_str().unwrap()).unwrap();
        let mut restored = Graph::load(path.to_str().unwrap()).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(restored.touched(&receipt), expected);
        restored.slots.insert((hub, first), (B256::ZERO, NONE));
        restored.own(&[(hub, first, second)], &expected);
        assert_eq!(restored.slots[&(hub, first)].1, 1);
        assert_eq!(restored.more[&(hub, first)], vec![0]);
    }

    /// Snapshots restore every field (snap.rs), and FAMS lists the families at their discriminants.
    #[test]
    fn snapshot_round_trip() {
        assert!(FAMS.iter().enumerate().all(|(i, &f)| f as usize == i));
        let a = |x: u8| Address::repeat_byte(x);
        let k = |x: u8| B256::repeat_byte(x);
        let mut g = Graph::default();
        for (i, &f) in FAMS.iter().enumerate() {
            g.add(Pool { fam: f, addr: a(i as u8), hub: a(200), id: k(i as u8), tokens: vec![a(1), a(2)], args: vec![k(9)], born: i as u64 });
        }
        g.at[3] = 77;
        g.slots.insert((a(1), k(1)), (k(2), 3));
        g.more.insert((a(1), k(1)), vec![4, 5]);
        g.dep.insert((a(1), k(3)), vec![6]);
        g.home.insert(a(1), 3);
        g.full.insert((a(1), k(6)), (-3466, 3465));
        g.apply(520_000_000, &[(a(1), k(7), k(8))]);
        let path = std::env::temp_dir().join(format!("snap-test-{}", std::process::id())).to_string_lossy().to_string();
        g.save(&path).unwrap();
        let h = Graph::load(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(format!("{:?}", g.pools), format!("{:?}", h.pools));
        assert_eq!((g.at.clone(), g.slots.clone(), g.more.clone(), g.dep.clone(), g.home.clone(), g.tokens.clone(), g.ids.clone(), g.full.clone(), g.block), (h.at, h.slots, h.more, h.dep, h.home, h.tokens, h.ids, h.full, h.block));
        assert_eq!((g.recent.clone(), g.recent_at.clone()), (h.recent, h.recent_at));
        // another format, or a truncated file, is no snapshot
        std::fs::write(&path, b"V2GRAPH2xyz").unwrap();
        assert!(Graph::load(&path).is_none());
        let _ = std::fs::remove_file(&path);
    }

    use super::*;

    fn log(sig: &str, topics: &[&str], data: &[&str]) -> Value {
        let t: Vec<String> = std::iter::once(keccak256(sig).to_string()).chain(topics.iter().map(|x| format!("0x{x:0>64}"))).collect();
        json!({"address": "0x360e68faccca8ca495c1b759fd9eee466db9fb32", "topics": t, "data": format!("0x{}", data.iter().map(|x| format!("{x:0>64}")).collect::<String>()), "blockNumber": "0x10"})
    }

    #[test]
    fn decodes_every_creation_layout() {
        let a = |s: &str| s.parse::<Address>().unwrap();
        let p = decode(&log("PairCreated(address,address,address,uint256)", &["11", "22"], &["33", "1"])).unwrap();
        assert_eq!((p.fam, p.addr, p.tokens.clone(), p.born), (Fam::V2, a("0x0000000000000000000000000000000000000033"), vec![a("0x0000000000000000000000000000000000000011"), a("0x0000000000000000000000000000000000000022")], 16));
        let p = decode(&log("PairCreated(address,address,address,uint256)", &["11", "22", "44"], &["1"])).unwrap();
        assert_eq!(p.addr, a("0x0000000000000000000000000000000000000044"), "pair indexed by an odd factory");
        assert_eq!(decode(&log("PairCreated(address,address,bool,address,uint256)", &["11", "22"], &["1", "55", "2"])).unwrap().addr, a("0x0000000000000000000000000000000000000055"));
        assert_eq!(decode(&log("PoolCreated(address,address,bool,address,uint256)", &["11", "22", "1"], &["66", "2"])).unwrap().addr, a("0x0000000000000000000000000000000000000066"));
        assert_eq!(decode(&log("PoolCreated(address,address,uint24,int24,address)", &["11", "22", "bb8"], &["3c", "77"])).unwrap().addr, a("0x0000000000000000000000000000000000000077"));
        assert_eq!(decode(&log("Pool(address,address,address)", &["11", "22"], &["88"])).unwrap().fam, Fam::V3);
        let p = decode(&log("Initialize(bytes32,address,address,uint24,int24,address,uint160,int24)", &["abc", "0", "22"], &["1f4", "a", "99", "5", "6"])).unwrap();
        assert_eq!((p.fam, p.addr, p.id, p.tokens[0], p.args[1]), (Fam::V4, a("0x360e68faccca8ca495c1b759fd9eee466db9fb32"), B256::from(U256::from(0xabcu64)), Address::ZERO, B256::from(U256::from(10u64))));
        assert!(decode(&log("Swap(address,uint256)", &["11"], &["1"])).is_none());
    }

    #[test]
    fn probe_calldata_is_well_formed() {
        let rpc = Rpc::new("http://localhost:9");
        let p = Pool { fam: Fam::V4, addr: DEAD, hub: Address::ZERO, id: B256::ZERO, tokens: vec![Address::ZERO, DEAD], args: vec![B256::ZERO; 3], born: 0 };
        let data = |q: &Pool| probes(q, &rpc, 0).0.into_iter().map(|x| if let Probe::Call(_, _, d, _) = x { d } else { vec![] }).collect::<Vec<_>>();
        let v = data(&p);
        assert_eq!(v.len(), 4, "two sweeps and two one-token swaps; the tick scan needs a node");
        let d = &v[0];
        assert_eq!(&d[..4], &sel("unlock(bytes)"));
        let len = U256::from_be_slice(&d[36..68]).to::<usize>();
        assert_eq!(len, 32 + 4 + 32 * 10);
        assert_eq!(d.len(), 68 + len.next_multiple_of(32));
        assert_eq!(&d[100..104], &sel("swap((address,address,uint24,int24,address),(bool,int256,uint160),bytes)"));
        assert_eq!(data(&Pool { fam: Fam::V3, ..p.clone() }).iter().map(|x| x.len()).collect::<Vec<_>>(), vec![4 + 32 * 6; 4]);
        assert_eq!(data(&Pool { fam: Fam::V2, ..p }).len(), 5);
    }

    #[test]
    fn balancer_encodings_match_cast() {
        let a = |x: u8| Address::from_word(B256::from(U256::from(x)));
        let q = qbs(B256::from(U256::from(0xaau64)), U256::from(5u64), a(0x11), a(0x22));
        assert_eq!(hex::encode_prefixed(q), "0xf84d066e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e000000000000000000000000000000000000000000000000000000000000001e0000000000000000000000000000000000000000000000000000000000000dead0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000dead00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000aa00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000110000000000000000000000000000000000000000000000000000000000000022");
        assert_eq!(hex::encode_prefixed(v3swap(a(0x33), a(0x11), a(0x22), U256::from(5u64))), "0x2bfb780c000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000033000000000000000000000000000000000000000000000000000000000000001100000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000005000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000000000000000000000");
    }

    #[test]
    fn decodes_long_tail_layouts() {
        let w = |x: &str| format!("{x:0>64}");
        let lg = |sig: &str, t: &[&str], d: &[String]| json!({"address": "0x00000000000000000000000000000000000000ee", "topics": std::iter::once(keccak256(sig).to_string()).chain(t.iter().map(|x| format!("0x{}", w(x)))).collect::<Vec<_>>(), "data": format!("0x{}", d.concat()), "blockNumber": "0x1"});
        let a = |x: u8| Address::from_word(B256::from(U256::from(x)));
        let p = decode(&lg("NewDVM(address,address,address,address)", &[], &[w("11"), w("22"), w("33"), w("44")])).unwrap();
        assert_eq!((p.fam, p.addr, p.tokens), (Fam::Dodo, a(0x44), vec![a(0x11), a(0x22)]));
        let p = decode(&lg("DeployPool(address,address,bytes)", &["f1", "55"], &[w("20"), w("80"), w("11"), w("22"), w("1e"), w("0")])).unwrap();
        assert_eq!((p.fam, p.addr, p.tokens), (Fam::Trident, a(0x55), vec![a(0x11), a(0x22)]));
        let p = decode(&lg("BoreWell(address,address,address[],(address,bytes),(address,bytes)[],bytes)", &[], &[w("66"), w("77"), w("c0"), w("0"), w("0"), w("0"), w("2"), w("11"), w("22")])).unwrap();
        assert_eq!((p.fam, p.addr, p.tokens), (Fam::Well, a(0x66), vec![a(0x11), a(0x22)]));
        let p = decode(&lg("PoolRegistered(bytes32,address,uint8)", &["abc", "88"], &[w("2")])).unwrap();
        assert_eq!((p.fam, p.addr, p.hub, p.id), (Fam::BalV2, a(0x88), a(0xee), B256::from(U256::from(0xabcu64))));
        let p = decode(&lg("NewStableSwapPair(address,address,address,address,address)", &["99"], &[w("11"), w("22"), w("0"), w("aa")])).unwrap();
        assert_eq!((p.fam, p.addr, p.tokens), (Fam::Curve, a(0x99), vec![a(0x11), a(0x22)]), "zero third coin dropped");
        let p = decode(&lg("TokenSwap(address,uint256,uint256,uint128,uint128)", &["1"], &[w("1"), w("2"), w("0"), w("1")])).unwrap();
        assert_eq!((p.fam, p.addr), (Fam::Saddle, a(0xee)), "a swap-event venue is its emitter");
        let h = hint(&lg("PoolAdded(address)", &["77"], &[])).unwrap();
        assert_eq!(h, (a(0xee), Some(a(0x77))));
        assert_eq!(hint(&lg("MetaPoolDeployed(address,address,uint256,uint256,address)", &[], &[w("1"), w("2"), w("3"), w("4"), w("5")])).unwrap(), (a(0xee), None));
    }

    /// The list of a bitmap's non-zero words (`nonzero`) is what the slots say after every way a slot changes: block
    /// writes (set, cleared, new), values settled and merged, words dropped, a wider span, a reset.
    #[test]
    fn nonzero_words_follow_every_write() {
        let (a, base) = (Address::repeat_byte(7), B256::from(U256::from(6u8)));
        let val = |n: u64| B256::from(U256::from(n));
        let mut g = Graph::default();
        let p = g.add(Pool { fam: Fam::V3, addr: a, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 });
        g.home.insert(a, p);
        g.full.insert((a, base), (-3466, 3465));
        let same = |g: &Graph, lo: i64, hi: i64| {
            let bits = g.nonzero(a, base, lo, hi).expect("listed");
            (lo..=hi).all(|k| (bits[((k - lo) / 64) as usize] >> ((k - lo) % 64) & 1 == 1) == g.slots.get(&(a, word_key(base, k))).is_some_and(|x| !x.0.is_zero()))
        };
        let mut x = 0x9e3779b97f4a7c15u64;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        g.slots.insert((a, word_key(base, -3466)), (val(1), p));
        g.slots.insert((a, word_key(base, 40)), (val(0), p));
        assert!(same(&g, -3466, 3465));
        for n in 1..400u64 {
            let k = rnd(6932) as i64 - 3466;
            let (s, v) = (if rnd(4) == 0 { val(rnd(1 << 40)) } else { word_key(base, k) }, val(rnd(3)));
            match rnd(4) {
                0 | 1 => _ = g.apply(n, &[(a, s, v)]),
                2 => g.settle(n, a, s, v),
                _ => g.merge(p, n, &[(a, s, v)], &mut vec![], &mut vec![]),
            }
            if n % 50 == 0 {
                g.number(n, &[((a, word_key(base, k)), val(5))]);
            }
            assert!(same(&g, -3466, 3465), "after write {n}");
        }
        g.number(1_000, &[]);
        assert!(same(&g, -3466, 3465) && same(&g, -3467, 3467));
        // another contract's slots, a hub's pool and an interval no pool has are not listed
        assert!(g.nonzero(Address::repeat_byte(8), base, -3466, 3465).is_none() && g.nonzero(a, base, -4000, 4000).is_none());
        g.reset(2_000);
        assert!(g.nonzero(a, base, -3466, 3465).is_none());
    }

    /// A foretold block put back (`foretold`, `untell`) leaves the replica as it was: every word and its owner, the last
    /// writes, the block, the list of non-zero bitmap words; the node's own block then applies as on a replica never told.
    #[test]
    fn a_foretold_block_is_put_back() {
        let (a, b, base) = (Address::repeat_byte(7), Address::repeat_byte(9), B256::from(U256::from(6u8)));
        let val = |n: u64| B256::from(U256::from(n));
        let mut g = Graph::default();
        let p = g.add(Pool { fam: Fam::V3, addr: a, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 });
        g.home.insert(a, p);
        g.full.insert((a, base), (-3466, 3465));
        g.apply(5, &[(a, val(1), val(11)), (a, word_key(base, 3), val(1)), (b, val(2), val(22))]);
        g.settle(5, b, val(3), val(33));
        let bits = |g: &Graph| g.nonzero(a, base, -3466, 3465).unwrap().to_vec();
        g.watched.insert(p);
        let (was, mut h) = ((g.slots.clone(), g.recent.clone(), g.recent_at.clone(), g.block, bits(&g), g.shared.clone(), g.watched.clone()), g.clone());
        // a kept word written twice, a bitmap word cleared and one set, a word of a contract not kept, a settled word of
        // another; a numbered word the mirror lacks and one it holds
        let w = [(a, val(1), val(12)), (a, word_key(base, 3), val(0)), (a, word_key(base, -9), val(4)), (a, val(1), val(13)), (Address::repeat_byte(1), val(1), val(1)), (b, val(3), val(34))];
        let (ch, undo) = g.foretold(6, &w, &[((b, val(8)), val(88)), ((b, val(3)), val(99))]);
        assert!(ch == vec![p] && g.watched.is_empty());
        assert_eq!((g.block, g.slots[&(a, val(1))].0, g.slots[&(b, val(8))].0, g.slots[&(b, val(3))].0), (6, val(13), val(88), val(34)));
        assert!(bits(&g) != was.4);
        g.untell(6, undo);
        assert!((g.slots.clone(), g.recent.clone(), g.recent_at.clone(), g.block, bits(&g), g.shared.clone(), g.watched.clone()) == was);
        let real = [(a, val(1), val(14)), (a, word_key(base, 5), val(2)), (b, val(3), val(35))];
        assert_eq!(g.apply(6, &real), h.apply(6, &real));
        assert!(g.slots == h.slots && g.recent == h.recent && g.recent_at == h.recent_at && bits(&g) == bits(&h));
        // a list made over a run of held words (no interval recorded) does not outlive a foretold word at its end
        let c = Address::repeat_byte(5);
        let q = g.add(Pool { fam: Fam::V3, addr: c, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 });
        g.home.insert(c, q);
        (0..300).for_each(|k| g.settle(6, c, word_key(base, k), val(k as u64 % 2)));
        assert_eq!(g.run(c, base, 7).map(|x| (x.0, x.1)), Some((0, 299)));
        let (_, undo) = g.foretold(7, &[(c, word_key(base, 300), val(1))], &[]);
        assert_eq!(g.run(c, base, 300).map(|x| (x.0, x.1)), Some((0, 300)));
        g.untell(7, undo);
        assert!(g.run(c, base, 300).is_none());
        assert_eq!(g.run(c, base, 7).map(|x| (x.0, x.1)), Some((0, 299)));
        // a block foretold in two rounds, the second over the first, put back in reverse
        let was = (g.slots.clone(), g.recent.clone(), g.recent_at.clone(), g.block);
        let (_, u1) = g.foretold(7, &[(a, val(1), val(20)), (c, word_key(base, 300), val(1))], &[]);
        let (_, u2) = g.foretold(7, &[(a, val(1), val(21)), (a, val(9), val(3))], &[((b, val(70)), val(7))]);
        assert_eq!((g.slots[&(a, val(1))].0, g.slots[&(a, val(9))].0, g.slots[&(b, val(70))].0, g.block), (val(21), val(3), val(7), 7));
        (g.untell(7, u2), g.untell(7, u1));
        assert!((g.slots.clone(), g.recent.clone(), g.recent_at.clone(), g.block) == was);
    }

    #[test]
    fn diff_counts_cleared_and_new_slots() {
        let x = |n: u8| format!("0x{n:064x}");
        let tx = json!({"result": {"pre": {"0x0000000000000000000000000000000000abcdef": {"storage": {x(1): x(5), x(2): x(6)}}},
                                   "post": {"0x0000000000000000000000000000000000abcdef": {"storage": {x(1): x(7), x(3): x(8)}}}}});
        let v: Vec<u8> = writes(&tx).unwrap().iter().map(|s| s.2.0[31]).collect();
        assert_eq!(v, vec![7, 0, 8], "changed, cleared to zero, set from zero");
        assert!(writes(&json!({"error": "x"})).is_err());
    }

    #[test]
    fn late_probe_is_rolled_forward_and_home_writes_are_kept() {
        let (a, s1, s2) = (DEAD, B256::from(U256::from(1u64)), B256::from(U256::from(2u64)));
        let one = |n: u64| B256::from(U256::from(n));
        let mut g = Graph::default();
        let p = g.add(Pool { fam: Fam::V3, addr: a, hub: Address::ZERO, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 });
        g.apply(10, &[]);
        g.apply(11, &[(a, s1, one(9)), (a, s2, one(4))]);
        let (mut bad, mut miss) = (vec![], vec![]);
        g.merge(p, 10, &[(a, s1, one(3)), (a, B256::from(U256::from(7u64)), B256::ZERO)], &mut bad, &mut miss);
        assert_eq!(miss, vec![], "writes since the probe are taken first; a zero read is no miss");
        assert_eq!((g.slots[&(a, s1)].0, g.slots[&(a, s2)].0, bad.len()), (one(9), one(4), 0), "probe at 10 rolled to 11; unread home slot added");
        assert_eq!(g.slots[&(a, B256::from(U256::from(7u64)))].0, B256::ZERO, "every value read is kept, zeros too");
        let ch = g.apply(12, &[(a, s2, one(1)), (a, B256::from(U256::from(3u64)), one(2))]);
        assert_eq!((ch, g.slots.len()), (vec![p], 4));
        miss.clear();
        g.merge(p, 12, &[(a, s1, one(8))], &mut bad, &mut miss);
        assert_eq!((bad, miss.len()), (vec![(a, s1, one(9), one(8))], 0));
    }

    #[test]
    fn dependencies_are_watched_but_tokens_are_not() {
        let x = |n: u64| B256::from(U256::from(n));
        let (pool, dep, tok) = (DEAD, Address::repeat_byte(7), Address::repeat_byte(9));
        let mut g = Graph::default();
        let p = g.add(Pool { fam: Fam::V3, addr: pool, hub: Address::ZERO, id: B256::ZERO, tokens: vec![tok], args: vec![], born: 0 });
        g.apply(1, &[]);
        let (mut bad, mut miss) = (vec![], vec![]);
        g.merge(p, 1, &[(pool, x(0), x(1)), (dep, x(5), x(2)), (tok, x(6), x(3))], &mut bad, &mut miss);
        assert_eq!((g.home.get(&pool), g.home.get(&dep), g.home.get(&tok)), (Some(&p), Some(&NONE), None));
        g.apply(2, &[(dep, x(8), x(4)), (tok, x(9), x(5)), (tok, x(6), x(6))]);
        assert_eq!((g.slots[&(dep, x(8))].0, g.slots.contains_key(&(tok, x(9))), g.slots[&(tok, x(6))].0), (x(4), false, x(6)), "new plugin slot kept; new token balance ignored; known token slot updated");
    }

    #[test]
    fn shared_contract_events_mark_their_pool_and_claim_new_slots() {
        let x = |n: u64| B256::from(U256::from(n));
        let (pm, vault, bpool) = (DEAD, Address::repeat_byte(5), Address::repeat_byte(6));
        let mut g = Graph::default();
        let p = g.add(Pool { fam: Fam::V4, addr: pm, hub: Address::ZERO, id: x(7), tokens: vec![], args: vec![], born: 0 });
        let q = g.add(Pool { fam: Fam::BalV3, addr: bpool, hub: vault, id: B256::ZERO, tokens: vec![], args: vec![], born: 0 });
        g.apply(1, &[]);
        let (mut bad, mut miss) = (vec![], vec![]);
        g.merge(p, 1, &[(pm, x(1), x(1))], &mut bad, &mut miss);
        g.apply(2, &[(pm, x(9), x(3))]);
        assert_eq!(g.slots[&(pm, x(9))].1, NONE);
        let r = json!({"logs": [{"address": pm.to_string(), "topics": [x(0).to_string(), x(7).to_string()], "data": "0x"},
                                {"address": vault.to_string(), "topics": [x(0).to_string(), bpool.into_word().to_string()], "data": "0x"}]});
        let t = g.touched(&r);
        assert_eq!(t, vec![(pm, p), (vault, q)]);
        g.own(&[(pm, x(9), x(3))], &t);
        assert_eq!((g.slots[&(pm, x(9))].1, g.apply(3, &[(pm, x(9), x(4))])), (p, vec![p]), "the new slot now belongs to the pool whose event came with it");
    }

    #[test]
    fn the_v4_singleton_is_watched_without_marking_every_pool() {
        let (pm, x) = (DEAD, |n: u64| B256::from(U256::from(n)));
        let mut g = Graph::default();
        let p = g.add(Pool { fam: Fam::V4, addr: pm, hub: Address::ZERO, id: x(1), tokens: vec![], args: vec![], born: 0 });
        g.apply(5, &[]);
        let (mut bad, mut miss) = (vec![], vec![]);
        g.merge(p, 5, &[(pm, x(1), x(4)), (pm, x(2), B256::ZERO)], &mut bad, &mut miss);
        assert_eq!((g.slots.len(), g.slots[&(pm, x(2))].0, g.home[&pm]), (2, B256::ZERO, NONE), "zero slot kept; the manager is watched with no single owner");
        assert_eq!(g.apply(6, &[(pm, x(9), x(3))]), Vec::<u32>::new(), "a new manager slot is stored but marks no pool");
        assert_eq!((g.slots[&(pm, x(9))].0, g.apply(7, &[(pm, x(1), x(5))])), (x(3), vec![p]));
    }

    #[test]
    fn a_singleton_pool_learns_its_router_from_its_first_swap() {
        let (pm, x) = (DEAD, |n: u64| B256::from(U256::from(n)));
        let mut g = Graph::default();
        let p = g.add(Pool { fam: Fam::V4, addr: pm, hub: Address::ZERO, id: x(7), tokens: vec![Address::ZERO, DEAD], args: vec![x(500), x(10), B256::ZERO], born: 0 });
        let swap = |who: u64| json!({"address": pm.to_string(), "topics": [keccak256(SENDERS[0]).to_string(), x(7).to_string(), x(who).to_string()], "data": "0x"});
        assert_eq!((g.sender(&swap(0xabc)), g.sender(&swap(0xdef))), (Some(p), None), "re-probe once, on the first router seen");
        let rpc = Rpc::new("http://localhost:9");
        let Probe::Call(from, _, _, ov) = probes(&g.pools[p as usize], &rpc, 0).0.remove(0) else { panic!() };
        assert_eq!((from, ov.unwrap().as_object().unwrap().contains_key(&Address::from_word(x(0xabc)).to_string())), (Address::from_word(x(0xabc)), true));
    }

    #[test]
    fn transfer_reawakens_only_dormant_registered_asset_holders() {
        let token=Address::repeat_byte(0x41);
        let pair=Address::repeat_byte(0x42);
        let manager=Address::repeat_byte(0x43);
        let other=Address::repeat_byte(0x44);
        let mut g=Graph::default();
        let new=|fam,addr|Pool { fam,addr,hub:Address::ZERO,id:B256::ZERO,tokens:vec![token,other],args:vec![],born:1 };
        let p=g.add(new(Fam::V2,pair));
        let m=g.add(new(Fam::V4,manager));
        g.cls[p as usize]=2;
        let by=HashMap::from([(pair,vec![p]),(manager,vec![m])]);
        let receipt=|asset:Address|json!({"logs":[{"address":asset,"topics":[keccak256("Transfer(address,address,uint256)"),manager.into_word(),pair.into_word()],"data":B256::ZERO}]});
        assert_eq!(g.direct_receipt_candidates(&[receipt(token)],&by),HashSet::from([p]));
        assert!(g.direct_receipt_candidates(&[receipt(Address::repeat_byte(3))],&by).is_empty());
        g.cls[p as usize]=1;
        assert_eq!(g.direct_receipt_candidates(&[receipt(token)],&by),HashSet::from([p]));
        g.at[p as usize]=1;
        assert!(g.direct_receipt_candidates(&[receipt(token)],&by).is_empty());
    }

    #[test]
    fn venues_are_contracts_that_took_one_token_and_paid_another() {
        let a = |n: u8| format!("0x{:0>40}", format!("{n:x}"));
        let w = |n: u8| format!("0x{:0>64}", format!("{n:x}"));
        let tr = |tok: u8, f: u8, t: u8, v: u8| json!({"address": a(tok), "topics": [keccak256("Transfer(address,address,uint256)").to_string(), w(f), w(t)], "data": w(v)});
        let r = json!({"from": a(1), "to": a(2), "logs": [tr(10, 1, 2, 5), tr(10, 2, 3, 5), tr(11, 3, 2, 9), tr(11, 2, 1, 9), tr(12, 0, 1, 1), tr(10, 1, 12, 1)]});
        assert_eq!(venues(&r), vec![a(3).parse::<Address>().unwrap(), a(12).parse().unwrap()], "pool 3 swapped; token 12 minted its own share for token 10; sender 1 and router 2 excluded");
    }

    #[test]
    fn fxmap_beats_siphash_on_slot_lookups() {
        let mut keys = Vec::with_capacity(65_536);
        let mut sip: HashMap<(Address, B256), (B256, u32)> = HashMap::with_capacity(65_536);
        let mut fx: FxMap<(Address, B256), (B256, u32)> = FxMap::default();
        fx.reserve(65_536);
        for i in 0..65_536u64 {
            let a = Address::from_word(B256::from(U256::from((i % 512) + 1)));
            let k = keccak256(i.to_be_bytes());
            let v = (B256::from(U256::from(i)), i as u32);
            keys.push((a, k));
            sip.insert((a, k), v);
            fx.insert((a, k), v);
        }
        for &k in &keys[..1024] {
            assert_eq!(sip.get(&k), fx.get(&k));
        }
        let n = 500_000usize;
        let t0 = std::time::Instant::now();
        let mut acc0 = 0u64;
        for i in 0..n {
            let k = &keys[(i * 7919) & 65_535];
            if let Some(v) = sip.get(k) {
                acc0 = acc0.wrapping_add(v.1 as u64);
            }
        }
        let sip_ns = t0.elapsed().as_nanos() as f64 / n as f64;
        let t1 = std::time::Instant::now();
        let mut acc1 = 0u64;
        for i in 0..n {
            let k = &keys[(i * 7919) & 65_535];
            if let Some(v) = fx.get(k) {
                acc1 = acc1.wrapping_add(v.1 as u64);
            }
        }
        let fx_ns = t1.elapsed().as_nanos() as f64 / n as f64;
        assert_eq!(acc0, acc1);
        eprintln!("slot lookup (65k entries, (Address,B256)): SipHash {sip_ns:.1} ns vs FxMap {fx_ns:.1} ns ({:.2}x)", sip_ns / fx_ns);
    }
}

#[cfg(test)]
mod rows_slices {
    use super::*;
    fn graph(n: u32) -> Graph {
        let mut g = Graph::default();
        let t = |k: u32| Address::from_word(B256::from(U256::from(k)));
        for i in 0..n {
            let tokens = if i % 7 == 0 { vec![t(1), t(2), t(3)] } else { vec![t(i % 9973), t(i % 9973 + 1)] };
            g.pools.push(Pool { fam: Fam::V2, addr: t(i), hub: Address::ZERO, id: B256::ZERO, tokens, args: vec![], born: 0 });
            g.cls.push((i % 4) as u8);
            g.meas.push([i as f32; 4]);
        }
        g
    }
    #[test]
    fn rows_in_slices_equal_rows_whole() {
        let g = graph(1000);
        let whole = g.rows();
        let (mut rows, mut open) = (vec![], vec![]);
        for at in (0..1000).step_by(64) { g.rows_into(at..(at + 64).min(1000), &mut rows, &mut open); }
        assert_eq!((rows, open), whole);
        assert!(!whole.0.is_empty() && !whole.1.is_empty());
    }
    /// cargo test --release rows_slice_bench -- --ignored --nocapture: whole rows of 2.1M pools vs one 65,536 slice
    #[test]
    #[ignore]
    fn rows_slice_bench() {
        let g = graph(2_100_000);
        let t = std::time::Instant::now();
        let whole = g.rows();
        let full = t.elapsed();
        let (mut rows, mut open) = (Vec::with_capacity(whole.0.len()), vec![]);
        let mut worst = std::time::Duration::ZERO;
        for at in (0..g.pools.len()).step_by(65_536) {
            let t = std::time::Instant::now();
            g.rows_into(at..(at + 65_536).min(g.pools.len()), &mut rows, &mut open);
            worst = worst.max(t.elapsed());
        }
        assert_eq!(rows.len(), whole.0.len());
        println!("rows whole {} pools: {:?}; slices of 65,536: worst {:?}", g.pools.len(), full, worst);
    }
}
