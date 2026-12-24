//! factory_run JOBS.jsonl OUT.jsonl MAX_TX MAX_SECONDS THREADS
//! Runs random transactions of an owner and strangers against one real contract and records effects. Uses no rule and no AI.
//!  WRAP    a stranger's call finished although a uint operation of the source left its range, and the wrapped value was stored or paid
//!  REFUSE  a call that worked fails because a participant that is a contract now refuses ether, and works again when it accepts
//!  FORCED  a call that worked fails for good after 1 wei was forced into the contract
//!  STUCK   after one call of a stranger, every recorded working call of a function fails for other people, at once and 1 and 400 days later
//!  COPY    a stranger who sends the same calldata first takes the ether that the pending call would have earned
//!  SHIFT   an earlier call of somebody else changes how much ether the pending call pays out
//!  PARAM   an earlier call changes what the pending call stores for the same payment
//!  GROW    a call costs more gas for every stranger that joined, in a straight line
//!  DELEG / ANYCALL  a stranger chose the code that is delegatecalled / the target or the selector of a call
use revm::{
    db::{AccountState, CacheDB, EmptyDB},
    inspector_handle_register,
    interpreter::{opcode::OPCODE_INFO_JUMPTABLE, CallInputs, CallOutcome, CallScheme, CreateInputs, CreateOutcome, Interpreter},
    primitives::{AccountInfo, Address, Bytecode, Bytes, ExecutionResult, SpecId, TxKind, U256},
    Database, Evm, EvmContext, Inspector,
};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    io::{BufRead, Write},
    rc::Rc,
    sync::{Arc, Mutex},
    time::Instant,
};
type DB = CacheDB<EmptyDB>;
#[derive(Clone)]
struct Ty {
    base: String,
    comps: Vec<Ty>,
    dims: Vec<Option<usize>>,
}
#[derive(Clone)]
struct Fun {
    sig: String,
    sel: [u8; 4],
    ins: Vec<Ty>,
    names: Vec<String>,
    pay: bool,
    fallback: bool,
}
fn ty(p: &Value) -> Ty {
    let t = p["type"].as_str().unwrap_or("").to_string();
    let i = t.find('[').unwrap_or(t.len());
    let mut dims = vec![];
    for d in t[i..].split('[').skip(1) {
        dims.push(d.trim_end_matches(']').parse().ok())
    }
    Ty {
        base: t[..i].into(),
        comps: p["components"].as_array().map(|a| a.iter().map(ty).collect()).unwrap_or_default(),
        dims,
    }
}
fn tname(t: &Ty) -> String {
    let mut s = if t.base == "tuple" {
        format!("({})", t.comps.iter().map(tname).collect::<Vec<_>>().join(","))
    } else {
        t.base.clone()
    };
    for d in &t.dims {
        s += &match d {
            Some(n) => format!("[{}]", n),
            None => "[]".into(),
        }
    }
    s
}
fn dynamic(t: &Ty) -> bool {
    if t.dims.iter().any(|d| d.is_none()) {
        return true;
    }
    match t.base.as_str() {
        "bytes" | "string" => true,
        "tuple" => t.comps.iter().any(dynamic),
        _ => false,
    }
}
struct Rng(u64);
impl Rng {
    fn n(&mut self, m: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) as usize) % m.max(1)
    }
    fn p(&mut self, pc: usize) -> bool {
        self.n(100) < pc
    }
}
// ---- people
fn ad(x: u64) -> Address {
    let mut b = [0u8; 20];
    b[0] = 0xB0;
    b[1] = 0xB0;
    b[12..].copy_from_slice(&x.to_be_bytes());
    Address::from(b)
}
const NU: usize = 4; // owner, two strangers, a stranger that is a contract when needed
fn who(i: usize) -> Address {
    ad(0x1000 + i as u64)
}
fn mock() -> Address {
    ad(0xCC02)
}
fn mark() -> Address {
    ad(0xEE77)
}
const MARKSEL: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
fn w(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}
// ---- observer
#[derive(Default)]
struct Sh {
    st: Vec<u64>,
    mem: HashMap<usize, u64>,
}
#[derive(Clone, Default)]
struct Tr {
    wraps: Vec<(usize, U256, U256)>,
    stored: u64,
    paid: u64,
    guard: u64,
    stores_after_guard: bool,
    stores: Vec<(U256, U256, U256)>,
    edges: Vec<u32>,
    deleg: bool,
    anycall: u8,
    sent: bool,
    loads: Vec<U256>,
    calls: Vec<(Address, U256)>,
}
struct Obs {
    me: Address,
    sites: HashMap<usize, (u8, u32)>,
    fr: Vec<Sh>,
    sst: HashMap<U256, u64>,
    t: Tr,
    depth0: bool,
    on: bool,
}
impl Obs {
    fn reset(&mut self) {
        self.fr.clear();
        self.sst.clear();
        self.t = Tr::default();
    }
}
impl<D: Database> Inspector<D> for Obs {
    fn initialize_interp(&mut self, _: &mut Interpreter, _: &mut EvmContext<D>) {
        self.fr.push(Sh::default());
    }
    fn step(&mut self, i: &mut Interpreter, c: &mut EvmContext<D>) {
        if !self.on {
            return;
        }
        if i.contract.target_address != self.me {
            return;
        }
        let op = i.current_opcode();
        let pc = i.program_counter();
        let n = i.stack.len();
        let f = match self.fr.last_mut() {
            Some(f) => f,
            None => return,
        };
        if f.st.len() != n {
            f.st.resize(n, 0)
        }
        let pk = |k: usize| -> U256 { i.stack.peek(k).unwrap_or_default() };
        match op {
            0x80..=0x8f => {
                let k = (op - 0x7f) as usize;
                if n >= k {
                    let l = f.st[n - k];
                    f.st.push(l)
                }
            }
            0x90..=0x9f => {
                let k = (op - 0x8f) as usize;
                if n > k {
                    f.st.swap(n - 1, n - 1 - k)
                }
            }
            _ => {
                let info = match OPCODE_INFO_JUMPTABLE[op as usize] {
                    Some(x) => x,
                    None => return,
                };
                let (a, b) = (info.inputs() as usize, info.outputs() as usize);
                if n < a {
                    return;
                }
                let mut l = 0u64;
                match op {
                    0x01 | 0x02 | 0x03 => {
                        l = f.st[n - 1] | f.st[n - 2];
                        if let Some(&(_, bits)) = self.sites.get(&pc) {
                            let (x, y) = (pk(0), pk(1));
                            let m = if bits >= 256 {
                                U256::MAX
                            } else {
                                (U256::from(1) << (bits as usize)) - U256::from(1)
                            };
                            let (x, y) = (x & m, y & m);
                            let wr = match op {
                                1 => {
                                    let (r, o) = x.overflowing_add(y);
                                    o || r > m
                                }
                                2 => {
                                    let (r, o) = x.overflowing_mul(y);
                                    o || r > m
                                }
                                _ => x < y,
                            };
                            if wr && self.t.wraps.len() < 60 {
                                self.t.wraps.push((pc, x, y));
                                l |= 1 << (self.t.wraps.len() - 1)
                            }
                        }
                    }
                    0x04..=0x0b | 0x16..=0x19 | 0x1b..=0x1d => {
                        for k in 0..a {
                            l |= f.st[n - 1 - k]
                        }
                    }
                    0x10..=0x15 => {
                        for k in 0..a {
                            l |= f.st[n - 1 - k]
                        }
                    }
                    0x51 => {
                        let o = pk(0);
                        if o < U256::from(1u64 << 24) {
                            let o = o.to::<usize>();
                            l |= f.mem.get(&(o / 32)).copied().unwrap_or(0);
                            if o % 32 != 0 {
                                l |= f.mem.get(&(o / 32 + 1)).copied().unwrap_or(0)
                            }
                        }
                    }
                    0x52 => {
                        let o = pk(0);
                        if o < U256::from(1u64 << 24) {
                            let o = o.to::<usize>();
                            let v = f.st[n - 2];
                            if v == 0 && f.mem.is_empty() {
                            } else if o % 32 == 0 {
                                f.mem.insert(o / 32, v);
                            } else {
                                *f.mem.entry(o / 32).or_insert(0) |= v;
                                *f.mem.entry(o / 32 + 1).or_insert(0) |= v;
                            }
                        }
                    }
                    0x54 => {
                        let k = pk(0);
                        l = self.sst.get(&k).copied().unwrap_or(0);
                        if self.t.loads.len() < 40 {
                            if let Ok(v) = c.sload(self.me, k) {
                                self.t.loads.push(v.data)
                            }
                        }
                    }
                    0x55 => {
                        let (k, v) = (pk(0), pk(1));
                        let t = f.st[n - 2];
                        self.t.stored |= t;
                        self.sst.insert(k, t);
                        let old = c.sload(self.me, k).map(|x| x.data).unwrap_or_default();
                        if old != v {
                            self.t.stores.push((k, old, v));
                            if self.t.guard != 0 {
                                self.t.stores_after_guard = true
                            }
                        }
                    }
                    0x57 => {
                        self.t.guard |= f.st[n - 2];
                        self.t.edges.push((pc as u32) << 1 | (pk(1) != U256::ZERO) as u32);
                    }
                    0xf1 | 0xf2 => {
                        self.t.paid |= f.st[n - 3];
                        let (ao, al) = (pk(3), pk(4));
                        if ao < U256::from(1u64 << 24) && al < U256::from(4096) {
                            let (o, e) = (ao.to::<usize>(), al.to::<usize>());
                            if e > 4 {
                                for q in o / 32..=(o + e) / 32 {
                                    self.t.paid |= f.mem.get(&q).copied().unwrap_or(0)
                                }
                            }
                        }
                    }
                    _ => {}
                }
                f.st.truncate(n - a);
                for _ in 0..b {
                    f.st.push(l)
                }
            }
        }
    }
    fn call(&mut self, _: &mut EvmContext<D>, x: &mut CallInputs) -> Option<CallOutcome> {
        if self.on {
            let from = x.caller == self.me || matches!(x.scheme, CallScheme::DelegateCall | CallScheme::CallCode);
            let sel = x.input.len() >= 4 && x.input[..4] == MARKSEL;
            if from && !self.depth0 {
                if x.bytecode_address == mark() && matches!(x.scheme, CallScheme::DelegateCall | CallScheme::CallCode) {
                    self.t.deleg = true
                } else if x.caller == self.me && matches!(x.scheme, CallScheme::Call) {
                    if sel {
                        self.t.anycall |= if x.target_address == mark() { 2 } else { 1 }
                    }
                    if x.transfer_value().unwrap_or_default() > U256::ZERO {
                        self.t.sent = true
                    }
                    if x.target_address != self.me && self.t.calls.len() < 20 {
                        self.t.calls.push((x.target_address, x.transfer_value().unwrap_or_default()))
                    }
                }
            }
        }
        self.depth0 = false;
        None
    }
    fn call_end(&mut self, _: &mut EvmContext<D>, _: &CallInputs, o: CallOutcome) -> CallOutcome {
        self.fr.pop();
        o
    }
    fn create(&mut self, _: &mut EvmContext<D>, _: &mut CreateInputs) -> Option<CreateOutcome> {
        self.depth0 = false;
        None
    }
    fn create_end(&mut self, _: &mut EvmContext<D>, _: &CreateInputs, o: CreateOutcome) -> CreateOutcome {
        self.fr.pop();
        o
    }
}
// ---- one transaction
#[derive(Clone)]
struct Tx {
    f: usize,
    u: usize,
    data: Vec<u8>,
    val: U256,
    dt: u64,
    txt: String,
}
#[derive(Clone)]
struct St {
    db: DB,
    t: u64,
    seq: Vec<Tx>,
    granted: u8,
    setup: bool,
}
struct M<'a> {
    evm: Evm<'a, Obs, DB>,
    n: u64,
}
struct Res {
    ok: bool,
    gas: u64,
    db: Option<DB>,
}
const T0: u64 = 1_700_000_000;
impl<'a> M<'a> {
    fn new(me: Address, sites: HashMap<usize, (u8, u32)>) -> Self {
        let mut e = Evm::builder()
            .with_db(CacheDB::new(EmptyDB::default()))
            .with_external_context(Obs {
                me,
                sites,
                fr: vec![],
                sst: HashMap::new(),
                t: Tr::default(),
                depth0: true,
                on: true,
            })
            .with_spec_id(SpecId::CANCUN)
            .append_handler_register(inspector_handle_register)
            .build();
        let c = e.cfg_mut();
        c.limit_contract_code_size = Some(usize::MAX);
        c.disable_balance_check = false;
        c.disable_block_gas_limit = true;
        c.disable_eip3607 = true;
        c.disable_gas_refund = true;
        c.disable_base_fee = true;
        c.memory_limit = 1 << 24;
        M { evm: e, n: 0 }
    }
    /// runs on a copy of `db`; the result holds the new state when the call succeeded
    fn go(&mut self, db: &DB, t: u64, from: Address, to: TxKind, data: &[u8], val: U256, gas: u64, obs: bool) -> Res {
        self.n += 1;
        let mut d = db.clone();
        {
            let a = d.load_account(from).unwrap();
            if a.info.balance < val {
                a.info.balance = val + U256::from(10u64).pow(U256::from(20));
                if a.account_state == AccountState::NotExisting {
                    a.account_state = AccountState::None
                }
            }
        }
        *self.evm.db_mut() = d;
        let b = self.evm.block_mut();
        b.timestamp = U256::from(t);
        b.number = U256::from(18_000_000 + (t - T0) / 12);
        b.gas_limit = U256::from(u64::MAX);
        b.difficulty = U256::from(7);
        b.prevrandao = Some([7u8; 32].into());
        b.coinbase = ad(0xC0);
        let x = self.evm.tx_mut();
        x.caller = from;
        x.transact_to = to;
        x.data = Bytes::copy_from_slice(data);
        x.value = val;
        x.gas_limit = gas;
        x.gas_price = U256::ZERO;
        x.nonce = None;
        x.chain_id = None;
        let o = &mut self.evm.context.external;
        o.reset();
        o.on = obs;
        o.depth0 = true;
        match self.evm.transact() {
            Ok(r) => {
                let gas = r.result.gas_used();
                if let ExecutionResult::Success { .. } = &r.result {
                    use revm::DatabaseCommit;
                    self.evm.db_mut().commit(r.state);
                    Res {
                        ok: true,
                        gas,
                        db: Some(std::mem::replace(self.evm.db_mut(), CacheDB::new(EmptyDB::default()))),
                    }
                } else {
                    Res { ok: false, gas, db: None }
                }
            }
            Err(_) => Res { ok: false, gas: 0, db: None },
        }
    }
    fn tr(&mut self) -> Tr {
        std::mem::take(&mut self.evm.context.external.t)
    }
}
fn bal(d: &DB, a: Address) -> U256 {
    d.accounts.get(&a).map(|x| x.info.balance).unwrap_or_default()
}
fn slot(d: &DB, a: Address, k: U256) -> U256 {
    d.accounts.get(&a).and_then(|x| x.storage.get(&k)).copied().unwrap_or_default()
}
fn setcode(d: &mut DB, a: Address, c: &[u8]) {
    let b = bal(d, a);
    d.insert_account_info(
        a,
        AccountInfo {
            balance: b,
            nonce: 1,
            code_hash: Default::default(),
            code: Some(Bytecode::new_raw(Bytes::copy_from_slice(c))),
        },
    );
}
const REFUSE: [u8; 5] = [0x60, 0, 0x60, 0, 0xfd];
struct Gen {
    ints: Vec<U256>,
    seen: Vec<U256>,
}
impl Gen {
    fn int(&mut self, r: &mut Rng, bits: usize, signed: bool, tame: bool) -> U256 {
        let m = if bits >= 256 {
            U256::MAX
        } else {
            (U256::from(1) << bits) - U256::from(1)
        };
        let m = if signed { m >> 1 } else { m };
        let v = match r.n(if tame { 10 } else { 16 }) {
            0 => U256::ZERO,
            1 | 2 => U256::from(1),
            3 => U256::from(r.n(12)),
            4 => U256::from(10u64).pow(U256::from(18)),
            5 => U256::from(100),
            6 | 7 => {
                if self.ints.is_empty() {
                    U256::from(5)
                } else {
                    let c = self.ints[r.n(self.ints.len())];
                    match r.n(6) {
                        0 => c + U256::from(1),
                        1 => c + c,
                        _ => c,
                    }
                }
            }
            8 => U256::from(r.n(5000)),
            9 => U256::from(T0 + r.n(4_000_000) as u64),
            10 => m,
            11 => U256::from(1) << 255,
            12 => U256::from(1) << (r.n(bits.max(1))),
            13 | 14 => {
                if self.seen.is_empty() {
                    U256::from(2)
                } else {
                    let s = self.seen[r.n(self.seen.len())];
                    match r.n(4) {
                        0 => s.wrapping_add(U256::from(1)),
                        1 => U256::ZERO.wrapping_sub(s),
                        _ => s,
                    }
                }
            }
            _ => (m >> 1usize).wrapping_add(U256::from(r.n(3))),
        };
        if tame && v > U256::from(1u64) << 100 {
            U256::from(7)
        } else {
            v & m
        }
    }
    fn enc(&mut self, r: &mut Rng, t: &Ty, me: Address, ct: Address, name: &str, tame: bool, named: &mut u8) -> Vec<u8> {
        if let Some(d) = t.dims.last() {
            let mut q = t.clone();
            q.dims.pop();
            let n = d.unwrap_or_else(|| [1, 2, 2, 3, 0][r.n(5)]);
            let same = r.p(40);
            let mut parts: Vec<Vec<u8>> = vec![];
            for i in 0..n {
                if same && i > 0 {
                    let x = parts[0].clone();
                    parts.push(x)
                } else {
                    parts.push(self.enc(r, &q, me, ct, name, tame, named))
                }
            }
            let mut o = vec![];
            if d.is_none() {
                o.extend(U256::from(n).to_be_bytes::<32>())
            }
            o.extend(tail(&vec![dynamic(&q); n], parts));
            return o;
        }
        match t.base.as_str() {
            "address" => {
                let c = r.n(20);
                let a = match c {
                    0..=6 => me,
                    7..=9 => {
                        let i = 1 + r.n(NU - 1);
                        *named |= 1 << i;
                        who(i)
                    }
                    10 | 11 => mark(),
                    12 | 13 => mock(),
                    14 => ct,
                    15 => Address::ZERO,
                    16 => who(0),
                    _ => {
                        let i = 1 + r.n(NU - 1);
                        *named |= 1 << i;
                        who(i)
                    }
                };
                w(a).to_be_bytes::<32>().to_vec()
            }
            "bool" => U256::from(r.p(60) as u8).to_be_bytes::<32>().to_vec(),
            "bytes" => {
                let p: Vec<u8> = if r.p(60) {
                    let mut v = MARKSEL.to_vec();
                    v.extend([0u8; 64]);
                    v
                } else {
                    vec![]
                };
                dynb(&p)
            }
            "string" => dynb(format!("n{}", r.n(9)).as_bytes()),
            "tuple" => {
                let p: Vec<_> = t.comps.iter().map(|c| self.enc(r, c, me, ct, name, tame, named)).collect();
                tail(&t.comps.iter().map(dynamic).collect(), p)
            }
            b if b.starts_with("uint") => self.int(r, b[4..].parse().unwrap_or(256), false, tame).to_be_bytes::<32>().to_vec(),
            b if b.starts_with("int") => self.int(r, b[3..].parse().unwrap_or(256), true, tame).to_be_bytes::<32>().to_vec(),
            b if b.starts_with("bytes") => {
                let mut v = vec![0u8; 32];
                if b == "bytes4" {
                    v[..4].copy_from_slice(&MARKSEL)
                } else {
                    v[0] = r.n(4) as u8
                }
                v
            }
            _ => vec![0u8; 32],
        }
    }
}
fn dynb(p: &[u8]) -> Vec<u8> {
    let mut o = U256::from(p.len()).to_be_bytes::<32>().to_vec();
    o.extend(p);
    while o.len() % 32 != 0 {
        o.push(0)
    }
    o
}
fn tail(d: &Vec<bool>, p: Vec<Vec<u8>>) -> Vec<u8> {
    let h: usize = d.iter().zip(&p).map(|(d, p)| if *d { 32 } else { p.len() }).sum();
    let (mut a, mut b) = (vec![], vec![]);
    for (d, p) in d.iter().zip(p) {
        if *d {
            a.extend(U256::from(h + b.len()).to_be_bytes::<32>());
            b.extend(p)
        } else {
            a.extend(p)
        }
    }
    a.extend(b);
    a
}
fn funs(j: &Value) -> Vec<Fun> {
    let mut v = vec![];
    for f in j["abi"].as_array().unwrap() {
        let k = f["type"].as_str().unwrap_or("function");
        let mu = f["stateMutability"].as_str().unwrap_or(if f["constant"] == json!(true) {
            "view"
        } else if f["payable"] == json!(true) {
            "payable"
        } else {
            ""
        });
        if k == "function" && mu != "view" && mu != "pure" {
            let ins: Vec<Ty> = f["inputs"].as_array().unwrap().iter().map(ty).collect();
            let sig = format!("{}({})", f["name"].as_str().unwrap(), ins.iter().map(tname).collect::<Vec<_>>().join(","));
            if let Some(h) = j["ids"][&sig].as_str() {
                let mut s = [0u8; 4];
                if hex::decode_to_slice(h, &mut s).is_err() {
                    continue;
                }
                v.push(Fun {
                    sig,
                    sel: s,
                    names: f["inputs"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|x| x["name"].as_str().unwrap_or("").to_lowercase())
                        .collect(),
                    ins,
                    pay: mu == "payable",
                    fallback: false,
                })
            }
        } else if (k == "fallback" || k == "receive") && mu == "payable" && !v.iter().any(|x: &Fun| x.fallback) {
            v.push(Fun {
                sig: "fallback".into(),
                sel: [0; 4],
                ins: vec![],
                names: vec![],
                pay: true,
                fallback: true,
            })
        }
    }
    v
}
fn study(j: &Value, maxtx: u64, maxs: f64) -> Value {
    let t0 = Instant::now();
    let code = match hex::decode(j["code"].as_str().unwrap()) {
        Ok(c) => c,
        _ => return json!({"st":"badhex"}),
    };
    let fs = funs(j);
    if fs.is_empty() {
        return json!({"st":"nofunctions"});
    }
    let mut r = Rng(u64::from_str_radix(&j["adr"].as_str().unwrap()[..15], 16).unwrap_or(1) | 1);
    let mut sites = HashMap::new();
    for s in j["sites"].as_array().unwrap() {
        sites.insert(
            s[0].as_u64().unwrap() as usize,
            (s[1].as_u64().unwrap() as u8, s[2].as_u64().unwrap() as u32),
        );
    }
    let mut g = Gen { ints: vec![], seen: vec![] };
    let mut db: DB = CacheDB::new(EmptyDB::default());
    let rich = U256::from(10u64).pow(U256::from(24));
    // answers 1 to every question, accepts ether
    let mc = {
        let mut c = vec![0x60, 0, 0x35, 0x60, 0xe0, 0x1c];
        let sels = ["c45a0155", "ad5c4648", "c9c65396", "e6a43905", "0dfe1681", "d21220a7"];
        let one = 6 + sels.len() * 11 + 13; // factory, WETH, createPair, getPair, token0, token1 answer with an address that has code
        for x in sels {
            c.push(0x80);
            c.push(0x63);
            c.extend(hex::decode(x).unwrap());
            c.extend([0x14, 0x60, one as u8, 0x57, 0x5b]);
        }
        c.extend([0x60, 1, 0x60, 0, 0x52, 0x60, 0x60, 0x60, 0, 0xf3, 0x5b, 0x5b, 0x5b]);
        c.push(0x5b);
        c.extend([0x30, 0x60, 0, 0x52, 0x60, 0x60, 0x60, 0, 0xf3]);
        c
    };
    let mut i = 0;
    let mut hard = HashSet::new();
    while i < code.len() {
        let o = code[i];
        if (0x60..=0x7f).contains(&o) {
            let n = (o - 0x5f) as usize;
            if i + 1 + n <= code.len() {
                let v = U256::from_be_slice(&code[i + 1..i + 1 + n]);
                if n == 20 && v > U256::from(1u64) << 120 && v != U256::MAX >> 96 {
                    hard.insert(v);
                } else if v > U256::from(3) && v < U256::from(1u64) << 90 && n != 4 {
                    g.ints.push(v)
                }
            }
            i += n
        }
        i += 1
    }
    g.ints.sort();
    g.ints.dedup();
    for v in hard {
        let a = Address::from_slice(&v.to_be_bytes::<32>()[12..]);
        setcode(&mut db, a, &mc)
    }
    setcode(&mut db, mock(), &mc);
    for i in 0..NU + 60 {
        db.insert_account_info(
            if i < NU { who(i) } else { ad(0x5000 + i as u64) },
            AccountInfo {
                balance: rich,
                ..Default::default()
            },
        )
    }
    let me = who(0).create(0);
    let mut m = M::new(me, sites);
    // constructor
    let ctor: Vec<(Ty, String)> = j["abi"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["type"] == "constructor")
        .map(|f| {
            f["inputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| (ty(p), p["name"].as_str().unwrap_or("").to_lowercase()))
                .collect()
        })
        .unwrap_or_default();
    let mut base = None;
    for k in 0..12 {
        let mut nm = 0u8;
        let p: Vec<Vec<u8>> = ctor
            .iter()
            .map(|(t, n)| {
                if t.base == "address" && t.dims.is_empty() {
                    let own = ["own", "admin", "wallet", "benef", "fund", "gov", "treas", "dev", "team", "receiver"]
                        .iter()
                        .any(|x| n.contains(x));
                    w(if own != (k % 3 == 2) { who(0) } else { mock() }).to_be_bytes::<32>().to_vec()
                } else if t.base == "address" {
                    let q = t.clone();
                    let n = q.dims[0].unwrap_or(1);
                    let mut o = if q.dims[0].is_none() {
                        U256::from(n).to_be_bytes::<32>().to_vec()
                    } else {
                        vec![]
                    };
                    for i in 0..n {
                        o.extend(w(ad(0x9000 + i as u64)).to_be_bytes::<32>())
                    }
                    o
                } else if t.base.starts_with("uint") && t.dims.is_empty() {
                    let b = t.base[4..].parse::<usize>().unwrap_or(256);
                    let v = match k % 6 {
                        0 => U256::from(1000),
                        1 => U256::from(10u64).pow(U256::from(18)),
                        2 => U256::from(1),
                        3 => U256::from(T0 + 1000),
                        4 => U256::from(18),
                        _ => U256::ZERO,
                    };
                    (if b < 256 { v & ((U256::from(1) << b) - U256::from(1)) } else { v })
                        .to_be_bytes::<32>()
                        .to_vec()
                } else {
                    g.enc(&mut r, t, who(0), mock(), n, true, &mut nm)
                }
            })
            .collect();
        let mut d = code.clone();
        d.extend(tail(&ctor.iter().map(|(t, _)| dynamic(t)).collect(), p));
        let x = m.go(&db, T0, who(0), TxKind::Create, &d, U256::ZERO, 2_000_000_000, false);
        if x.ok
            && x.db
                .as_ref()
                .unwrap()
                .accounts
                .get(&me)
                .map(|a| !a.info.is_empty_code_hash())
                .unwrap_or(false)
        {
            base = x.db;
            break;
        }
        if ctor.is_empty() {
            break;
        }
    }
    let base = match base {
        Some(b) => b,
        None => return json!({"st":"nodeploy"}),
    };
    let mut pool = vec![Rc::new(St {
        db: base,
        t: T0 + 60,
        seq: vec![],
        granted: 0,
        setup: false,
    })];
    let mut cov: HashSet<u32> = HashSet::new();
    let mut covf: HashMap<usize, HashSet<u32>> = HashMap::new();
    let mut out: HashMap<(String, usize, usize), Value> = HashMap::new();
    let mut okc: Vec<(Rc<St>, Tx, bool, bool)> = vec![];
    let mut okr: Vec<(Rc<St>, Tx, bool, bool)> = vec![];
    let mut okf: HashMap<usize, usize> = HashMap::new();
    let mut sok: HashSet<usize> = HashSet::new();
    let mut tried: HashSet<usize> = HashSet::new();
    let show = |s: &[Tx], t: &Tx| -> Value {
        let mut v: Vec<String> = s.iter().map(|x| x.txt.clone()).collect();
        v.push(t.txt.clone());
        json!(v)
    };
    let phase1 = maxtx * 6 / 10;
    while m.n < phase1 && t0.elapsed().as_secs_f64() < maxs * 0.6 {
        let si = if r.p(25) {
            0
        } else if r.p(60) {
            let l = pool.len();
            l - 1 - r.n(l.min(6))
        } else {
            r.n(pool.len())
        };
        let fi = r.n(fs.len());
        let f = &fs[fi];
        let owner = r.p(if pool.len() < 8 { 45 } else { 22 });
        let u = if owner { 0 } else { 1 + r.n(NU - 1) };
        let mut named = 0u8;
        let args: Vec<Vec<u8>> = f
            .ins
            .iter()
            .zip(&f.names)
            .map(|(t, n)| g.enc(&mut r, t, who(u), me, n, owner, &mut named))
            .collect();
        let mut data = if f.fallback { vec![] } else { f.sel.to_vec() };
        data.extend(tail(&f.ins.iter().map(dynamic).collect(), args));
        let val = if f.pay && !r.p(15) {
            let tm = r.p(60);
            let v = g.int(&mut r, 256, false, tm);
            if v > rich {
                U256::from(10u64).pow(U256::from(18))
            } else {
                v
            }
        } else {
            U256::ZERO
        };
        let dt = match r.n(12) {
            0 => 86400,
            1 => 40 * 86400,
            2 => 3600,
            3 => 400 * 86400,
            _ => 12,
        };
        let (st, seq, gr, su) = {
            let s = &pool[si];
            (s.t, s.seq.len(), s.granted, s.setup)
        };
        if st > T0 + 3000 * 86400 {
            continue;
        }
        let tx = Tx {
            f: fi,
            u,
            val,
            dt,
            txt: format!(
                "{} {} value={} +{}s 0x{}",
                ["owner", "A", "B", "C"][u],
                f.sig,
                val,
                dt,
                hex::encode(&data[..data.len().min(600)])
            ),
            data,
        };
        let x = m.go(&pool[si].db, st + dt, who(u), TxKind::Call(me), &tx.data, val, 60_000_000, true);
        if !owner {
            tried.insert(fi);
        }
        if !x.ok {
            let t = m.tr();
            for v in t.loads {
                if g.seen.len() < 60 {
                    g.seen.push(v)
                } else {
                    let k = r.n(60);
                    g.seen[k] = v
                }
            }
            continue;
        }
        let t = m.tr();
        let nd = x.db.unwrap();
        let gr2 = gr | if owner || gr & (1 << u) != 0 { named } else { 0 };
        let priv_ = gr & (1 << u) != 0;
        if !owner {
            sok.insert(fi);
            let ev = |k: &str| json!({"kind":k,"fn":f.sig,"trusted":priv_,"seq":show(&pool[si].seq,&tx),"setup":su});
            for (q, (pc, a, b)) in t.wraps.iter().enumerate() {
                let how = if t.stored >> q & 1 == 1 {
                    "stored"
                } else if t.paid >> q & 1 == 1 {
                    "paid"
                } else if t.guard >> q & 1 == 1 && t.stores_after_guard {
                    "guard"
                } else {
                    continue;
                };
                let key = ("WRAP".to_string(), fi, *pc);
                let better = match out.get(&key) {
                    None => true,
                    Some(o) => {
                        (o["trusted"] == json!(true) && !priv_)
                            || (o["how"] == "guard" && how != "guard")
                            || o["seq"].as_array().unwrap().len() > seq + 1 && o["trusted"] == json!(priv_) && (how != "guard" || o["how"] == "guard")
                    }
                };
                if better {
                    let mut e = ev("WRAP");
                    e["how"] = json!(how);
                    e["pc"] = json!(pc);
                    e["a"] = json!(a.to_string());
                    e["b"] = json!(b.to_string());
                    out.insert(key, e);
                }
            }
            if t.deleg {
                out.entry(("DELEG".into(), fi, 0)).or_insert_with(|| ev("DELEG"));
            }
            if t.anycall != 0 && !priv_ {
                let mut e = ev("ANYCALL");
                e["fixed_target"] = json!(t.anycall & 1 != 0);
                out.entry(("ANYCALL".into(), fi, t.anycall as usize)).or_insert(e);
            }
        }
        let c = covf.entry(fi).or_default();
        let mut new = false;
        for e in &t.edges {
            if cov.insert(*e) {
                new = true
            }
            if c.insert(*e) {
                new = new || r.p(30)
            }
        }
        for v in &t.loads {
            if g.seen.len() < 60 {
                g.seen.push(*v)
            }
        }
        for (_, _, v) in &t.stores {
            if g.seen.len() < 60 {
                g.seen.push(*v)
            } else {
                let k = r.n(60);
                g.seen[k] = *v
            }
        }
        let k = okf.entry(fi).or_insert(0);
        let changes = !t.stores.is_empty() || t.sent || val > U256::ZERO;
        if changes && (*k < 6 || new) && okc.len() < 400 {
            *k += 1;
            okc.push((pool[si].clone(), tx.clone(), t.sent, priv_));
        }
        if tx.u != 3
            && okr.len() < 80
            && gr & 8 == 0
            && t.calls.iter().any(|c| c.0 == who(3) && c.1 > U256::ZERO)
            && okr.iter().filter(|x| x.1.f == fi).count() < 12
        {
            okr.push((pool[si].clone(), tx.clone(), true, priv_))
        }
        if (new || r.p(6)) && changes && seq < 9 {
            let mut q = pool[si].seq.clone();
            q.push(tx);
            let z = Rc::new(St {
                db: nd,
                t: st + dt,
                seq: q,
                granted: gr2,
                setup: su || owner,
            });
            if pool.len() < 250 {
                pool.push(z)
            } else {
                let k = 1 + r.n(249);
                pool[k] = z
            }
        }
    }
    let n1 = m.n;
    let elapsed = |t0: &Instant| t0.elapsed().as_secs_f64();
    // ---- experiments on recorded working calls
    let day = 86400u64;
    let big = 60_000_000u64;
    if !okc.is_empty() || !okr.is_empty() {
        // REFUSE: C took part before (as an ordinary account)
        for z in &okr {
            if m.n > maxtx || elapsed(&t0) > maxs * 0.7 {
                break;
            }
            let (si, tx, _, _) = z;
            if out.contains_key(&("REFUSE".to_string(), tx.f, 0)) {
                continue;
            }
            let s = si;
            if !s.seq.iter().any(|x| x.u == 3) {
                continue;
            }
            if s.granted & 8 != 0 {
                continue;
            }
            let x = m.go(&s.db, s.t + tx.dt, who(tx.u), TxKind::Call(me), &tx.data, tx.val, big, false);
            if !x.ok || bal(x.db.as_ref().unwrap(), who(3)) <= bal(&s.db, who(3)) {
                continue;
            }
            let mut d = s.db.clone();
            setcode(&mut d, who(3), &REFUSE);
            let bad = !m.go(&d, s.t + tx.dt, who(tx.u), TxKind::Call(me), &tx.data, tx.val, big, false).ok;
            let bad2 = bad && !m.go(&d, s.t + 400 * day, who(tx.u), TxKind::Call(me), &tx.data, tx.val, big, false).ok;
            setcode(&mut d, who(3), &[0]);
            if bad && bad2 && m.go(&d, s.t + tx.dt, who(tx.u), TxKind::Call(me), &tx.data, tx.val, big, false).ok {
                out.entry(("REFUSE".into(), tx.f, 0))
                    .or_insert(json!({"kind":"REFUSE","fn":fs[tx.f].sig,"caller":tx.u,"seq":show(&s.seq,tx)}));
            }
        }
        // FORCED and STUCK
        let mut by: HashMap<usize, Vec<usize>> = HashMap::new();
        for i in 0..okc.len() {
            by.entry(okc[i].1.f).or_default().push(i)
        }
        let mut order: Vec<usize> = by.keys().copied().collect();
        order.sort();
        let shapes: Vec<Tx> = okc.iter().filter(|x| x.1.u != 0 && !x.3).map(|x| x.1.clone()).collect();
        'o: for f in order {
            let l = &by[&f];
            let mut sis: Vec<Rc<St>> = vec![];
            for i in l {
                if !sis.iter().any(|x| Rc::ptr_eq(x, &okc[*i].0)) {
                    sis.push(okc[*i].0.clone())
                }
            }
            for si in sis.into_iter().take(4) {
                if m.n > maxtx || elapsed(&t0) > maxs * 0.86 {
                    break 'o;
                }
                let s = &si;
                let var: Vec<Tx> = l.iter().map(|i| okc[*i].1.clone()).collect();
                let works: Vec<&Tx> = var
                    .iter()
                    .filter(|x| m.go(&s.db, s.t + x.dt, who(x.u), TxKind::Call(me), &x.data, x.val, big, false).ok)
                    .take(8)
                    .collect();
                if works.is_empty() {
                    continue;
                }
                let alive = |m: &mut M, d: &DB| -> bool {
                    works.iter().any(|x| {
                        [x.dt, day, 400 * day]
                            .iter()
                            .any(|dt| m.go(d, s.t + dt + 12, who(x.u), TxKind::Call(me), &x.data, x.val, big, false).ok)
                            || x.val > U256::ZERO
                                && [10u64, 1000].iter().any(|k| {
                                    m.go(
                                        d,
                                        s.t + x.dt + 12,
                                        who(x.u),
                                        TxKind::Call(me),
                                        &x.data,
                                        x.val * U256::from(*k),
                                        big,
                                        false,
                                    )
                                    .ok
                                })
                    })
                };
                if !alive(&mut m, &s.db) {
                    continue;
                }
                let mut d = s.db.clone();
                let b = bal(&d, me);
                d.load_account(me).unwrap().info.balance = b + U256::from(1);
                if !alive(&mut m, &d) {
                    out.entry(("FORCED".into(), f, 0))
                        .or_insert(json!({"kind":"FORCED","fn":fs[f].sig,"seq":show(&s.seq,works[0])}));
                }
                for q in 0..shapes.len().min(14) {
                    let a = &shapes[if shapes.len() <= 14 { q } else { r.n(shapes.len()) }];
                    let au = if works.iter().all(|x| x.u != a.u) {
                        a.u
                    } else {
                        match (1..NU).find(|u| works.iter().all(|x| x.u != *u)) {
                            Some(u) => u,
                            None => break,
                        }
                    };
                    if s.granted & (1 << au) != 0 {
                        continue;
                    }
                    let mut da = a.data.clone();
                    swap(&mut da, who(a.u), who(au));
                    let x = m.go(&s.db, s.t + 12, who(au), TxKind::Call(me), &da, a.val, big, false);
                    if !x.ok {
                        continue;
                    }
                    if !alive(&mut m, x.db.as_ref().unwrap()) {
                        let cost = bal(&s.db, who(au)).saturating_sub(bal(x.db.as_ref().unwrap(), who(au)));
                        let mut v = json!({"kind":"STUCK","fn":fs[f].sig,"by":fs[a.f].sig,"cost_wei":cost.to_string(),"variants":works.len(),"victims":works.iter().map(|x|x.u).collect::<HashSet<_>>().len(),"seq":show(&s.seq,works[0]),"attack":a.txt});
                        v["self"] = json!(a.f == f);
                        out.entry(("STUCK".into(), f, a.f)).or_insert(v);
                    }
                }
            }
        }
        // order of two transactions
        for i in 0..okc.len() {
            if m.n > maxtx || elapsed(&t0) > maxs * 0.94 {
                break;
            }
            let (si, b, sent, p) = &okc[i];
            if b.u == 0 || *p {
                continue;
            }
            let s = si;
            let t = s.t + b.dt;
            let y = who(b.u);
            let x = m.go(&s.db, t, y, TxKind::Call(me), &b.data, b.val, big, true);
            if !x.ok {
                continue;
            }
            let tb = m.tr();
            let d0 = x.db.unwrap();
            let gain = |d: &DB, z: &DB, a: Address| -> (bool, U256) {
                let (n, o) = (bal(d, a), bal(z, a));
                if n >= o {
                    (true, n - o)
                } else {
                    (false, o - n)
                }
            };
            let g0 = gain(&d0, &s.db, y);
            let o = 1 + (b.u % (NU - 1));
            if g0.0 && g0.1 > U256::ZERO && s.granted & (1 << o) == 0 {
                let x = m.go(&s.db, t, who(o), TxKind::Call(me), &b.data, b.val, big, false);
                if let Some(d1) = x.db {
                    let ga = gain(&d1, &s.db, who(o));
                    if ga.0 && ga.1 > U256::ZERO {
                        let z = m.go(&d1, t, y, TxKind::Call(me), &b.data, b.val, big, false);
                        let lost = match &z.db {
                            None => true,
                            Some(d2) => {
                                let g = gain(d2, &d1, y);
                                !g.0 || g.1 * U256::from(2) < g0.1
                            }
                        };
                        if lost {
                            out.entry(("COPY".into(), b.f, 0))
                                .or_insert(json!({"kind":"COPY","fn":fs[b.f].sig,"seq":show(&s.seq,b),"gain":g0.1.to_string()}));
                        }
                    }
                }
            }
            for _ in 0..8 {
                let a = &okc[r.n(okc.len())];
                if a.1.u == b.u || s.granted & (1 << a.1.u) != 0 && a.1.u != 0 {
                    continue;
                }
                let a = &a.1;
                if out.contains_key(&("SHIFT".to_string(), b.f, a.f)) || out.contains_key(&("PARAM".to_string(), b.f, a.f)) {
                    continue;
                }
                let x = m.go(&s.db, t, who(a.u), TxKind::Call(me), &a.data, a.val, big, false);
                let d1 = match x.db {
                    Some(d) => d,
                    None => continue,
                };
                let z = m.go(&d1, t, y, TxKind::Call(me), &b.data, b.val, big, true);
                if !z.ok {
                    continue;
                }
                let tz = m.tr();
                let d2 = z.db.unwrap();
                let g1 = gain(&d2, &d1, y);
                let far = |p: U256, q: U256| {
                    let (h, l) = if p > q { (p, q) } else { (q, p) };
                    h - l > h / U256::from(100)
                };
                let mk = |k: &str, p: String, q: String| json!({"kind":k,"fn":fs[b.f].sig,"by":fs[a.f].sig,"by_owner":a.u==0,"alone":p,"after":q,"seq":show(&s.seq,b),"attack":a.txt});
                if *sent && (g0.0 != g1.0 || far(g0.1, g1.1)) {
                    out.insert(("SHIFT".into(), b.f, a.f), mk("SHIFT", format!("{:?}", g0), format!("{:?}", g1)));
                } else {
                    let del = |t: &Tr| -> HashMap<U256, U256> {
                        let mut h = HashMap::new();
                        for (k, o, n) in &t.stores {
                            let e: &mut U256 = h.entry(*k).or_insert(U256::ZERO);
                            *e = e.wrapping_add(n.wrapping_sub(*o))
                        }
                        h
                    };
                    let (p, q) = (del(&tb), del(&tz));
                    let small = U256::from(1) << 128;
                    if let Some((_, v)) = p.iter().find(|(k, v)| {
                        **v > U256::from(1)
                            && **v < small
                            && q.get(*k).map(|w| *w > U256::ZERO && *w < small && far(**v, *w)).unwrap_or(false)
                            && slot(&s.db, me, **k) == slot(&d1, me, **k)
                    }) {
                        out.insert(("PARAM".into(), b.f, a.f), mk("PARAM", v.to_string(), String::new()));
                    }
                }
            }
        }
        // GROW
        let joins: Vec<(Rc<St>, Tx)> = {
            let mut h = HashSet::new();
            okc.iter()
                .filter(|x| x.1.u != 0 && !x.3 && h.insert(x.1.f))
                .map(|x| (x.0.clone(), x.1.clone()))
                .collect()
        };
        'g: for (si, a) in joins.iter().take(12) {
            let s = si;
            let mut d = s.db.clone();
            let mut snaps = vec![];
            let t = s.t + a.dt;
            for k in 0..45usize {
                if m.n > maxtx * 13 / 10 || elapsed(&t0) > maxs {
                    break 'g;
                }
                let u = ad(0x5000 + (NU + k) as u64);
                let mut da = a.data.clone();
                swap(&mut da, who(a.u), u);
                if k == 5 || k == 25 {
                    snaps.push(d.clone())
                }
                let x = m.go(&d, t, u, TxKind::Call(me), &da, a.val, big, false);
                match x.db {
                    Some(q) => d = q,
                    None => break,
                }
            }
            if snaps.len() < 2 {
                continue;
            }
            snaps.push(d);
            let mut seen = HashSet::new();
            for c in &okc {
                if !Rc::ptr_eq(&c.0, si) && !r.p(30) || !seen.insert(c.1.f) {
                    continue;
                }
                let mut gs = vec![];
                for q in &snaps {
                    let x = m.go(q, t + c.1.dt, who(c.1.u), TxKind::Call(me), &c.1.data, c.1.val, 3_000_000_000, false);
                    if !x.ok {
                        break;
                    }
                    gs.push(x.gas)
                }
                if gs.len() < 3 || gs[1] <= gs[0] || gs[2] <= gs[1] {
                    if gs.len() < 3 {
                        seen.remove(&c.1.f);
                    }
                    continue;
                }
                let (p, q) = ((gs[1] - gs[0]) as f64 / 20.0, (gs[2] - gs[1]) as f64 / 20.0);
                if p > 400.0 && q > 400.0 && q / p > 0.6 && q / p < 1.7 {
                    out.entry(("GROW".into(),c.1.f,a.f)).or_insert(json!({"kind":"GROW","fn":fs[c.1.f].sig,"by":fs[a.f].sig,"caller":c.1.u,"slope":q as u64,"gas":gs,"n_block":(3e7/q) as u64,"seq":show(&s.seq,&c.1),"attack":a.txt}));
                }
            }
        }
    }
    json!({"st":"ran","tx":m.n,"tx1":n1,"sec":(elapsed(&t0)*100.0).round()/100.0,"states":pool.len(),"okr":okr.len(),"okc":okc.len(),"fns":fs.len(),"fns_tried":tried.len(),"fns_ok":sok.len(),"found":out.into_values().collect::<Vec<_>>()})
}
fn swap(d: &mut Vec<u8>, a: Address, b: Address) {
    let (a, b) = (a.as_slice(), b.as_slice());
    let mut i = 4;
    while i + 32 <= d.len() {
        if &d[i + 12..i + 32] == a {
            d[i + 12..i + 32].copy_from_slice(b)
        }
        i += 32
    }
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (mt, ms, th) = (a[3].parse::<u64>().unwrap(), a[4].parse::<f64>().unwrap(), a[5].parse::<usize>().unwrap());
    let mut have = HashSet::new();
    if let Ok(f) = std::fs::File::open(&a[2]) {
        for l in std::io::BufReader::new(f).lines().flatten() {
            if let Ok(v) = serde_json::from_str::<Value>(&l) {
                have.insert(v["path"].as_str().unwrap_or("").to_string());
            }
        }
    }
    let rd = Arc::new(Mutex::new(std::io::BufReader::new(std::fs::File::open(&a[1]).unwrap()).lines()));
    let o = Arc::new(Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(&a[2]).unwrap()));
    std::panic::set_hook(Box::new(|_| {}));
    let have = Arc::new(have);
    let hs: Vec<_> = (0..th)
        .map(|_| {
            let (rd, o, have) = (rd.clone(), o.clone(), have.clone());
            std::thread::Builder::new()
                .stack_size(256 << 20)
                .spawn(move || loop {
                    let l = match rd.lock().unwrap().next() {
                        Some(Ok(l)) => l,
                        _ => break,
                    };
                    let j: Value = match serde_json::from_str(&l) {
                        Ok(j) => j,
                        _ => continue,
                    };
                    let p = j["path"].as_str().unwrap().to_string();
                    if have.contains(&p) || j["st"] != "ok" {
                        continue;
                    }
                    let mut v = std::panic::catch_unwind(|| study(&j, mt, ms)).unwrap_or(json!({"st":"panic"}));
                    v["path"] = json!(p);
                    v["adr"] = j["adr"].clone();
                    writeln!(o.lock().unwrap(), "{}", v).unwrap();
                })
                .unwrap()
        })
        .collect();
    for h in hs {
        h.join().unwrap()
    }
}
