//! evmd: one EVM driven by text lines on stdin, one answer line per command. Every `tx` is a real transaction: storage starts cold and the
//! gas schedule is the one of the chosen fork.
//!  new FORK | set ADDR CODE|- BALANCE | blk NUMBER TIME | dep FROM DATA GAS | tx FROM TO DATA VALUE GAS KEEP | push | pop | drop
//! Answers: `ok`, an address, the gas a transaction needs before refunds, or `x` when it reverts or runs out of gas.
use revm::{
    db::{CacheDB, EmptyDB},
    primitives::{AccountInfo, Address, Bytecode, Bytes, ExecutionResult, Output, SpecId, TxKind, U256},
    DatabaseCommit, Evm,
};
use std::io::{BufRead, Write};
type DB = CacheDB<EmptyDB>;
fn addr(s: &str) -> Address { s.parse().unwrap() }
fn num(s: &str) -> U256 { U256::from_str_radix(s, 10).unwrap() }
fn hx(s: &str) -> Bytes { if s == "-" { Bytes::new() } else { hex::decode(s).unwrap().into() } }
fn main() {
    let (mut db, mut spec, mut bn, mut bt) = (DB::new(EmptyDB::default()), SpecId::SHANGHAI, U256::ZERO, U256::ZERO);
    let mut stack: Vec<DB> = vec![];
    let mut out = std::io::BufWriter::new(std::io::stdout());
    let stdin = std::io::stdin();
    let mut inp = std::io::BufReader::with_capacity(1 << 20, stdin.lock());
    let mut line = String::new();
    loop {
        line.clear();
        if inp.read_line(&mut line).unwrap() == 0 { break; }
        let p: Vec<&str> = line.split_whitespace().collect();
        let ans = match p[0] {
            "new" => {
                spec = match p[1] {
                    "HOMESTEAD" => SpecId::HOMESTEAD, "TANGERINE" => SpecId::TANGERINE, "SPURIOUS" => SpecId::SPURIOUS_DRAGON, "BYZANTIUM" => SpecId::BYZANTIUM,
                    "PETERSBURG" => SpecId::PETERSBURG, "ISTANBUL" => SpecId::ISTANBUL, "BERLIN" => SpecId::BERLIN, "LONDON" => SpecId::LONDON,
                    "MERGE" => SpecId::MERGE, "SHANGHAI" => SpecId::SHANGHAI, x => panic!("fork {x}"),
                };
                db = DB::new(EmptyDB::default()); stack.clear(); "ok".into()
            }
            "set" => {
                let a = addr(p[1]); let code = hx(p[2]);
                let c = Bytecode::new_raw(code);
                let n = db.accounts.get(&a).map(|x| x.info.nonce).unwrap_or(0).max(if p[2] == "-" { 0 } else { 1 });
                db.insert_account_info(a, AccountInfo { balance: num(p[3]), nonce: n, code_hash: c.hash_slow(), code: Some(c) }); "ok".into()
            }
            "blk" => { bn = num(p[1]); bt = num(p[2]); "ok".into() }
            "push" => { stack.push(db.clone()); "ok".into() }
            "pop" => { db = stack.pop().unwrap(); "ok".into() }
            "drop" => { stack.pop().unwrap(); "ok".into() }
            "dep" | "tx" => {
                let dep = p[0] == "dep";
                let (data, value, gas, keep) = if dep { (p[2], "0", p[3], true) } else { (p[3], p[4], p[5], p[6] == "1") };
                let mut evm = Evm::builder().with_ref_db(&db).with_spec_id(spec)
                    .modify_cfg_env(|c| c.limit_contract_code_size = Some(usize::MAX / 4))
                    .modify_block_env(|b| { b.number = bn; b.timestamp = bt; b.gas_limit = U256::from(u64::MAX); b.basefee = U256::ZERO; b.prevrandao = Some([7u8; 32].into()); b.difficulty = U256::from(7); })
                    .modify_tx_env(|t| {
                        t.caller = addr(p[1]); t.transact_to = if dep { TxKind::Create } else { TxKind::Call(addr(p[2])) };
                        t.data = hx(data); t.value = num(value); t.gas_limit = gas.parse().unwrap(); t.gas_price = U256::ZERO; t.nonce = None;
                    }).build();
                let r = evm.transact();
                drop(evm);
                match r {
                    Ok(r) => match r.result {
                        ExecutionResult::Success { gas_used, gas_refunded, output, .. } => {
                            if keep { db.commit(r.state) }
                            if let Output::Create(_, Some(a)) = output { format!("{a:#x}") } else { (gas_used + gas_refunded).to_string() }
                        }
                        _ => "x".into(),
                    },
                    Err(_) => "x".into(),
                }
            }
            x => panic!("command {x}"),
        };
        writeln!(out, "{ans}").unwrap();
        if inp.buffer().is_empty() { out.flush().unwrap() }
    }
}
