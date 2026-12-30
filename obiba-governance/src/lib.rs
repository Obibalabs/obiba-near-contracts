#![cfg_attr(target_arch = "wasm32", no_std)]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use obiba_common::codec::{hex_decode, hex_encode, BorshWriter, ByteReader};
use obiba_common::entry::{args, object, one};
use obiba_common::json::{set, Reader, Writer, R};
use obiba_common::rt::{self, require, Promise};
use obiba_common::{emit, upgrade, AccountId, HOUR_NS};

const TGAS: u64 = 1_000_000_000_000;
pub const SIGNERS: usize = 3;
pub const THRESHOLD: usize = 2;
pub const DAY_NS: u64 = 24 * HOUR_NS;
pub const ACTION_DELAY_NS: u64 = DAY_NS;
pub const AUTHORITY_DELAY_NS: u64 = 7 * DAY_NS;
pub const APPROVAL_TTL_NS: u64 = 7 * DAY_NS;
pub const EXECUTION_TTL_NS: u64 = 7 * DAY_NS;
pub const MAX_PENDING: usize = 16;
pub const MAX_PER_SIGNER: usize = 5;
pub const MAX_ARGS_LEN: usize = 1024;
pub const MAX_METHOD_LEN: usize = 64;
pub const GAS_CALL: u64 = 60 * TGAS;
pub const GAS_PAUSE: u64 = 15 * TGAS;
pub const GAS_CALLBACK: u64 = 10 * TGAS;
const IMMEDIATE: [&str; 3] = ["unpause", "withdraw_fees", "remove_operator"];
const STATE_KEY: &[u8] = b"s";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Call { receiver: AccountId, method: String, args: String },
    SetSigners(Vec<AccountId>),
    SetGuardian(AccountId),
    SetStandby(Vec<AccountId>),
    Reinstate(AccountId),
    ApproveCode([u8; 32]),
    Publish([u8; 32]),
}

impl Action {
    pub fn delay_ns(&self) -> u64 {
        match self {
            Action::Call { method, .. } if IMMEDIATE.contains(&method.as_str()) => 0,
            Action::Call { .. } | Action::ApproveCode(_) | Action::Publish(_) => ACTION_DELAY_NS,
            _ => AUTHORITY_DELAY_NS,
        }
    }

    fn encode(&self, w: &mut BorshWriter) {
        match self {
            Action::Call { receiver, method, args } => {
                w.u8(0).str(receiver.as_str()).str(method).str(args);
            }
            Action::SetSigners(list) => {
                w.u8(1);
                write_accounts(w, list);
            }
            Action::SetGuardian(a) => {
                w.u8(2).str(a.as_str());
            }
            Action::SetStandby(list) => {
                w.u8(3);
                write_accounts(w, list);
            }
            Action::Reinstate(a) => {
                w.u8(4).str(a.as_str());
            }
            Action::ApproveCode(hash) => {
                w.u8(5).raw(hash);
            }
            Action::Publish(hash) => {
                w.u8(6).raw(hash);
            }
        }
    }

    fn decode(r: &mut ByteReader) -> Option<Self> {
        Some(match r.u8()? {
            0 => Action::Call { receiver: AccountId::from_trusted(r.string()?), method: r.string()?, args: r.string()? },
            1 => Action::SetSigners(read_accounts(r)?),
            2 => Action::SetGuardian(AccountId::from_trusted(r.string()?)),
            3 => Action::SetStandby(read_accounts(r)?),
            4 => Action::Reinstate(AccountId::from_trusted(r.string()?)),
            5 => Action::ApproveCode(r.arr32()?),
            6 => Action::Publish(r.arr32()?),
            _ => return None,
        })
    }

    fn write_json(&self, w: &mut Writer) {
        w.raw("{").key("type");
        match self {
            Action::Call { receiver, method, args } => {
                w.str("call").account("receiver", receiver).key("method").str(method).key("args").str(args);
            }
            Action::SetSigners(list) => {
                w.str("set_signers").key("signers");
                accounts_json(w, list);
            }
            Action::SetGuardian(a) => {
                w.str("set_guardian").account("account", a);
            }
            Action::SetStandby(list) => {
                w.str("set_standby").key("signers");
                accounts_json(w, list);
            }
            Action::Reinstate(a) => {
                w.str("reinstate").account("account", a);
            }
            Action::ApproveCode(hash) => {
                w.str("approve_code").key("code_hash").str(&hex_encode(hash));
            }
            Action::Publish(hash) => {
                w.str("publish").key("code_hash").str(&hex_encode(hash));
            }
        }
        w.raw("}");
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    pub proposer: AccountId,
    pub action: Action,
    pub created_at_ns: u64,
    pub approvals: Vec<AccountId>,
    pub cancels: Vec<AccountId>,
    pub ready_at_ns: Option<u64>,
}

impl Proposal {
    fn expires_at_ns(&self) -> u64 {
        match self.ready_at_ns {
            Some(ready) => ready + EXECUTION_TTL_NS,
            None => self.created_at_ns + APPROVAL_TTL_NS,
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        w.str(self.proposer.as_str());
        self.action.encode(&mut w);
        w.u64(self.created_at_ns);
        write_accounts(&mut w, &self.approvals);
        write_accounts(&mut w, &self.cancels);
        write_time(&mut w, self.ready_at_ns);
        w.0
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = ByteReader::new(b);
        let v = Proposal {
            proposer: AccountId::from_trusted(r.string()?),
            action: Action::decode(&mut r)?,
            created_at_ns: r.u64()?,
            approvals: read_accounts(&mut r)?,
            cancels: read_accounts(&mut r)?,
            ready_at_ns: read_time(&mut r)?,
        };
        r.done().then_some(v)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuspendVote {
    pub target: AccountId,
    pub voter: AccountId,
    pub at_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Governance {
    pub signers: Vec<AccountId>,
    pub guardian: AccountId,
    pub standby: Vec<AccountId>,
    pub suspended: Option<AccountId>,
    pub suspend_votes: Vec<SuspendVote>,
    pub standby_at_ns: Option<u64>,
    pub standby_objections: Vec<AccountId>,
    pub pending: Vec<u64>,
    pub next_id: u64,
}

fn write_accounts(w: &mut BorshWriter, list: &[AccountId]) {
    w.u8(list.len() as u8);
    for a in list {
        w.str(a.as_str());
    }
}

fn read_accounts(r: &mut ByteReader) -> Option<Vec<AccountId>> {
    let count = r.u8()? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(AccountId::from_trusted(r.string()?));
    }
    Some(out)
}

fn write_time(w: &mut BorshWriter, t: Option<u64>) {
    match t {
        Some(t) => w.u8(1).u64(t),
        None => w.u8(0),
    };
}

fn read_time(r: &mut ByteReader) -> Option<Option<u64>> {
    match r.u8()? {
        0 => Some(None),
        _ => r.u64().map(Some),
    }
}

fn accounts_json(w: &mut Writer, list: &[AccountId]) {
    w.raw("[");
    for a in list {
        w.item().str(a.as_str());
    }
    w.raw("]");
}

fn time_json(w: &mut Writer, key: &str, t: Option<u64>) {
    match t {
        Some(t) => w.u128(key, t as u128),
        None => w.key(key).null(),
    };
}

fn proposal_key(id: u64) -> [u8; 9] {
    let mut k = [b'p'; 9];
    k[1..].copy_from_slice(&id.to_le_bytes());
    k
}

fn release_key(hash: &[u8; 32]) -> [u8; 33] {
    let mut k = [b'r'; 33];
    k[1..].copy_from_slice(hash);
    k
}

fn read_proposal(id: u64) -> Option<Proposal> {
    rt::read(&proposal_key(id)).map(|b| Proposal::decode(&b).unwrap_or_else(|| rt::panic_str("ERR_STATE")))
}

fn id_event(event: &str, id: u64) {
    emit(event, &object(|w| {
        w.u128("id", id as u128).account("by", &rt::predecessor());
    }));
}

fn distinct(list: &[AccountId]) -> bool {
    list.iter().enumerate().all(|(i, a)| !list[..i].contains(a))
}

fn check_authorities(signers: &[AccountId], guardian: &AccountId, standby: &[AccountId]) {
    let me = rt::current_account();
    let mut all = signers.to_vec();
    all.push(guardian.clone());
    all.extend_from_slice(standby);
    require(signers.len() == SIGNERS && (standby.is_empty() || standby.len() == SIGNERS), "ERR_SIGNER_COUNT");
    require(distinct(&all) && !all.contains(&me), "ERR_DUPLICATE_AUTHORITY");
}

impl Governance {
    pub fn new(signers: Vec<AccountId>, guardian: AccountId, standby: Vec<AccountId>) -> Self {
        check_authorities(&signers, &guardian, &standby);
        Self {
            signers,
            guardian,
            standby,
            suspended: None,
            suspend_votes: Vec::new(),
            standby_at_ns: None,
            standby_objections: Vec::new(),
            pending: Vec::new(),
            next_id: 0,
        }
    }

    fn is_active(&self, account: &AccountId) -> bool {
        self.signers.contains(account) && self.suspended.as_ref() != Some(account)
    }

    fn signer(&self) -> AccountId {
        let who = rt::predecessor();
        require(self.is_active(&who), "ERR_NOT_SIGNER");
        who
    }

    fn assert_guardian(&self) {
        require(rt::predecessor() == self.guardian, "ERR_NOT_GUARDIAN");
    }

    fn assert_not_locked(&self) {
        require(self.standby_at_ns.is_none(), "ERR_LOCKED");
    }

    fn proposal(&self, id: u64) -> Proposal {
        require(self.pending.contains(&id), "ERR_UNKNOWN_PROPOSAL");
        read_proposal(id).unwrap_or_else(|| rt::panic_str("ERR_UNKNOWN_PROPOSAL"))
    }

    fn drop_proposal(&mut self, id: u64) {
        rt::remove(&proposal_key(id));
        self.pending.retain(|p| *p != id);
    }

    fn drop_all(&mut self) {
        for id in core::mem::take(&mut self.pending) {
            rt::remove(&proposal_key(id));
        }
        upgrade::clear();
        self.suspend_votes.clear();
        self.suspended = None;
        self.standby_at_ns = None;
        self.standby_objections.clear();
    }

    fn check_action(&self, action: &Action) {
        match action {
            Action::Call { receiver, method, args } => {
                require(*receiver != rt::current_account(), "ERR_SELF_CALL");
                require(!method.is_empty() && method.len() <= MAX_METHOD_LEN, "ERR_METHOD");
                require(args.len() <= MAX_ARGS_LEN, "ERR_ARGS_TOO_LONG");
            }
            Action::SetSigners(list) => check_authorities(list, &self.guardian, &self.standby),
            Action::SetGuardian(a) => check_authorities(&self.signers, a, &self.standby),
            Action::SetStandby(list) => check_authorities(&self.signers, &self.guardian, list),
            Action::Reinstate(a) => require(self.suspended.as_ref() == Some(a), "ERR_NOT_SUSPENDED"),
            Action::ApproveCode(_) | Action::Publish(_) => {}
        }
    }

    pub fn propose(&mut self, action: Action) -> u64 {
        let proposer = self.signer();
        self.assert_not_locked();
        self.check_action(&action);
        self.prune();
        require(self.pending.len() < MAX_PENDING, "ERR_TOO_MANY_PENDING");
        let mine = self.pending.iter().filter(|id| read_proposal(**id).is_some_and(|p| p.proposer == proposer)).count();
        require(mine < MAX_PER_SIGNER, "ERR_TOO_MANY_PENDING");
        let id = self.next_id;
        self.next_id += 1;
        let p = Proposal {
            approvals: alloc::vec![proposer.clone()],
            proposer,
            action,
            created_at_ns: rt::now(),
            cancels: Vec::new(),
            ready_at_ns: None,
        };
        emit("proposed", &object(|w| {
            w.u128("id", id as u128).account("by", &p.proposer).key("action");
            p.action.write_json(w);
        }));
        rt::write(&proposal_key(id), &p.encode());
        self.pending.push(id);
        id
    }

    fn prune(&mut self) {
        let t = rt::now();
        self.pending.retain(|id| {
            let keep = read_proposal(*id).is_some_and(|p| t < p.expires_at_ns());
            if !keep {
                rt::remove(&proposal_key(*id));
            }
            keep
        });
    }

    pub fn approve(&mut self, id: u64) {
        let who = self.signer();
        self.assert_not_locked();
        let mut p = self.proposal(id);
        let t = rt::now();
        require(t < p.expires_at_ns(), "ERR_EXPIRED");
        require(!p.approvals.contains(&who), "ERR_ALREADY_APPROVED");
        p.approvals.push(who);
        if p.approvals.len() >= THRESHOLD && p.ready_at_ns.is_none() {
            p.ready_at_ns = Some(t + p.action.delay_ns());
        }
        rt::write(&proposal_key(id), &p.encode());
        id_event("approved", id);
    }

    pub fn cancel(&mut self, id: u64) -> bool {
        let who = self.signer();
        let mut p = self.proposal(id);
        require(!p.cancels.contains(&who), "ERR_ALREADY_CANCELLED");
        let alone = p.proposer == who && p.approvals.iter().all(|a| *a == who);
        p.cancels.push(who);
        if alone || p.cancels.len() >= THRESHOLD {
            self.drop_proposal(id);
            id_event("cancelled", id);
            return true;
        }
        rt::write(&proposal_key(id), &p.encode());
        id_event("cancel_requested", id);
        false
    }

    pub fn veto(&mut self, id: u64) {
        self.assert_guardian();
        let p = self.proposal(id);
        let unanimous = self.suspended.is_none() && self.signers.iter().all(|s| p.approvals.contains(s));
        require(!(matches!(p.action, Action::SetGuardian(_)) && unanimous), "ERR_CANNOT_VETO_OWN_REMOVAL");
        self.drop_proposal(id);
        id_event("vetoed", id);
    }

    pub fn execute(&mut self, id: u64) -> Option<Promise> {
        self.signer();
        self.assert_not_locked();
        let p = self.proposal(id);
        let t = rt::now();
        let approved = p.approvals.iter().filter(|a| self.is_active(a)).count() >= THRESHOLD;
        let ready = p.ready_at_ns.filter(|_| approved).unwrap_or_else(|| rt::panic_str("ERR_NOT_APPROVED"));
        require(t >= ready, "ERR_NOT_READY");
        require(t < p.expires_at_ns(), "ERR_EXPIRED");
        self.check_action(&p.action);
        self.drop_proposal(id);
        id_event("executed", id);
        match p.action {
            Action::Call { receiver, method, args } => {
                let mut w = BorshWriter::new();
                w.u64(id);
                return Some(
                    Promise::new(&receiver)
                        .call(&method, args.as_bytes(), 1, GAS_CALL)
                        .then(&rt::current_account())
                        .call("on_executed", &w.0, 0, GAS_CALLBACK),
                );
            }
            Action::SetSigners(list) => {
                self.signers = list;
                self.drop_all();
            }
            Action::SetGuardian(a) => self.guardian = a,
            Action::SetStandby(list) => self.standby = list,
            Action::Reinstate(_) => self.suspended = None,
            Action::ApproveCode(hash) => upgrade::approve(hash),
            Action::Publish(hash) => rt::write(&release_key(&hash), b""),
        }
        None
    }

    pub fn suspend(&mut self, target: AccountId) -> bool {
        let voter = self.signer();
        require(self.suspended.is_none(), "ERR_ALREADY_SUSPENDED");
        require(self.signers.contains(&target), "ERR_NOT_SIGNER");
        require(voter != target, "ERR_SELF_SUSPEND");
        let t = rt::now();
        self.suspend_votes.retain(|v| t < v.at_ns + APPROVAL_TTL_NS && !(v.target == target && v.voter == voter));
        self.suspend_votes.push(SuspendVote { target: target.clone(), voter: voter.clone(), at_ns: t });
        let votes = self.suspend_votes.iter().filter(|v| v.target == target).count();
        emit("suspend_voted", &object(|w| {
            w.account("target", &target).account("by", &voter);
        }));
        if votes < THRESHOLD {
            return false;
        }
        upgrade::clear();
        self.suspend_votes.clear();
        self.suspended = Some(target.clone());
        for id in self.pending.clone() {
            let mut p = self.proposal(id);
            if p.proposer == target {
                self.drop_proposal(id);
                id_event("cancelled", id);
                continue;
            }
            p.approvals.retain(|a| *a != target);
            p.cancels.retain(|a| *a != target);
            if p.approvals.len() < THRESHOLD {
                p.ready_at_ns = None;
                p.created_at_ns = t;
            }
            rt::write(&proposal_key(id), &p.encode());
        }
        emit("suspended", &object(|w| {
            w.account("target", &target);
        }));
        true
    }

    pub fn withdraw_suspension(&mut self, target: AccountId) {
        let voter = self.signer();
        let before = self.suspend_votes.len();
        self.suspend_votes.retain(|v| !(v.target == target && v.voter == voter));
        require(self.suspend_votes.len() < before, "ERR_NO_VOTE");
    }

    pub fn pause(&mut self, target: AccountId) -> Promise {
        let who = rt::predecessor();
        require(self.is_active(&who) || who == self.guardian, "ERR_NOT_AUTHORIZED");
        require(target != rt::current_account(), "ERR_SELF_CALL");
        emit("pause_requested", &object(|w| {
            w.account("target", &target).account("by", &who);
        }));
        Promise::new(&target).call("pause", b"{}", 1, GAS_PAUSE)
    }

    pub fn begin_standby(&mut self) {
        self.assert_guardian();
        require(!self.standby.is_empty(), "ERR_NO_STANDBY");
        require(self.standby_at_ns.is_none(), "ERR_LOCKED");
        let at = rt::now() + AUTHORITY_DELAY_NS;
        self.standby_at_ns = Some(at);
        self.standby_objections.clear();
        emit("standby_started", &object(|w| {
            w.u128("effective_at_ns", at as u128);
        }));
    }

    pub fn cancel_standby(&mut self) -> bool {
        require(self.standby_at_ns.is_some(), "ERR_NO_STANDBY");
        let who = rt::predecessor();
        if who != self.guardian {
            self.signer();
            require(!self.standby_objections.contains(&who), "ERR_ALREADY_APPROVED");
            self.standby_objections.push(who);
            let all = self.suspended.is_none() && self.signers.iter().all(|s| self.standby_objections.contains(s));
            if !all {
                return false;
            }
        }
        self.standby_at_ns = None;
        self.standby_objections.clear();
        emit("standby_cancelled", "{}");
        true
    }

    pub fn complete_standby(&mut self) {
        let at = self.standby_at_ns.unwrap_or_else(|| rt::panic_str("ERR_NO_STANDBY"));
        require(rt::now() >= at, "ERR_NOT_READY");
        self.signers = core::mem::take(&mut self.standby);
        self.drop_all();
        emit("standby_completed", "{}");
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        write_accounts(&mut w, &self.signers);
        w.str(self.guardian.as_str());
        write_accounts(&mut w, &self.standby);
        w.opt_str(self.suspended.as_ref().map(|a| a.as_str()));
        w.u8(self.suspend_votes.len() as u8);
        for v in &self.suspend_votes {
            w.str(v.target.as_str()).str(v.voter.as_str()).u64(v.at_ns);
        }
        write_time(&mut w, self.standby_at_ns);
        write_accounts(&mut w, &self.standby_objections);
        w.u8(self.pending.len() as u8);
        for id in &self.pending {
            w.u64(*id);
        }
        w.u64(self.next_id);
        w.0
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = ByteReader::new(b);
        let signers = read_accounts(&mut r)?;
        let guardian = AccountId::from_trusted(r.string()?);
        let standby = read_accounts(&mut r)?;
        let suspended = match r.u8()? {
            0 => None,
            _ => Some(AccountId::from_trusted(r.string()?)),
        };
        let mut suspend_votes = Vec::new();
        for _ in 0..r.u8()? {
            suspend_votes.push(SuspendVote {
                target: AccountId::from_trusted(r.string()?),
                voter: AccountId::from_trusted(r.string()?),
                at_ns: r.u64()?,
            });
        }
        let standby_at_ns = read_time(&mut r)?;
        let standby_objections = read_accounts(&mut r)?;
        let mut pending = Vec::new();
        for _ in 0..r.u8()? {
            pending.push(r.u64()?);
        }
        let next_id = r.u64()?;
        r.done().then_some(Self {
            signers,
            guardian,
            standby,
            suspended,
            suspend_votes,
            standby_at_ns,
            standby_objections,
            pending,
            next_id,
        })
    }

    pub fn to_json(&self) -> String {
        object(|w| {
            w.key("signers");
            accounts_json(w, &self.signers);
            w.account("guardian", &self.guardian).key("standby");
            accounts_json(w, &self.standby);
            w.key("suspended");
            match &self.suspended {
                Some(a) => w.str(a.as_str()),
                None => w.null(),
            };
            time_json(w, "standby_at_ns", self.standby_at_ns);
            w.key("pending").raw("[");
            for id in &self.pending {
                w.item().quoted(*id as u128);
            }
            w.raw("]");
        })
    }
}

fn proposal_json(p: &Proposal) -> String {
    object(|w| {
        w.account("proposer", &p.proposer).key("action");
        p.action.write_json(w);
        w.key("approvals");
        accounts_json(w, &p.approvals);
        w.key("cancels");
        accounts_json(w, &p.cancels);
        time_json(w, "ready_at_ns", p.ready_at_ns);
        w.u128("expires_at_ns", p.expires_at_ns() as u128);
    })
}

fn read_list(r: &mut Reader) -> R<Vec<AccountId>> {
    let mut list = Vec::new();
    r.array(|r| {
        list.push(r.account()?);
        Ok(())
    })?;
    Ok(list)
}

fn load() -> Governance {
    let bytes = rt::read(STATE_KEY).unwrap_or_else(|| rt::panic_str("The contract is not initialized"));
    Governance::decode(&bytes).unwrap_or_else(|| rt::panic_str("ERR_STATE"))
}

fn mutate<T>(method: &str, f: impl FnOnce(&mut Governance) -> T) -> T {
    rt::assert_no_deposit(method);
    let mut g = load();
    let out = f(&mut g);
    rt::write(STATE_KEY, &g.encode());
    out
}

fn propose(action: Action) {
    let id = mutate("propose", |g| g.propose(action));
    let mut w = Writer::new();
    w.quoted(id as u128);
    rt::ret(w.0.as_bytes());
}

fn id_arg() -> u64 {
    one("id", |r| r.u64_str()).0
}

fn hash_arg(r: &mut Reader) -> R<[u8; 32]> {
    hex_decode(&r.string()?).and_then(|b| b.as_slice().try_into().ok()).ok_or(())
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn new() {
    rt::assert_private("new");
    rt::assert_no_deposit("new");
    require(!rt::has(STATE_KEY), "The contract has already been initialized");
    let (signers, guardian, standby) = args(|r| {
        let (mut signers, mut guardian, mut standby) = (None, None, None);
        r.object(|r, k| match k {
            "signers" => set(&mut signers, read_list(r)),
            "guardian" => set(&mut guardian, r.account()),
            "standby" => set(&mut standby, read_list(r)),
            _ => Ok(false),
        })?;
        Ok((signers.ok_or(())?, guardian.ok_or(())?, standby.ok_or(())?))
    });
    rt::write(STATE_KEY, &Governance::new(signers, guardian, standby).encode());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn propose_call() {
    let action = args(|r| {
        let (mut receiver, mut method, mut call_args) = (None, None, None);
        r.object(|r, k| match k {
            "receiver" => set(&mut receiver, r.account()),
            "method" => set(&mut method, r.string()),
            "args" => set(&mut call_args, r.string()),
            _ => Ok(false),
        })?;
        Ok(Action::Call { receiver: receiver.ok_or(())?, method: method.ok_or(())?, args: call_args.ok_or(())? })
    });
    propose(action);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn propose_signers() {
    propose(Action::SetSigners(one("signers", read_list)));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn propose_guardian() {
    propose(Action::SetGuardian(one("account", |r| r.account())));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn propose_standby() {
    propose(Action::SetStandby(one("signers", read_list)));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn propose_reinstate() {
    propose(Action::Reinstate(one("account", |r| r.account())));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn propose_code() {
    propose(Action::ApproveCode(one("code_hash", hash_arg)));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn propose_release() {
    propose(Action::Publish(one("code_hash", hash_arg)));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn is_release() {
    let mut w = Writer::new();
    w.bool(rt::has(&release_key(&one("code_hash", hash_arg))));
    rt::ret(w.0.as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn approve() {
    let id = id_arg();
    mutate("approve", |g| g.approve(id));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn cancel() {
    let id = id_arg();
    mutate("cancel", |g| g.cancel(id));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn veto() {
    let id = id_arg();
    mutate("veto", |g| g.veto(id));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn execute() {
    let id = id_arg();
    if let Some(p) = mutate("execute", |g| g.execute(id)) {
        p.as_return();
    }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn on_executed() {
    rt::assert_private("on_executed");
    require(rt::results_count() == 1, "ERR_NOT_A_CALLBACK");
    let id = ByteReader::new(&rt::input_bytes()).u64().unwrap_or_else(|| rt::bad_args());
    let ok = rt::result_bounded(0, 1024).is_ok();
    emit(if ok { "call_succeeded" } else { "call_failed" }, &object(|w| {
        w.u128("id", id as u128);
    }));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn suspend() {
    let target = one("account", |r| r.account());
    mutate("suspend", |g| g.suspend(target));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn withdraw_suspension() {
    let target = one("account", |r| r.account());
    mutate("withdraw_suspension", |g| g.withdraw_suspension(target));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn pause() {
    let target = one("target", |r| r.account());
    mutate("pause", |g| g.pause(target)).as_return();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn begin_standby() {
    mutate("begin_standby", |g| g.begin_standby());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn cancel_standby() {
    mutate("cancel_standby", |g| g.cancel_standby());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn complete_standby() {
    mutate("complete_standby", |g| g.complete_standby());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn deploy_code() {
    let g = load();
    g.signer();
    g.assert_not_locked();
    upgrade::deploy().as_return();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn migrate() {
    upgrade::finish();
    load();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_state() {
    rt::ret(load().to_json().as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_proposal() {
    let id = id_arg();
    let out = read_proposal(id).map(|p| proposal_json(&p)).unwrap_or_else(|| String::from("null"));
    rt::ret(out.as_bytes());
}

#[cfg(test)]
mod tests;
