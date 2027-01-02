#![cfg_attr(target_arch = "wasm32", no_std)]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use obiba_common::codec::{b64_encode, hex_decode, hex_encode, BorshWriter, ByteReader};
use obiba_common::entry::{args, object, one};
use obiba_common::json::{set, set_opt, Reader, Writer, R};
use obiba_common::quorum::{assert_independent, read_keys, set_hash, QuorumProof};
use obiba_common::rt::{self, require, Promise};
use obiba_common::webauthn::{read_key, Assertion, PasskeyKey};
use obiba_common::{ed25519_key, emit, signature_bytes, upgrade, AccountId, Base64VecU8, PublicKey, SpendWindow, HOUR_NS, MAX_TOKENS, U64};

const TGAS: u64 = 1_000_000_000_000;
pub const DAY_NS: u64 = 24 * HOUR_NS;
pub const GAS_FT_TRANSFER: u64 = 15 * TGAS;
pub const GAS_FT_TRANSFER_CALL: u64 = 100 * TGAS;
pub const GAS_CALLBACK: u64 = 10 * TGAS;
pub const MAX_MEMBERS: usize = 16;
pub const MAX_LINES: u32 = 1024;
pub const MAX_LINES_PER_CALL: usize = 8;
pub const MAX_RUNS: u32 = 36;
pub const MAX_SINGLE_ORDER_NS: u64 = 7 * DAY_NS;
pub const MAX_SCHEDULE_NS: u64 = 400 * DAY_NS;
pub const MIN_INTERVAL_NS: u64 = DAY_NS;
pub const RUN_WINDOW_NS: u64 = 7 * DAY_NS;
pub const RECOVERY_DELAY_NS: u64 = 12 * HOUR_NS;
pub const REPEAT_RECOVERY_DELAY_NS: u64 = 7 * DAY_NS;
pub const REPEAT_WINDOW_NS: u64 = 30 * DAY_NS;
pub const RECOVERY_APPROVAL_TTL_NS: u64 = 2 * DAY_NS;
pub const RAISE_DELAY_NS: u64 = DAY_NS;
pub const MAX_FREEZE_NS: u64 = 3 * DAY_NS;
pub const FREEZE_COOLDOWN_NS: u64 = 7 * DAY_NS;
pub const APPROVER: u8 = 1;
pub const ADMIN: u8 = 2;
pub const STORAGE_BYTE_COST: u128 = 10_000_000_000_000_000_000;
const STATE_KEY: &[u8] = b"s";

pub type Id = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Direct,
    Intents,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub network_id: String,
    pub rp_id: String,
    pub governance: AccountId,
    pub operator: Option<AccountId>,
    pub guardian: PublicKey,
    pub desks: [u8; 32],
    pub intents: AccountId,
    pub tokens: Vec<AccountId>,
    pub paused: bool,
    pub deposit_cap: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub key: PasskeyKey,
    pub roles: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub old_key: PasskeyKey,
    pub new_key: PasskeyKey,
    pub at_ns: u64,
    pub repeat: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Business {
    pub members: Vec<Member>,
    pub threshold: u8,
    pub policy_version: u32,
    pub nonce: u64,
    pub action_nonce: u64,
    pub recovery: Option<Recovery>,
    pub last_dispute_ns: u64,
    pub daily_limit: u128,
    pub pending_limit: Option<(u128, u64)>,
    pub window: SpendWindow,
    pub frozen_until_ns: u64,
    pub last_freeze_ns: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub order_id: Id,
    pub token: AccountId,
    pub root: [u8; 32],
    pub line_count: u32,
    pub total: u128,
    pub route: Route,
    pub accounts: Vec<AccountId>,
    pub first_at_ns: u64,
    pub min_interval_ns: u64,
    pub max_runs: u32,
    pub end_at_ns: u64,
    pub policy_version: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderState {
    Active,
    Paused,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Run {
    pub number: u32,
    pub remaining: u128,
    pub inflight: u32,
    pub expires_at_ns: u64,
    pub paid: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOrder {
    pub order: Order,
    pub state: OrderState,
    pub runs: u32,
    pub next_at_ns: u64,
    pub run: Option<Run>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub index: u32,
    pub receiver: AccountId,
    pub amount: u128,
    pub path: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payout {
    pub business: Id,
    pub order_id: Id,
    pub run: u32,
    pub index: u32,
    pub amount: u128,
    pub route: Route,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemberAction {
    PauseOrder(Id),
    CancelOrder(Id),
    ResumeOrder(Id),
    SetPolicy(Vec<Member>, u8),
    DisputeRecovery,
    SetLimit(u128),
    Unfreeze,
}

fn route_from(v: u8) -> Option<Route> {
    match v {
        0 => Some(Route::Direct),
        1 => Some(Route::Intents),
        _ => None,
    }
}

fn write_list(w: &mut BorshWriter, list: &[AccountId]) {
    w.u8(list.len() as u8);
    for a in list {
        w.str(a.as_str());
    }
}

fn read_list(r: &mut ByteReader) -> Option<Vec<AccountId>> {
    let mut out = Vec::new();
    for _ in 0..r.u8()? {
        out.push(AccountId::from_trusted(r.string()?));
    }
    Some(out)
}

fn write_members(w: &mut BorshWriter, members: &[Member]) {
    w.u8(members.len() as u8);
    for m in members {
        w.raw(&m.key).u8(m.roles);
    }
}

fn arr<const N: usize>(r: &mut ByteReader) -> Option<[u8; N]> {
    r.take(N)?.try_into().ok()
}

impl Config {
    fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        w.str(&self.network_id).str(&self.rp_id).str(self.governance.as_str());
        w.opt_str(self.operator.as_ref().map(|a| a.as_str()));
        w.bytes(self.guardian.as_bytes()).raw(&self.desks).str(self.intents.as_str());
        write_list(&mut w, &self.tokens);
        w.u8(self.paused as u8).u128(self.deposit_cap);
        w.0
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = ByteReader::new(b);
        let v = Config {
            network_id: r.string()?,
            rp_id: r.string()?,
            governance: AccountId::from_trusted(r.string()?),
            operator: match r.u8()? {
                0 => None,
                _ => Some(AccountId::from_trusted(r.string()?)),
            },
            guardian: PublicKey::from_bytes(r.bytes()?)?,
            desks: arr(&mut r)?,
            intents: AccountId::from_trusted(r.string()?),
            tokens: read_list(&mut r)?,
            paused: r.bool()?,
            deposit_cap: r.u128()?,
        };
        r.done().then_some(v)
    }
}

impl Business {
    fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        write_members(&mut w, &self.members);
        w.u8(self.threshold).u32(self.policy_version).u64(self.nonce).u64(self.action_nonce).u64(self.last_dispute_ns);
        match &self.recovery {
            Some(r) => w.u8(1).raw(&r.old_key).raw(&r.new_key).u64(r.at_ns).u8(r.repeat as u8),
            None => w.u8(0),
        };
        w.var(self.daily_limit);
        match self.pending_limit {
            Some((limit, at)) => w.u8(1).var(limit).u64(at),
            None => w.u8(0),
        };
        w.var(self.window.hour.0 as u128).u8(self.window.entries.len() as u8);
        for (hour, amount) in &self.window.entries {
            w.var(*hour as u128).var(*amount);
        }
        w.var(self.frozen_until_ns as u128).var(self.last_freeze_ns as u128);
        w.0
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = ByteReader::new(b);
        let mut members = Vec::new();
        for _ in 0..r.u8()? {
            members.push(Member { key: arr(&mut r)?, roles: r.u8()? });
        }
        let v = Business {
            members,
            threshold: r.u8()?,
            policy_version: r.u32()?,
            nonce: r.u64()?,
            action_nonce: r.u64()?,
            last_dispute_ns: r.u64()?,
            recovery: match r.u8()? {
                0 => None,
                _ => Some(Recovery { old_key: arr(&mut r)?, new_key: arr(&mut r)?, at_ns: r.u64()?, repeat: r.bool()? }),
            },
            daily_limit: r.var()?,
            pending_limit: match r.u8()? {
                0 => None,
                _ => Some((r.var()?, r.u64()?)),
            },
            window: {
                let hour = U64(r.var64()?);
                let mut entries = Vec::new();
                for _ in 0..r.u8()? {
                    entries.push((r.var64()?, r.var()?));
                }
                SpendWindow { entries, hour }
            },
            frozen_until_ns: r.var64()?,
            last_freeze_ns: r.var64()?,
        };
        r.done().then_some(v)
    }

    fn assert_not_frozen(&self) {
        require(rt::now() >= self.frozen_until_ns, "ERR_FROZEN");
    }

    fn apply_pending_limit(&mut self) {
        if let Some((limit, _)) = self.pending_limit.take_if(|(_, at)| rt::now() >= *at) {
            self.daily_limit = limit;
        }
    }

    fn roles_of(&self, key: &PasskeyKey) -> u8 {
        self.members.iter().find(|m| m.key == *key).map_or(0, |m| m.roles)
    }
}

impl Order {
    fn encode(&self, w: &mut BorshWriter) {
        w.raw(&self.order_id).str(self.token.as_str()).raw(&self.root).u32(self.line_count).u128(self.total);
        w.u8(self.route as u8);
        write_list(w, &self.accounts);
        w.u64(self.first_at_ns).u64(self.min_interval_ns).u32(self.max_runs).u64(self.end_at_ns).u32(self.policy_version);
    }

    fn decode(r: &mut ByteReader) -> Option<Self> {
        Some(Order {
            order_id: arr(r)?,
            token: AccountId::from_trusted(r.string()?),
            root: r.arr32()?,
            line_count: r.u32()?,
            total: r.u128()?,
            route: route_from(r.u8()?)?,
            accounts: read_list(r)?,
            first_at_ns: r.u64()?,
            min_interval_ns: r.u64()?,
            max_runs: r.u32()?,
            end_at_ns: r.u64()?,
            policy_version: r.u32()?,
        })
    }

    pub fn read(r: &mut Reader) -> R<Self> {
        let (mut id, mut token, mut root, mut lines, mut total, mut route) = (None, None, None, None, None, None);
        let (mut accounts, mut first, mut interval, mut runs, mut end, mut version) = (None, None, None, None, None, None);
        r.object(|r, k| match k {
            "order_id" => set(&mut id, read_hex(r)),
            "token" => set(&mut token, r.account()),
            "root" => set(&mut root, read_hex(r)),
            "line_count" => set(&mut lines, read_u32(r)),
            "total" => set(&mut total, r.u128_str()),
            "route" => set(&mut route, r.string()),
            "accounts" => set(&mut accounts, read_accounts(r)),
            "first_at_ns" => set(&mut first, r.u64_str()),
            "min_interval_ns" => set(&mut interval, r.u64_str()),
            "max_runs" => set(&mut runs, read_u32(r)),
            "end_at_ns" => set(&mut end, r.u64_str()),
            "policy_version" => set(&mut version, read_u32(r)),
            _ => Ok(false),
        })?;
        Ok(Order {
            order_id: id.ok_or(())?,
            token: token.ok_or(())?,
            root: root.ok_or(())?,
            line_count: lines.ok_or(())?,
            total: total.ok_or(())?.0,
            route: match route.ok_or(())?.as_str() {
                "direct" => Route::Direct,
                "intents" => Route::Intents,
                _ => return Err(()),
            },
            accounts: accounts.ok_or(())?,
            first_at_ns: first.ok_or(())?.0,
            min_interval_ns: interval.ok_or(())?.0,
            max_runs: runs.ok_or(())?,
            end_at_ns: end.ok_or(())?.0,
            policy_version: version.ok_or(())?,
        })
    }
}

impl StoredOrder {
    fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        self.order.encode(&mut w);
        w.u8(self.state as u8).u32(self.runs).u64(self.next_at_ns);
        match &self.run {
            Some(r) => w.u8(1).u32(r.number).u128(r.remaining).u32(r.inflight).u64(r.expires_at_ns).bytes(&r.paid),
            None => w.u8(0),
        };
        w.0
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = ByteReader::new(b);
        let v = StoredOrder {
            order: Order::decode(&mut r)?,
            state: match r.u8()? {
                0 => OrderState::Active,
                1 => OrderState::Paused,
                2 => OrderState::Cancelled,
                _ => return None,
            },
            runs: r.u32()?,
            next_at_ns: r.u64()?,
            run: match r.u8()? {
                0 => None,
                _ => Some(Run {
                    number: r.u32()?,
                    remaining: r.u128()?,
                    inflight: r.u32()?,
                    expires_at_ns: r.u64()?,
                    paid: r.bytes()?.to_vec(),
                }),
            },
        };
        r.done().then_some(v)
    }
}

impl Payout {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        w.raw(&self.business).raw(&self.order_id).u32(self.run).u32(self.index).u128(self.amount).u8(self.route as u8);
        w.0
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = ByteReader::new(b);
        let v = Payout {
            business: arr(&mut r)?,
            order_id: arr(&mut r)?,
            run: r.u32()?,
            index: r.u32()?,
            amount: r.u128()?,
            route: route_from(r.u8()?)?,
        };
        r.done().then_some(v)
    }
}

impl MemberAction {
    fn encode(&self, w: &mut BorshWriter) {
        match self {
            MemberAction::PauseOrder(id) => w.u8(0).raw(id),
            MemberAction::CancelOrder(id) => w.u8(1).raw(id),
            MemberAction::ResumeOrder(id) => w.u8(2).raw(id),
            MemberAction::SetPolicy(members, threshold) => {
                write_members(w.u8(3), members);
                w.u8(*threshold)
            }
            MemberAction::DisputeRecovery => w.u8(4),
            MemberAction::SetLimit(daily) => w.u8(5).u128(*daily),
            MemberAction::Unfreeze => w.u8(6),
        };
    }
}

fn read_hex<const N: usize>(r: &mut Reader) -> R<[u8; N]> {
    hex_decode(&r.string()?).and_then(|b| b.as_slice().try_into().ok()).ok_or(())
}

fn read_u32(r: &mut Reader) -> R<u32> {
    r.uint(u32::MAX as u128).map(|v| v as u32)
}

fn read_vec<T>(r: &mut Reader, max: usize, item: impl Fn(&mut Reader) -> R<T>) -> R<Vec<T>> {
    let mut out = Vec::new();
    r.array(|r| {
        if out.len() >= max {
            return Err(());
        }
        out.push(item(r)?);
        Ok(())
    })?;
    Ok(out)
}

fn read_accounts(r: &mut Reader) -> R<Vec<AccountId>> {
    read_vec(r, MAX_RUNS as usize, |r| r.account())
}

fn read_member(r: &mut Reader) -> R<Member> {
    let (mut key, mut roles) = (None, None);
    r.object(|r, k| match k {
        "key" => set(&mut key, read_key(r)),
        "roles" => set(&mut roles, r.uint(3).map(|v| v as u8)),
        _ => Ok(false),
    })?;
    Ok(Member { key: key.ok_or(())?, roles: roles.ok_or(())? })
}

fn read_line(r: &mut Reader) -> R<Line> {
    let (mut index, mut receiver, mut amount, mut path) = (None, None, None, None);
    r.object(|r, k| match k {
        "index" => set(&mut index, read_u32(r)),
        "receiver" => set(&mut receiver, r.account()),
        "amount" => set(&mut amount, r.u128_str()),
        "path" => set(&mut path, read_vec(r, 10, read_hex)),
        _ => Ok(false),
    })?;
    Ok(Line { index: index.ok_or(())?, receiver: receiver.ok_or(())?, amount: amount.ok_or(())?.0, path: path.ok_or(())? })
}

fn key(prefix: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = alloc::vec![prefix];
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

fn balance_key(business: &Id, token: &AccountId) -> Vec<u8> {
    key(b'l', &[business, token.as_str().as_bytes()])
}

fn total_key(token: &AccountId) -> Vec<u8> {
    key(b't', &[token.as_str().as_bytes()])
}

fn order_key(business: &Id, order: &Id) -> Vec<u8> {
    key(b'o', &[business, order])
}

fn read_amount(k: &[u8]) -> u128 {
    match rt::read(k) {
        None => 0,
        Some(v) => u128::from_le_bytes(v.as_slice().try_into().unwrap_or_else(|_| rt::panic_str("ERR_STATE"))),
    }
}

fn add_amount(k: &[u8], amount: u128) {
    let next = read_amount(k).checked_add(amount).unwrap_or_else(|| rt::panic_str("ERR_OVERFLOW"));
    rt::write(k, &next.to_le_bytes());
}

fn sub_amount(k: &[u8], amount: u128, error: &str) {
    let next = read_amount(k).checked_sub(amount).unwrap_or_else(|| rt::panic_str(error));
    rt::write(k, &next.to_le_bytes());
}

fn load_business(id: &Id) -> Business {
    let bytes = rt::read(&key(b'b', &[id])).unwrap_or_else(|| rt::panic_str("ERR_UNKNOWN_BUSINESS"));
    Business::decode(&bytes).unwrap_or_else(|| rt::panic_str("ERR_STATE"))
}

fn save_business(id: &Id, b: &Business) {
    rt::write(&key(b'b', &[id]), &b.encode());
}

fn load_order(business: &Id, id: &Id) -> StoredOrder {
    let bytes = rt::read(&order_key(business, id)).unwrap_or_else(|| rt::panic_str("ERR_UNKNOWN_ORDER"));
    StoredOrder::decode(&bytes).unwrap_or_else(|| rt::panic_str("ERR_STATE"))
}

fn save_order(business: &Id, o: &StoredOrder) {
    rt::write(&order_key(business, &o.order.order_id), &o.encode());
}

fn check_policy(members: &[Member], threshold: u8) {
    require(!members.is_empty() && members.len() <= MAX_MEMBERS, "ERR_MEMBER_COUNT");
    require(members.iter().all(|m| m.roles != 0 && m.roles <= APPROVER | ADMIN), "ERR_ROLES");
    require(members.iter().enumerate().all(|(i, m)| members[..i].iter().all(|o| o.key != m.key)), "ERR_DUPLICATE_MEMBER");
    let approvers = members.iter().filter(|m| m.roles & APPROVER != 0).count();
    require((threshold == 1 || threshold == 2) && approvers >= threshold as usize, "ERR_THRESHOLD");
    require(members.iter().any(|m| m.roles & ADMIN != 0), "ERR_NO_ADMIN");
}

fn order_event(event: &str, business: &Id, order: &Id, run: u32) {
    emit(event, &object(|w| {
        w.key("business").str(&hex_encode(business)).key("order_id").str(&hex_encode(order)).key("run").uint(run as u128);
    }));
}

pub fn leaf(index: u32, receiver: &AccountId, amount: u128) -> [u8; 32] {
    let mut w = BorshWriter::new();
    w.u8(0).u32(index).str(receiver.as_str()).u128(amount);
    rt::sha256_array(&w.0)
}

pub fn merkle_root(leaf: [u8; 32], index: u32, path: &[[u8; 32]]) -> Option<[u8; 32]> {
    if path.len() > 10 || index >> path.len() != 0 {
        return None;
    }
    let mut node = leaf;
    for (level, sibling) in path.iter().enumerate() {
        let mut b = alloc::vec![1u8];
        let (left, right) = if index >> level & 1 == 0 { (&node, sibling) } else { (sibling, &node) };
        b.extend_from_slice(left);
        b.extend_from_slice(right);
        node = rt::sha256_array(&b);
    }
    Some(node)
}

impl Config {
    fn assert_live(&self) {
        require(!self.paused, "ERR_PAUSED");
    }

    fn assert_governance(&self) {
        rt::assert_one_yocto();
        require(rt::predecessor() == self.governance, "ERR_NOT_GOVERNANCE");
    }

    fn preimage(&self, tag: &str, business: &Id) -> BorshWriter {
        let mut w = BorshWriter::new();
        w.str(tag).str(&self.network_id).str(rt::current_account().as_str()).raw(business);
        w
    }

    pub fn business_id(&self, founder: &PasskeyKey, salt: &[u8; 16]) -> Id {
        let mut w = self.preimage("obiba-business/v1", salt);
        w.raw(founder);
        let mut id = [0u8; 16];
        id.copy_from_slice(&rt::sha256_array(&w.0)[..16]);
        id
    }

    pub fn order_digest(&self, business: &Id, order: &Order) -> [u8; 32] {
        let mut w = self.preimage("obiba-order/v1", business);
        order.encode(&mut w);
        rt::sha256_array(&w.0)
    }

    pub fn action_digest(&self, business: &Id, nonce: u64, action: &MemberAction) -> [u8; 32] {
        let mut w = self.preimage("obiba-member/v1", business);
        w.u64(nonce);
        action.encode(&mut w);
        rt::sha256_array(&w.0)
    }

    pub fn recovery_digest(&self, business: &Id, nonce: u64, old: &PasskeyKey, new: &PasskeyKey, expires_at_ns: Option<u64>) -> [u8; 32] {
        let mut w = self.preimage("obiba-recovery/v2", business);
        w.u64(nonce).raw(old).raw(new).u64(expires_at_ns.unwrap_or(0));
        rt::sha256_array(&w.0)
    }

    pub fn freeze_digest(&self, business: &Id, until_ns: u64) -> [u8; 32] {
        let mut w = self.preimage("obiba-freeze/v1", business);
        w.u64(until_ns);
        rt::sha256_array(&w.0)
    }

    fn signers(&self, b: &Business, digest: &[u8; 32], approvals: &[Assertion], roles: u8) -> usize {
        for (i, a) in approvals.iter().enumerate() {
            require(approvals[..i].iter().all(|o| o.key != a.key), "ERR_DUPLICATE_APPROVAL");
            require(b.roles_of(&a.key) & roles != 0, "ERR_NOT_ALLOWED");
            require(a.verify(&self.rp_id, digest), "ERR_BAD_PASSKEY_SIGNATURE");
        }
        approvals.len()
    }

    pub fn register(&self, founder: PasskeyKey, salt: [u8; 16]) -> Id {
        self.assert_live();
        require(self.operator.as_ref() == Some(&rt::predecessor()), "ERR_NOT_OPERATOR");
        let id = self.business_id(&founder, &salt);
        require(!rt::has(&key(b'b', &[&id])), "ERR_BUSINESS_EXISTS");
        save_business(&id, &Business {
            members: alloc::vec![Member { key: founder, roles: APPROVER | ADMIN }],
            threshold: 1,
            policy_version: 1,
            nonce: 0,
            action_nonce: 0,
            recovery: None,
            last_dispute_ns: 0,
            daily_limit: 0,
            pending_limit: None,
            window: SpendWindow::default(),
            frozen_until_ns: 0,
            last_freeze_ns: 0,
        });
        emit("business_registered", &object(|w| {
            w.key("business").str(&hex_encode(&id));
        }));
        id
    }

    pub fn on_deposit(&self, token: &AccountId, amount: u128, msg: &str) -> u128 {
        let business: Option<Id> = msg.strip_prefix("business:").and_then(hex_decode).and_then(|b| b.as_slice().try_into().ok());
        let Some(id) = business.filter(|id| !self.paused && self.tokens.contains(token) && rt::has(&key(b'b', &[id]))) else {
            return amount;
        };
        if read_amount(&total_key(token)).checked_add(amount).is_none_or(|held| held > self.deposit_cap) {
            return amount;
        }
        add_amount(&balance_key(&id, token), amount);
        add_amount(&total_key(token), amount);
        emit("deposited", &object(|w| {
            w.key("business").str(&hex_encode(&id)).account("token", token).u128("amount", amount);
        }));
        0
    }

    pub fn approve_order(&self, business: Id, order: Order, approvals: Vec<Assertion>, guardian: Option<Base64VecU8>) {
        self.assert_live();
        let stored = rt::stored_bytes();
        let t = rt::now();
        let mut b = load_business(&business);
        b.assert_not_frozen();
        require(b.recovery.is_none(), "ERR_RECOVERY_ACTIVE");
        require(order.policy_version == b.policy_version, "ERR_STALE_POLICY");
        require(self.tokens.contains(&order.token), "ERR_TOKEN_NOT_ACCEPTED");
        require(order.total > 0 && order.line_count > 0 && order.line_count <= MAX_LINES, "ERR_ORDER");
        require(order.max_runs > 0 && order.max_runs <= MAX_RUNS, "ERR_RUN_COUNT");
        require(order.end_at_ns > t && order.first_at_ns < order.end_at_ns, "ERR_EXPIRED");
        let longest = if order.max_runs == 1 { MAX_SINGLE_ORDER_NS } else { MAX_SCHEDULE_NS };
        require(order.end_at_ns - t <= longest, "ERR_ORDER_TOO_LONG");
        require(order.max_runs == 1 || order.min_interval_ns >= MIN_INTERVAL_NS, "ERR_INTERVAL");
        match order.route {
            Route::Direct => require(order.accounts.is_empty(), "ERR_ACCOUNTS"),
            Route::Intents => {
                require(order.accounts.len() == order.max_runs as usize, "ERR_ACCOUNTS");
                for a in &order.accounts {
                    let used = key(b'i', &[a.as_str().as_bytes()]);
                    require(a.len() == 64 && hex_decode(a.as_str()).is_some(), "ERR_ACCOUNTS");
                    require(!rt::has(&used), "ERR_ACCOUNT_REUSED");
                    rt::write(&used, b"");
                }
            }
        }
        require(!rt::has(&order_key(&business, &order.order_id)), "ERR_ORDER_EXISTS");
        let digest = self.order_digest(&business, &order);
        let count = self.signers(&b, &digest, &approvals, APPROVER);
        require(count >= b.threshold as usize, "ERR_NOT_ENOUGH_APPROVALS");
        let cosigned = self.cosigned(&digest, &guardian);
        let amount = order.total.checked_mul(order.max_runs as u128).unwrap_or_else(|| rt::panic_str("ERR_ORDER"));
        b.apply_pending_limit();
        b.window.roll(SpendWindow::hour_of(t));
        let within = b.window.spent().checked_add(amount).is_some_and(|spent| spent <= b.daily_limit);
        require(within || cosigned, "ERR_GUARDIAN_REQUIRED");
        b.window.add(amount);
        save_business(&business, &b);
        order_event("order_approved", &business, &order.order_id, 0);
        save_order(&business, &StoredOrder { next_at_ns: order.first_at_ns, order, state: OrderState::Active, runs: 0, run: None });
        let sponsored = self.operator.as_ref() == Some(&rt::predecessor());
        let cost = if sponsored { 0 } else { rt::stored_bytes().saturating_sub(stored) as u128 * STORAGE_BYTE_COST };
        require(rt::deposit() >= cost, "ERR_STORAGE_DEPOSIT");
    }

    pub fn open_run(&self, business: Id, order_id: Id) {
        self.assert_live();
        let t = rt::now();
        let mut o = load_order(&business, &order_id);
        require(o.state == OrderState::Active, "ERR_ORDER_NOT_ACTIVE");
        let b = load_business(&business);
        b.assert_not_frozen();
        require(o.order.policy_version == b.policy_version, "ERR_STALE_POLICY");
        require(o.run.is_none(), "ERR_RUN_OPEN");
        require(o.runs < o.order.max_runs, "ERR_NO_RUNS_LEFT");
        require(t >= o.next_at_ns, "ERR_NOT_DUE");
        require(t < o.order.end_at_ns, "ERR_EXPIRED");
        sub_amount(&balance_key(&business, &o.order.token), o.order.total, "ERR_INSUFFICIENT_BALANCE");
        o.run = Some(Run {
            number: o.runs,
            remaining: o.order.total,
            inflight: 0,
            expires_at_ns: t + RUN_WINDOW_NS,
            paid: alloc::vec![0; o.order.line_count.div_ceil(8) as usize],
        });
        order_event("run_opened", &business, &order_id, o.runs);
        o.runs += 1;
        o.next_at_ns = t + o.order.min_interval_ns;
        save_order(&business, &o);
    }

    fn payable(&self, business: &Id, order_id: &Id, route: Route) -> StoredOrder {
        self.assert_live();
        let o = load_order(business, order_id);
        require(o.state == OrderState::Active, "ERR_ORDER_NOT_ACTIVE");
        let b = load_business(business);
        b.assert_not_frozen();
        require(o.order.policy_version == b.policy_version, "ERR_STALE_POLICY");
        require(o.order.route == route, "ERR_ROUTE");
        let run = o.run.as_ref().unwrap_or_else(|| rt::panic_str("ERR_NO_RUN"));
        require(rt::now() < run.expires_at_ns, "ERR_EXPIRED");
        o
    }

    pub fn pay_lines(&self, business: Id, order_id: Id, lines: Vec<Line>) {
        require(!lines.is_empty() && lines.len() <= MAX_LINES_PER_CALL, "ERR_LINE_COUNT");
        let mut o = self.payable(&business, &order_id, Route::Direct);
        let token = o.order.token.clone();
        let run = o.run.as_mut().unwrap_or_else(|| rt::panic_str("ERR_NO_RUN"));
        for line in lines {
            require(line.index < o.order.line_count, "ERR_LINE_NOT_APPROVED");
            let root = merkle_root(leaf(line.index, &line.receiver, line.amount), line.index, &line.path);
            require(root == Some(o.order.root), "ERR_LINE_NOT_APPROVED");
            require(line.receiver != rt::current_account() && line.amount > 0, "ERR_LINE");
            let (byte, bit) = (line.index as usize / 8, 1u8 << (line.index % 8));
            require(run.paid[byte] & bit == 0, "ERR_LINE_ALREADY_PAID");
            run.paid[byte] |= bit;
            run.remaining = run.remaining.checked_sub(line.amount).unwrap_or_else(|| rt::panic_str("ERR_ABOVE_TOTAL"));
            run.inflight += 1;
            let payout = Payout { business, order_id, run: run.number, index: line.index, amount: line.amount, route: Route::Direct };
            let mut a = Writer::new();
            a.raw("{").account("receiver_id", &line.receiver).u128("amount", line.amount).raw("}");
            Promise::new(&token)
                .call("ft_transfer", a.0.as_bytes(), 1, GAS_FT_TRANSFER)
                .then(&rt::current_account())
                .call("on_payout", &payout.encode(), 0, GAS_CALLBACK)
                .detach();
        }
        save_order(&business, &o);
    }

    pub fn fund_run(&self, business: Id, order_id: Id) -> Promise {
        let mut o = self.payable(&business, &order_id, Route::Intents);
        let token = o.order.token.clone();
        let run = o.run.as_mut().unwrap_or_else(|| rt::panic_str("ERR_NO_RUN"));
        require(run.inflight == 0 && run.remaining == o.order.total, "ERR_LINE_ALREADY_PAID");
        let amount = core::mem::take(&mut run.remaining);
        run.inflight = 1;
        let payout = Payout { business, order_id, run: run.number, index: 0, amount, route: Route::Intents };
        let mut a = Writer::new();
        a.raw("{").account("receiver_id", &self.intents).u128("amount", amount);
        a.key("msg").str(o.order.accounts[run.number as usize].as_str()).raw("}");
        save_order(&business, &o);
        Promise::new(&token)
            .call("ft_transfer_call", a.0.as_bytes(), 1, GAS_FT_TRANSFER_CALL)
            .then(&rt::current_account())
            .call("on_payout", &payout.encode(), 0, GAS_CALLBACK)
    }

    pub fn on_payout(&self, p: Payout) {
        require(rt::results_count() == 1, "ERR_NOT_A_CALLBACK");
        let used = match (rt::result_bounded(0, 64), p.route) {
            (Err(_), _) => 0,
            (Ok(_), Route::Direct) => p.amount,
            (Ok(b), Route::Intents) => {
                let mut r = Reader::new(&b);
                r.u128_str().map_or(p.amount, |v| v.0.min(p.amount))
            }
        };
        let mut o = load_order(&p.business, &p.order_id);
        let token = o.order.token.clone();
        let run = o.run.as_mut().filter(|r| r.number == p.run && r.inflight > 0).unwrap_or_else(|| rt::panic_str("ERR_STATE"));
        run.inflight -= 1;
        if used > 0 {
            sub_amount(&total_key(&token), used, "ERR_STATE");
        }
        run.remaining += p.amount - used;
        if used == 0 && p.route == Route::Direct {
            run.paid[p.index as usize / 8] &= !(1 << (p.index % 8));
        }
        save_order(&p.business, &o);
        emit(if used == 0 { "payout_failed" } else { "payout_done" }, &object(|w| {
            w.key("business").str(&hex_encode(&p.business)).key("order_id").str(&hex_encode(&p.order_id));
            w.key("run").uint(p.run as u128).key("index").uint(p.index as u128).u128("used", used);
        }));
    }

    pub fn close_run(&self, business: Id, order_id: Id) {
        let mut o = load_order(&business, &order_id);
        let run = o.run.take().unwrap_or_else(|| rt::panic_str("ERR_NO_RUN"));
        require(run.inflight == 0, "ERR_PAYOUTS_IN_PROGRESS");
        let all_paid = match o.order.route {
            Route::Direct => run.paid.iter().map(|b| b.count_ones()).sum::<u32>() == o.order.line_count,
            Route::Intents => run.remaining < o.order.total,
        };
        let ended = all_paid
            || rt::now() >= run.expires_at_ns
            || o.state == OrderState::Cancelled
            || o.order.policy_version != load_business(&business).policy_version;
        require(ended, "ERR_RUN_NOT_FINISHED");
        if run.remaining > 0 {
            add_amount(&balance_key(&business, &o.order.token), run.remaining);
        }
        order_event("run_closed", &business, &order_id, run.number);
        save_order(&business, &o);
    }

    pub fn remove_order(&self, business: Id, order_id: Id) {
        let o = load_order(&business, &order_id);
        require(o.run.is_none(), "ERR_RUN_OPEN");
        require(rt::now() >= o.order.end_at_ns, "ERR_ORDER_NOT_ENDED");
        rt::remove(&order_key(&business, &order_id));
    }

    pub fn member_action(&self, business: Id, action: MemberAction, approvals: Vec<Assertion>, guardian: Option<Base64VecU8>) {
        let mut b = load_business(&business);
        let digest = self.action_digest(&business, b.action_nonce, &action);
        let count = self.signers(&b, &digest, &approvals, APPROVER | ADMIN);
        require(count > 0, "ERR_NOT_ENOUGH_APPROVALS");
        let cosigned = self.cosigned(&digest, &guardian);
        b.action_nonce += 1;
        let full = count >= b.threshold as usize;
        match action {
            MemberAction::PauseOrder(id) => self.set_order_state(&business, &id, OrderState::Active, OrderState::Paused),
            MemberAction::CancelOrder(id) => {
                let from = load_order(&business, &id).state;
                require(from != OrderState::Cancelled, "ERR_ORDER_NOT_ACTIVE");
                self.set_order_state(&business, &id, from, OrderState::Cancelled);
            }
            MemberAction::ResumeOrder(id) => {
                self.assert_live();
                require(full && approvals.iter().all(|a| b.roles_of(&a.key) & APPROVER != 0), "ERR_NOT_ENOUGH_APPROVALS");
                self.set_order_state(&business, &id, OrderState::Paused, OrderState::Active);
            }
            MemberAction::SetPolicy(members, threshold) => {
                self.assert_live();
                require(full && approvals.iter().any(|a| b.roles_of(&a.key) & ADMIN != 0), "ERR_NOT_ENOUGH_APPROVALS");
                require(cosigned, "ERR_GUARDIAN_REQUIRED");
                b.assert_not_frozen();
                require(b.recovery.is_none(), "ERR_RECOVERY_ACTIVE");
                check_policy(&members, threshold);
                b.members = members;
                b.threshold = threshold;
                b.policy_version += 1;
                emit("policy_changed", &object(|w| {
                    w.key("business").str(&hex_encode(&business)).key("version").uint(b.policy_version as u128);
                }));
            }
            MemberAction::SetLimit(daily) => {
                b.apply_pending_limit();
                if daily <= b.daily_limit {
                    b.daily_limit = daily;
                    b.pending_limit = None;
                } else {
                    self.assert_live();
                    require(full && approvals.iter().any(|a| b.roles_of(&a.key) & ADMIN != 0), "ERR_NOT_ENOUGH_APPROVALS");
                    require(cosigned, "ERR_GUARDIAN_REQUIRED");
                    b.assert_not_frozen();
                    require(b.recovery.is_none(), "ERR_RECOVERY_ACTIVE");
                    b.pending_limit = Some((daily, rt::now() + RAISE_DELAY_NS));
                }
                emit("limit_changed", &object(|w| {
                    w.key("business").str(&hex_encode(&business)).u128("daily_limit", daily).key("scheduled").bool(b.pending_limit.is_some());
                }));
            }
            MemberAction::Unfreeze => {
                require(cosigned, "ERR_GUARDIAN_REQUIRED");
                b.frozen_until_ns = 0;
                emit("business_unfrozen", &object(|w| {
                    w.key("business").str(&hex_encode(&business));
                }));
            }
            MemberAction::DisputeRecovery => {
                let r = b.recovery.take().unwrap_or_else(|| rt::panic_str("ERR_NO_RECOVERY"));
                require(!r.repeat || approvals.iter().any(|a| a.key != r.old_key), "ERR_DISPUTE_NEEDS_SECOND_PARTY");
                b.last_dispute_ns = rt::now();
                emit("recovery_disputed", &object(|w| {
                    w.key("business").str(&hex_encode(&business));
                }));
            }
        }
        save_business(&business, &b);
    }

    fn set_order_state(&self, business: &Id, id: &Id, from: OrderState, to: OrderState) {
        let mut o = load_order(business, id);
        require(o.state == from, "ERR_ORDER_NOT_ACTIVE");
        o.state = to;
        save_order(business, &o);
        let event = match to {
            OrderState::Active => "order_resumed",
            OrderState::Paused => "order_paused",
            OrderState::Cancelled => "order_cancelled",
        };
        order_event(event, business, id, o.runs);
    }

    fn check_key(&self, key: &PublicKey, digest: &[u8; 32], sig: &Base64VecU8, error: &str) {
        let ok = match (signature_bytes(sig), ed25519_key(key)) {
            (Some(s), Some(k)) => rt::verify_ed25519(&s, digest, &k),
            _ => false,
        };
        require(ok, error);
    }

    fn cosigned(&self, digest: &[u8; 32], sig: &Option<Base64VecU8>) -> bool {
        if let Some(s) = sig {
            self.check_key(&self.guardian, digest, s, "ERR_BAD_GUARDIAN_SIGNATURE");
        }
        sig.is_some()
    }

    pub fn freeze_business(&self, business: Id, until_ns: u64, guardian: Base64VecU8) {
        let t = rt::now();
        let mut b = load_business(&business);
        require(until_ns > t && until_ns <= t + MAX_FREEZE_NS, "ERR_FREEZE_WINDOW");
        require(b.last_freeze_ns == 0 || t >= b.last_freeze_ns + FREEZE_COOLDOWN_NS, "ERR_FREEZE_COOLDOWN");
        self.cosigned(&self.freeze_digest(&business, until_ns), &Some(guardian));
        b.frozen_until_ns = until_ns;
        b.last_freeze_ns = t;
        b.pending_limit = None;
        save_business(&business, &b);
        emit("business_frozen", &object(|w| {
            w.key("business").str(&hex_encode(&business)).u128("until_ns", until_ns as u128);
        }));
    }

    fn check_desks(&self, digest: &[u8; 32], proof: &QuorumProof) {
        proof.check(&self.desks, digest, &[guardian_bytes(&self.guardian)]);
    }

    pub fn begin_recovery(&self, business: Id, old_key: PasskeyKey, new_key: PasskeyKey, expires_at_ns: u64, guardian_sig: Base64VecU8, desks: QuorumProof) {
        self.assert_live();
        let mut b = load_business(&business);
        require(b.recovery.is_none(), "ERR_RECOVERY_ACTIVE");
        require(b.roles_of(&old_key) != 0 && b.roles_of(&new_key) == 0, "ERR_MEMBER");
        let t = rt::now();
        require(expires_at_ns > t && expires_at_ns <= t + RECOVERY_APPROVAL_TTL_NS, "ERR_EXPIRED");
        let digest = self.recovery_digest(&business, b.nonce, &old_key, &new_key, Some(expires_at_ns));
        self.check_key(&self.guardian, &digest, &guardian_sig, "ERR_BAD_GUARDIAN_SIGNATURE");
        self.check_desks(&digest, &desks);
        b.nonce += 1;
        let repeat = b.last_dispute_ns != 0 && t < b.last_dispute_ns + REPEAT_WINDOW_NS;
        let at_ns = t + if repeat { REPEAT_RECOVERY_DELAY_NS } else { RECOVERY_DELAY_NS };
        b.recovery = Some(Recovery { old_key, new_key, at_ns, repeat });
        save_business(&business, &b);
        emit("recovery_started", &object(|w| {
            w.key("business").str(&hex_encode(&business)).u128("effective_at_ns", at_ns as u128);
        }));
    }

    pub fn desks_cancel(&self, business: Id, desks: QuorumProof) {
        let mut b = load_business(&business);
        let r = b.recovery.take().unwrap_or_else(|| rt::panic_str("ERR_NO_RECOVERY"));
        let digest = self.recovery_digest(&business, b.nonce, &r.old_key, &r.new_key, None);
        self.check_desks(&digest, &desks);
        b.nonce += 1;
        save_business(&business, &b);
        emit("recovery_cancelled", &object(|w| {
            w.key("business").str(&hex_encode(&business));
        }));
    }

    pub fn complete_recovery(&self, business: Id) {
        self.assert_live();
        let mut b = load_business(&business);
        let r = b.recovery.take().unwrap_or_else(|| rt::panic_str("ERR_NO_RECOVERY"));
        require(rt::now() >= r.at_ns, "ERR_RECOVERY_NOT_READY");
        for m in b.members.iter_mut().filter(|m| m.key == r.old_key) {
            m.key = r.new_key;
        }
        b.policy_version += 1;
        b.pending_limit = None;
        save_business(&business, &b);
        emit("recovery_completed", &object(|w| {
            w.key("business").str(&hex_encode(&business)).key("version").uint(b.policy_version as u128);
        }));
    }
}

fn guardian_bytes(key: &PublicKey) -> [u8; 32] {
    ed25519_key(key).unwrap_or_else(|| rt::panic_str("ERR_KEY_NOT_ED25519"))
}

fn load() -> Config {
    let bytes = rt::read(STATE_KEY).unwrap_or_else(|| rt::panic_str("The contract is not initialized"));
    Config::decode(&bytes).unwrap_or_else(|| rt::panic_str("ERR_STATE"))
}

fn govern(event: &str, f: impl FnOnce(&mut Config)) {
    let mut c = load();
    c.assert_governance();
    f(&mut c);
    rt::write(STATE_KEY, &c.encode());
    emit(event, "{}");
}

fn read_approvals(r: &mut Reader) -> R<Vec<Assertion>> {
    read_vec(r, 2, Assertion::read)
}

fn business_and<T>(field: &str, f: impl Fn(&mut Reader) -> R<T>) -> (Id, T) {
    args(|r| {
        let (mut b, mut v) = (None, None);
        r.object(|r, k| match k {
            "business" => set(&mut b, read_hex(r)),
            k if k == field => set(&mut v, f(r)),
            _ => Ok(false),
        })?;
        Ok((b.ok_or(())?, v.ok_or(())?))
    })
}

fn signed<T>(field: &str, f: impl Fn(&mut Reader) -> R<T>) -> (Id, T, Vec<Assertion>, Option<Base64VecU8>) {
    args(|r| {
        let (mut b, mut v, mut a, mut g) = (None, None, None, None);
        r.object(|r, k| match k {
            "business" => set(&mut b, read_hex(r)),
            "approvals" => set(&mut a, read_approvals(r)),
            "guardian_sig" => set_opt(&mut g, r.opt(|r| r.base64())),
            k if k == field => set(&mut v, f(r)),
            _ => Ok(false),
        })?;
        Ok((b.ok_or(())?, v.ok_or(())?, a.ok_or(())?, g.flatten()))
    })
}

fn order_action(make: impl Fn(Id) -> MemberAction) {
    rt::assert_no_deposit("order action");
    let (business, id, approvals, _) = signed("order_id", read_hex);
    load().member_action(business, make(id), approvals, None);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn new() {
    rt::assert_private("new");
    rt::assert_no_deposit("new");
    require(!rt::has(STATE_KEY), "The contract has already been initialized");
    let c = args(|r| {
        let (mut network, mut rp, mut gov, mut operator, mut guardian, mut desks, mut intents, mut tokens, mut cap) =
            (None, None, None, None, None, None, None, None, None);
        r.object(|r, k| match k {
            "network_id" => set(&mut network, r.string()),
            "rp_id" => set(&mut rp, r.string()),
            "governance" => set(&mut gov, r.account()),
            "operator" => set(&mut operator, r.account()),
            "guardian" => set(&mut guardian, r.public_key()),
            "desks" => set(&mut desks, read_keys(r)),
            "intents" => set(&mut intents, r.account()),
            "tokens" => set(&mut tokens, read_vec(r, MAX_TOKENS, |r| r.account())),
            "deposit_cap" => set(&mut cap, r.u128_str()),
            _ => Ok(false),
        })?;
        let (guardian, desks) = (guardian.ok_or(())?, desks.ok_or(())?);
        assert_independent(&desks, &[guardian_bytes(&guardian)]);
        Ok(Config {
            network_id: network.ok_or(())?,
            rp_id: rp.ok_or(())?,
            governance: gov.ok_or(())?,
            operator: Some(operator.ok_or(())?),
            guardian,
            desks: set_hash(&desks),
            intents: intents.ok_or(())?,
            tokens: tokens.ok_or(())?,
            paused: false,
            deposit_cap: cap.ok_or(())?.0,
        })
    });
    require(c.governance != rt::current_account(), "ERR_SELF_REFERENCE");
    rt::write(STATE_KEY, &c.encode());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn register_business() {
    rt::assert_no_deposit("register_business");
    let (founder, salt) = args(|r| {
        let (mut founder, mut salt) = (None, None);
        r.object(|r, k| match k {
            "founder" => set(&mut founder, read_key(r)),
            "salt" => set(&mut salt, read_hex(r)),
            _ => Ok(false),
        })?;
        Ok((founder.ok_or(())?, salt.ok_or(())?))
    });
    let id = load().register(founder, salt);
    let mut w = Writer::new();
    w.str(&hex_encode(&id));
    rt::ret(w.0.as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn ft_on_transfer() {
    rt::assert_no_deposit("ft_on_transfer");
    let (amount, msg) = args(|r| {
        let (mut amount, mut msg) = (None, None);
        r.object(|r, k| match k {
            "amount" => set(&mut amount, r.u128_str()),
            "msg" => set(&mut msg, r.string()),
            _ => Ok(false),
        })?;
        Ok((amount.ok_or(())?, msg.ok_or(())?))
    });
    let unused = load().on_deposit(&rt::predecessor(), amount.0, &msg);
    let mut w = Writer::new();
    w.quoted(unused);
    rt::ret(w.0.as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn approve_order() {
    let (business, order, approvals, guardian) = signed("order", Order::read);
    load().approve_order(business, order, approvals, guardian);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn open_run() {
    rt::assert_no_deposit("open_run");
    let (business, id) = business_and("order_id", read_hex);
    load().open_run(business, id);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn pay_lines() {
    rt::assert_no_deposit("pay_lines");
    let (business, id, lines) = args(|r| {
        let (mut b, mut id, mut lines) = (None, None, None);
        r.object(|r, k| match k {
            "business" => set(&mut b, read_hex(r)),
            "order_id" => set(&mut id, read_hex(r)),
            "lines" => set(&mut lines, read_vec(r, MAX_LINES_PER_CALL, read_line)),
            _ => Ok(false),
        })?;
        Ok((b.ok_or(())?, id.ok_or(())?, lines.ok_or(())?))
    });
    load().pay_lines(business, id, lines);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn fund_run() {
    rt::assert_no_deposit("fund_run");
    let (business, id) = business_and("order_id", read_hex);
    load().fund_run(business, id).as_return();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn on_payout() {
    rt::assert_private("on_payout");
    let p = Payout::decode(&rt::input_bytes()).unwrap_or_else(|| rt::bad_args());
    load().on_payout(p);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn close_run() {
    rt::assert_no_deposit("close_run");
    let (business, id) = business_and("order_id", read_hex);
    load().close_run(business, id);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn remove_order() {
    rt::assert_no_deposit("remove_order");
    let (business, id) = business_and("order_id", read_hex);
    load().remove_order(business, id);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn pause_order() {
    order_action(MemberAction::PauseOrder);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn cancel_order() {
    order_action(MemberAction::CancelOrder);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn resume_order() {
    order_action(MemberAction::ResumeOrder);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn set_policy() {
    rt::assert_no_deposit("set_policy");
    let (business, (members, threshold), approvals, guardian) = signed("policy", |r| {
        let (mut members, mut threshold) = (None, None);
        r.object(|r, k| match k {
            "members" => set(&mut members, read_vec(r, MAX_MEMBERS, read_member)),
            "threshold" => set(&mut threshold, r.uint(2).map(|v| v as u8)),
            _ => Ok(false),
        })?;
        Ok((members.ok_or(())?, threshold.ok_or(())?))
    });
    load().member_action(business, MemberAction::SetPolicy(members, threshold), approvals, guardian);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn set_limit() {
    rt::assert_no_deposit("set_limit");
    let (business, daily, approvals, guardian) = signed("daily_limit", |r| r.u128_str());
    load().member_action(business, MemberAction::SetLimit(daily.0), approvals, guardian);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn unfreeze_business() {
    rt::assert_no_deposit("unfreeze_business");
    let (business, _, approvals, guardian) = signed("unfreeze", |r| r.bool());
    load().member_action(business, MemberAction::Unfreeze, approvals, guardian);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn freeze_business() {
    rt::assert_no_deposit("freeze_business");
    let (business, (until_ns, guardian)) = business_and("freeze", |r| {
        let (mut until, mut sig) = (None, None);
        r.object(|r, k| match k {
            "until_ns" => set(&mut until, r.u64_str()),
            "guardian_sig" => set(&mut sig, r.base64()),
            _ => Ok(false),
        })?;
        Ok((until.ok_or(())?.0, sig.ok_or(())?))
    });
    load().freeze_business(business, until_ns, guardian);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn dispute_recovery() {
    rt::assert_no_deposit("dispute_recovery");
    let (business, approvals) = business_and("approvals", read_approvals);
    load().member_action(business, MemberAction::DisputeRecovery, approvals, None);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn begin_recovery() {
    rt::assert_no_deposit("begin_recovery");
    let (business, old, new, expires_at_ns, guardian, desks) = args(|r| {
        let (mut b, mut old, mut new, mut e, mut g, mut v) = (None, None, None, None, None, None);
        r.object(|r, k| match k {
            "business" => set(&mut b, read_hex(r)),
            "old_key" => set(&mut old, read_key(r)),
            "new_key" => set(&mut new, read_key(r)),
            "expires_at_ns" => set(&mut e, r.u64_str()),
            "guardian_sig" => set(&mut g, r.base64()),
            "desks" => set(&mut v, QuorumProof::read(r)),
            _ => Ok(false),
        })?;
        Ok((b.ok_or(())?, old.ok_or(())?, new.ok_or(())?, e.ok_or(())?.0, g.ok_or(())?, v.ok_or(())?))
    });
    load().begin_recovery(business, old, new, expires_at_ns, guardian, desks);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn desks_cancel() {
    rt::assert_no_deposit("desks_cancel");
    let (business, proof) = business_and("desks", QuorumProof::read);
    load().desks_cancel(business, proof);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn complete_recovery() {
    rt::assert_no_deposit("complete_recovery");
    load().complete_recovery(one("business", read_hex));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn pause() {
    govern("paused", |c| c.paused = true);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn unpause() {
    govern("unpaused", |c| c.paused = false);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn set_operator() {
    let operator = one("operator", |r| r.account());
    govern("operator_changed", |c| c.operator = Some(operator));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn remove_operator() {
    govern("operator_removed", |c| c.operator = None);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn set_recovery_keys() {
    let (guardian, desks) = args(|r| {
        let (mut g, mut v) = (None, None);
        r.object(|r, k| match k {
            "guardian" => set(&mut g, r.public_key()),
            "desks" => set(&mut v, read_keys(r)),
            _ => Ok(false),
        })?;
        Ok((g.ok_or(())?, v.ok_or(())?))
    });
    assert_independent(&desks, &[guardian_bytes(&guardian)]);
    govern("recovery_keys_changed", |c| {
        c.guardian = guardian;
        c.desks = set_hash(&desks);
    });
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn add_token() {
    let token = one("token", |r| r.account());
    govern("token_added", |c| {
        require(!c.tokens.contains(&token) && c.tokens.len() < MAX_TOKENS, "ERR_TOKEN_COUNT");
        c.tokens.push(token);
    });
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn set_deposit_cap() {
    let cap = one("deposit_cap", |r| r.u128_str());
    govern("deposit_cap_changed", |c| c.deposit_cap = cap.0);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn approve_code() {
    let hash = one("code_hash", read_hex);
    govern("code_change_authorized", |_| upgrade::approve(hash));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn revoke_code() {
    govern("code_change_revoked", |_| upgrade::revoke());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn deploy_code() {
    upgrade::deploy().as_return();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn migrate() {
    upgrade::finish();
    load();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_business() {
    let id = one("business", read_hex);
    let b = load_business(&id);
    rt::ret(object(|w| {
        w.key("members").raw("[");
        for m in &b.members {
            w.item().raw("{").key("key").str(&b64_encode(&m.key)).key("roles").uint(m.roles as u128).raw("}");
        }
        w.raw("]").key("threshold").uint(b.threshold as u128).key("policy_version").uint(b.policy_version as u128);
        w.u128("nonce", b.nonce as u128).u128("action_nonce", b.action_nonce as u128).key("recovery_at_ns");
        match &b.recovery {
            Some(r) => w.quoted(r.at_ns as u128),
            None => w.null(),
        };
        let mut limits = b.clone();
        limits.apply_pending_limit();
        limits.window.roll(SpendWindow::hour_of(rt::now()));
        w.u128("daily_limit", limits.daily_limit).u128("approved_today", limits.window.spent()).key("pending_limit");
        match limits.pending_limit {
            Some((daily, at)) => w.raw("{").u128("daily_limit", daily).u128("effective_at_ns", at as u128).raw("}"),
            None => w.null(),
        };
        w.u128("frozen_until_ns", b.frozen_until_ns as u128);
    })
    .as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_balance() {
    let (business, token) = business_and("token", |r| r.account());
    let mut w = Writer::new();
    w.quoted(read_amount(&balance_key(&business, &token)));
    rt::ret(w.0.as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_total() {
    let mut w = Writer::new();
    w.quoted(read_amount(&total_key(&one("token", |r| r.account()))));
    rt::ret(w.0.as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_order() {
    let (business, id) = business_and("order_id", read_hex);
    let o = load_order(&business, &id);
    let digest = load().order_digest(&business, &o.order);
    rt::ret(object(|w| {
        w.key("digest").str(&hex_encode(&digest)).key("state").str(match o.state {
            OrderState::Active => "active",
            OrderState::Paused => "paused",
            OrderState::Cancelled => "cancelled",
        });
        w.key("runs").uint(o.runs as u128).u128("next_at_ns", o.next_at_ns as u128).key("run");
        match &o.run {
            Some(r) => w
                .raw("{")
                .key("number")
                .uint(r.number as u128)
                .u128("remaining", r.remaining)
                .key("inflight")
                .uint(r.inflight as u128)
                .key("paid")
                .str(&hex_encode(&r.paid))
                .raw("}"),
            None => w.null(),
        };
    })
    .as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_config() {
    let c = load();
    rt::ret(object(|w| {
        w.account("governance", &c.governance).key("operator");
        match &c.operator {
            Some(a) => w.str(a.as_str()),
            None => w.null(),
        };
        w.pk("guardian", &c.guardian).key("desks_hash").str(&hex_encode(&c.desks));
        w.u128("deposit_cap", c.deposit_cap).key("paused").bool(c.paused);
    })
    .as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn is_paused() {
    let mut w = Writer::new();
    w.bool(load().paused);
    rt::ret(w.0.as_bytes());
}

#[cfg(test)]
mod tests;
