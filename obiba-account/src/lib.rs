#![cfg_attr(target_arch = "wasm32", no_std)]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use obiba_common::codec::{b64_encode, hex_decode, hex_encode, BorshWriter, StateReader};
use obiba_common::entry::{args, object, one};
use obiba_common::json::{set, set_opt, Reader, Writer, R};
use obiba_common::quorum::{assert_independent, read_ed25519, read_keys, set_hash, QuorumProof, DeskKeys};
use obiba_common::rt::{self, require, Promise};
use obiba_common::webauthn::{read_key, Assertion, PasskeyKey};
use obiba_common::{
    emit, invoice_preimage, is_hex_id, signature_bytes, usd_units, valid_account_id, AccountId, Base64VecU8,
    Borsh, Op, OpKind, PublicKey, SignedInvoice, SpendWindow, HOUR_NS, MAX_MEMO_LEN, MAX_TOKENS, MAX_TOKEN_DECIMALS, U64,
};

const TGAS: u64 = 1_000_000_000_000;
pub const DAY_NS: u64 = 24 * HOUR_NS;
pub const GAS_FT_TRANSFER: u64 = 15 * TGAS;
pub const GAS_FT_TRANSFER_CALL: u64 = 100 * TGAS;
pub const GAS_VIEW: u64 = 10 * TGAS;
pub const GAS_CALLBACK: u64 = 15 * TGAS;
pub const GAS_RELEASE_CALLBACK: u64 = 60 * TGAS;
pub const GAS_MIGRATE: u64 = 30 * TGAS;
pub const MAX_OP_TTL_NS: u64 = HOUR_NS;
pub const RAISE_DELAY_NS: u64 = DAY_NS;
pub const RECOVERY_DELAY_NS: u64 = 12 * HOUR_NS;
pub const REPEAT_RECOVERY_DELAY_NS: u64 = 7 * DAY_NS;
pub const RECOVERY_APPROVAL_TTL_NS: u64 = 2 * DAY_NS;
pub const REPEAT_WINDOW_NS: u64 = 30 * DAY_NS;
pub const MAX_FREEZE_NS: u64 = 3 * DAY_NS;
pub const FREEZE_COOLDOWN_NS: u64 = 7 * DAY_NS;
pub const GUARDIAN_CHANGE_DELAY_NS: u64 = 7 * DAY_NS;
pub const UPGRADE_DELAY_NS: u64 = 2 * DAY_NS;
pub const MAX_PASSKEYS: usize = 5;
pub const MAX_RECENT: usize = 64;
pub const MAX_INVOICE_LEN: usize = 1024;
pub const GUARDIAN: u8 = 1;
pub const DESKS: u8 = 2;
pub const RECOVERY_KEY: u8 = 4;
const TAG: &str = "obiba-account/v2";
const STATE_KEY: &[u8] = b"s";
const SEC_NS: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Payment,
    Change,
    BeginRecovery,
    CancelRecovery,
    Freeze,
    Veto,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpStatus {
    Pending,
    Done,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentOp {
    pub id: [u8; 16],
    pub expires_s: u64,
    pub status: OpStatus,
    pub cosigned: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpCallback {
    pub op_id: String,
    pub kind: OpKind,
    pub token: AccountId,
    pub amount: u128,
    pub counted_usd: u128,
    pub decimals: u8,
    pub spent_hour: u64,
    pub cosigned: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Proofs(pub Vec<(u8, Base64VecU8)>, pub Option<QuorumProof>);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Limits { daily: u128, max_op: Option<u128> },
    AddPasskey(PasskeyKey),
    RemovePasskey(PasskeyKey),
    AddToken(AccountId, u8),
    RemoveToken(AccountId),
    Unfreeze,
    SetGuardian([u8; 32]),
    SetDesks(DeskKeys),
    SetRecoveryKey(Option<[u8; 32]>),
    Upgrade([u8; 32]),
    CancelPending,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovery {
    pub new_key: PasskeyKey,
    pub at_ns: u64,
    pub repeat: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub daily: u128,
    pub max_op: Option<u128>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObibaAccount {
    pub tokens: Vec<(AccountId, u8)>,
    pub pay_contract: AccountId,
    pub intents: AccountId,
    pub governance: AccountId,
    pub network_id: String,
    pub rp_id: String,
    pub guardian: [u8; 32],
    pub desks: [u8; 32],
    pub recovery_key: Option<[u8; 32]>,
    pub nonce: u64,
    pub change_nonce: u64,
    pub passkeys: Vec<PasskeyKey>,
    pub limits: Limits,
    pub pending_limits: Option<(Limits, u64)>,
    pub window: SpendWindow,
    pub recent: Vec<RecentOp>,
    pub frozen_until_ns: u64,
    pub last_freeze_ns: u64,
    pub recovery: Option<Recovery>,
    pub last_dispute_ns: u64,
    pub guardian_change: Option<([u8; 32], u64)>,
    pub upgrade: Option<([u8; 32], u64)>,
}

fn write_opt_u128(w: &mut BorshWriter, v: Option<u128>) {
    match v {
        Some(v) => w.u8(1).u128(v),
        None => w.u8(0),
    };
}

fn write_opt_key(w: &mut BorshWriter, v: &Option<[u8; 32]>) {
    match v {
        Some(v) => w.u8(1).raw(v),
        None => w.u8(0),
    };
}

fn write_timed(w: &mut BorshWriter, v: &Option<([u8; 32], u64)>) {
    match v {
        Some((k, t)) => w.u8(1).raw(k).u64(*t),
        None => w.u8(0),
    };
}

fn write_limits(w: &mut BorshWriter, l: &Limits) {
    w.u128(l.daily);
    write_opt_u128(w, l.max_op);
}

fn read_limits(r: &mut StateReader) -> Limits {
    Limits { daily: r.u128(), max_op: r.opt(|r| r.u128()) }
}

impl OpCallback {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        w.short(&self.op_id).u8(self.kind as u8).short(self.token.as_str()).u128(self.amount).u128(self.counted_usd);
        w.u8(self.decimals).u64(self.spent_hour).u8(self.cosigned as u8);
        w.0
    }

    pub fn decode(b: &[u8]) -> Self {
        let mut r = StateReader::new(b);
        let v = OpCallback {
            op_id: r.short(),
            kind: OpKind::from_u8(r.u8()).unwrap_or_else(|| rt::panic_str("ERR_STATE")),
            token: AccountId::from_trusted(r.short()),
            amount: r.u128(),
            counted_usd: r.u128(),
            decimals: r.u8(),
            spent_hour: r.u64(),
            cosigned: r.flag(),
        };
        r.finish();
        v
    }
}

impl Change {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        match self {
            Change::Limits { daily, max_op } => {
                w.u8(0).u128(*daily);
                write_opt_u128(&mut w, *max_op);
            }
            Change::AddPasskey(k) => {
                w.u8(1).raw(k);
            }
            Change::RemovePasskey(k) => {
                w.u8(2).raw(k);
            }
            Change::AddToken(t, d) => {
                w.u8(3).str(t.as_str()).u8(*d);
            }
            Change::RemoveToken(t) => {
                w.u8(4).str(t.as_str());
            }
            Change::Unfreeze => {
                w.u8(5);
            }
            Change::SetGuardian(k) => {
                w.u8(6).raw(k);
            }
            Change::SetDesks(keys) => {
                w.u8(7);
                for k in keys {
                    w.raw(k);
                }
            }
            Change::SetRecoveryKey(k) => write_opt_key(w.u8(8), k),
            Change::Upgrade(h) => {
                w.u8(9).raw(h);
            }
            Change::CancelPending => {
                w.u8(10);
            }
        }
        w.0
    }

    pub fn read(r: &mut Reader) -> R<Self> {
        let (mut kind, mut passkey, mut key, mut keys, mut token, mut decimals, mut daily, mut max_op, mut hash) =
            (None, None, None, None, None, None, None, None, None);
        r.object(|r, k| match k {
            "type" => set(&mut kind, r.string()),
            "passkey" => set(&mut passkey, read_key(r)),
            "public_key" => set_opt(&mut key, r.opt(read_ed25519)),
            "public_keys" => set(&mut keys, read_keys(r)),
            "token" => set(&mut token, r.account()),
            "decimals" => set(&mut decimals, r.uint(MAX_TOKEN_DECIMALS as u128).map(|v| v as u8)),
            "daily_limit" => set(&mut daily, r.u128_str()),
            "max_op_amount" => set_opt(&mut max_op, r.opt(|r| r.u128_str())),
            "code_hash" => set(&mut hash, read_hash(r)),
            _ => Ok(false),
        })?;
        Ok(match kind.ok_or(())?.as_str() {
            "limits" => Change::Limits { daily: daily.ok_or(())?.0, max_op: max_op.ok_or(())?.map(|v| v.0) },
            "add_passkey" => Change::AddPasskey(passkey.ok_or(())?),
            "remove_passkey" => Change::RemovePasskey(passkey.ok_or(())?),
            "add_token" => Change::AddToken(token.ok_or(())?, decimals.ok_or(())?),
            "remove_token" => Change::RemoveToken(token.ok_or(())?),
            "unfreeze" => Change::Unfreeze,
            "set_guardian" => Change::SetGuardian(key.flatten().ok_or(())?),
            "set_desks" => Change::SetDesks(keys.ok_or(())?),
            "set_recovery_key" => Change::SetRecoveryKey(key.ok_or(())?),
            "upgrade" => Change::Upgrade(hash.ok_or(())?),
            "cancel_pending" => Change::CancelPending,
            _ => return Err(()),
        })
    }
}

impl Proofs {
    pub fn read(r: &mut Reader) -> R<Self> {
        let (mut g, mut v, mut k) = (None, None, None);
        r.object(|r, f| match f {
            "guardian" => set_opt(&mut g, r.opt(|r| r.base64())),
            "desks" => set_opt(&mut v, r.opt(QuorumProof::read)),
            "recovery_key" => set_opt(&mut k, r.opt(|r| r.base64())),
            _ => Ok(false),
        })?;
        Ok(Proofs([(GUARDIAN, g), (RECOVERY_KEY, k)].into_iter().filter_map(|(role, s)| Some((role, s??))).collect(), v.flatten()))
    }
}

fn read_hash(r: &mut Reader) -> R<[u8; 32]> {
    hex_decode(&r.string()?).and_then(|b| b.as_slice().try_into().ok()).ok_or(())
}

fn op_key(op_id: &str) -> [u8; 16] {
    hex_decode(op_id).and_then(|b| b.as_slice().try_into().ok()).unwrap_or_else(|| rt::panic_str("ERR_OP_ID"))
}

pub fn payment_payload(op: &Op, invoice_hash: Option<[u8; 32]>) -> Vec<u8> {
    let mut w = BorshWriter::new();
    op.encode(&mut w);
    write_opt_key(&mut w, &invoice_hash);
    w.0
}

pub fn change_payload(nonce: u64, change: &Change) -> Vec<u8> {
    let mut w = BorshWriter::new();
    w.u64(nonce).raw(&change.encode());
    w.0
}

pub fn passkey_payload(nonce: u64, key: &PasskeyKey) -> Vec<u8> {
    let mut w = BorshWriter::new();
    w.u64(nonce).raw(key);
    w.0
}

pub fn recovery_payload(nonce: u64, key: &PasskeyKey, expires_at_ns: u64) -> Vec<u8> {
    let mut w = BorshWriter::new();
    w.u64(nonce).raw(key).u64(expires_at_ns);
    w.0
}

pub fn time_payload(nonce: u64, until_ns: u64) -> Vec<u8> {
    let mut w = BorshWriter::new();
    w.u64(nonce).u64(until_ns);
    w.0
}

impl ObibaAccount {
    pub fn check(self) -> Self {
        let me = rt::current_account();
        require(me.get_parent_account_id() == Some(rt::predecessor().as_str()), "ERR_ONLY_PARENT_CAN_INIT");
        require(!self.network_id.is_empty() && !self.rp_id.is_empty(), "ERR_NETWORK_ID");
        require(!self.tokens.is_empty() && self.tokens.len() <= MAX_TOKENS, "ERR_TOKEN_COUNT");
        for (i, (t, _)) in self.tokens.iter().enumerate() {
            require(*t != me && *t != self.pay_contract && *t != self.intents, "ERR_SELF_REFERENCE");
            require(self.tokens[..i].iter().all(|(o, _)| o != t), "ERR_TOKEN_DUPLICATE");
        }
        self
    }

    pub fn digest(&self, purpose: Purpose, payload: &[u8]) -> [u8; 32] {
        let mut w = BorshWriter::new();
        w.str(TAG).str(&self.network_id).str(rt::current_account().as_str()).u8(purpose as u8).bytes(payload);
        rt::sha256_array(&w.0)
    }

    fn customer(&self, digest: &[u8; 32], approval: &Assertion) {
        require(self.passkeys.contains(&approval.key), "ERR_UNKNOWN_PASSKEY");
        require(approval.verify(&self.rp_id, digest), "ERR_BAD_PASSKEY_SIGNATURE");
    }

    fn proofs(&self, digest: &[u8; 32], proofs: &Proofs) -> u8 {
        let mut seen = 0;
        for (role, sig) in &proofs.0 {
            let key = match *role {
                GUARDIAN => Some(self.guardian),
                RECOVERY_KEY => self.recovery_key,
                _ => None,
            };
            let ok = match (key, signature_bytes(sig)) {
                (Some(k), Some(s)) => rt::verify_ed25519(&s, digest, &k),
                _ => false,
            };
            require(ok, "ERR_BAD_PROOF");
            seen |= role;
        }
        if let Some(q) = &proofs.1 {
            q.check(&self.desks, digest, &[self.guardian, self.recovery_key.unwrap_or(self.guardian)]);
            seen |= DESKS;
        }
        seen
    }

    fn assert_open(&self) {
        require(rt::now() >= self.frozen_until_ns, "ERR_FROZEN");
        require(self.recovery.is_none(), "ERR_RECOVERY_ACTIVE");
    }

    fn decimals(&self, token: &AccountId) -> Option<u8> {
        self.tokens.iter().find(|(id, _)| id == token).map(|(_, d)| *d)
    }

    fn apply_pending_limits(&mut self) {
        if let Some((l, _)) = self.pending_limits.take_if(|(_, at)| rt::now() >= *at) {
            self.limits = l;
        }
    }

    pub fn execute(&mut self, op: Op, invoice: Option<SignedInvoice>, approval: Assertion, proofs: Proofs) -> Promise {
        let me = rt::current_account();
        let t = rt::now();
        self.assert_open();
        self.recent.retain(|r| r.status == OpStatus::Pending || r.expires_s.saturating_mul(SEC_NS) > t);
        require(self.recent.len() < MAX_RECENT, "ERR_TOO_MANY_OPS");
        require(is_hex_id(&op.op_id), "ERR_OP_ID");
        require(op.amount.0 > 0, "ERR_ZERO_AMOUNT");
        require(op.token != me && op.receiver != me, "ERR_SELF_TRANSFER");
        require(op.expires_at_ns.0 > t, "ERR_OP_EXPIRED");
        require(op.expires_at_ns.0 <= t + MAX_OP_TTL_NS, "ERR_OP_TTL");
        require(op.memo.as_ref().is_none_or(|m| m.len() <= MAX_MEMO_LEN), "ERR_MEMO_TOO_LONG");
        let id = op_key(&op.op_id);
        require(self.recent.iter().all(|r| r.id != id), "ERR_OP_REPLAY");
        let decimals = self.decimals(&op.token);

        let mut memo = String::from("obiba:");
        memo.push_str(&op.op_id);
        let mut invoice_hash = None;
        let msg = match (op.kind, &invoice) {
            (OpKind::Transfer, None) => {
                require(op.receiver != self.intents && op.receiver != self.pay_contract, "ERR_RECEIVER");
                if let Some(m) = &op.memo {
                    memo.push(':');
                    memo.push_str(m);
                }
                None
            }
            (OpKind::Deposit, None) => {
                require(op.receiver == self.intents, "ERR_RECEIVER");
                let to = op.memo.clone().filter(|m| valid_account_id(m));
                Some(to.unwrap_or_else(|| rt::panic_str("ERR_DEPOSIT_ACCOUNT")))
            }
            (OpKind::PayInvoice, Some(signed)) => {
                let i = &signed.invoice;
                require(op.receiver == self.pay_contract, "ERR_RECEIVER");
                require(i.amount == op.amount && i.token == op.token, "ERR_INVOICE_AMOUNT");
                require(op.memo.as_deref() == Some(i.invoice_id.as_str()), "ERR_INVOICE_NOT_BOUND_TO_OP");
                require(i.expires_at_ns.0 > t, "ERR_INVOICE_EXPIRED");
                require(i.payer.as_ref().is_none_or(|p| *p == me), "ERR_INVOICE_PAYER");
                invoice_hash = Some(rt::sha256_array(&invoice_preimage(&self.network_id, &self.pay_contract, i)));
                let m = signed.to_json();
                require(m.len() <= MAX_INVOICE_LEN, "ERR_INVOICE_TOO_LONG");
                Some(m)
            }
            _ => rt::panic_str("ERR_OP_KIND"),
        };
        require(decimals.is_some() || msg.is_none(), "ERR_TOKEN_NOT_ENABLED");

        let digest = self.digest(Purpose::Payment, &payment_payload(&op, invoice_hash));
        self.customer(&digest, &approval);
        let cosigned = self.proofs(&digest, &proofs) & GUARDIAN != 0;

        self.apply_pending_limits();
        let hour = SpendWindow::hour_of(t);
        self.window.roll(hour);
        let counted_usd = match decimals {
            Some(d) => usd_units(op.amount.0, d).unwrap_or_else(|| rt::panic_str("ERR_AMOUNT_OVERFLOW")),
            None => 0,
        };
        require(self.limits.max_op.is_none_or(|max| counted_usd <= max), "ERR_ABOVE_MAX_OP_AMOUNT");
        let within = decimals.is_some() && self.window.spent().checked_add(counted_usd).is_some_and(|total| total <= self.limits.daily);
        require(within || cosigned, "ERR_GUARDIAN_REQUIRED");
        self.window.add(counted_usd);
        self.recent.push(RecentOp { id, expires_s: op.expires_at_ns.0.div_ceil(SEC_NS), status: OpStatus::Pending, cosigned });
        emit("op_submitted", &object(|w| {
            w.key("op_id").str(&op.op_id).key("kind").str(op.kind.name()).account("token", &op.token);
            w.account("receiver", &op.receiver).u128("amount", op.amount.0).u128("usd", counted_usd).key("cosigned").bool(cosigned);
        }));

        let mut a = Writer::new();
        a.raw("{").account("receiver_id", &op.receiver).u128("amount", op.amount.0).key("memo").str(&memo);
        let (method, gas) = match &msg {
            Some(m) => {
                a.key("msg").str(m);
                ("ft_transfer_call", GAS_FT_TRANSFER_CALL)
            }
            None => ("ft_transfer", GAS_FT_TRANSFER),
        };
        a.raw("}");
        let cb = OpCallback {
            op_id: op.op_id,
            kind: op.kind,
            token: op.token.clone(),
            amount: op.amount.0,
            counted_usd,
            decimals: decimals.unwrap_or(0),
            spent_hour: hour,
            cosigned,
        };
        Promise::new(&op.token).call(method, a.0.as_bytes(), 1, gas).then(&me).call("on_op_result", &cb.encode(), 0, GAS_CALLBACK)
    }

    pub fn on_op_result(&mut self, cb: OpCallback) {
        require(rt::results_count() == 1, "ERR_NOT_A_CALLBACK");
        let id = op_key(&cb.op_id);
        let Some(op) = self.recent.iter_mut().find(|r| r.id == id && r.status == OpStatus::Pending) else {
            return;
        };
        let used = match (rt::result_bounded(0, 64), cb.kind) {
            (Err(_), _) => 0,
            (Ok(_), OpKind::Transfer) => cb.amount,
            (Ok(b), _) => Reader::new(&b).u128_str().map_or(cb.amount, |v| v.0.min(cb.amount)),
        };
        op.status = if used == 0 { OpStatus::Failed } else { OpStatus::Done };
        self.window.roll(SpendWindow::hour_of(rt::now()));
        let used_usd = usd_units(used, cb.decimals).unwrap_or(cb.counted_usd);
        self.window.release(cb.counted_usd.saturating_sub(used_usd), cb.spent_hour);
        emit(if used == 0 { "op_failed" } else { "op_executed" }, &object(|w| {
            w.key("op_id").str(&cb.op_id).key("kind").str(cb.kind.name()).account("token", &cb.token);
            w.u128("amount", cb.amount).u128("used", used).key("cosigned").bool(cb.cosigned);
        }));
    }

    pub fn change(&mut self, change: Change, approval: Assertion, proofs: Proofs) {
        let digest = self.digest(Purpose::Change, &change_payload(self.change_nonce, &change));
        self.customer(&digest, &approval);
        let roles = self.proofs(&digest, &proofs);
        self.change_nonce += 1;
        let t = rt::now();
        let guarded = |ok: bool| require(ok, "ERR_GUARDIAN_REQUIRED");
        let event = match change {
            Change::Limits { daily, max_op } => {
                self.apply_pending_limits();
                let lower = daily <= self.limits.daily
                    && match (max_op, self.limits.max_op) {
                        (_, None) => true,
                        (Some(new), Some(old)) => new <= old,
                        (None, Some(_)) => false,
                    };
                let next = Limits { daily, max_op };
                if lower {
                    self.limits = next;
                    self.pending_limits = None;
                    "limits_lowered"
                } else {
                    self.assert_open();
                    guarded(roles & GUARDIAN != 0);
                    self.pending_limits = Some((next, t + RAISE_DELAY_NS));
                    "limits_raise_scheduled"
                }
            }
            Change::AddPasskey(k) => {
                self.assert_open();
                guarded(roles & GUARDIAN != 0);
                require(!self.passkeys.contains(&k), "ERR_PASSKEY_EXISTS");
                require(self.passkeys.len() < MAX_PASSKEYS, "ERR_TOO_MANY_PASSKEYS");
                self.passkeys.push(k);
                "passkey_added"
            }
            Change::RemovePasskey(k) => {
                require(self.recovery.is_none(), "ERR_RECOVERY_ACTIVE");
                guarded(roles & GUARDIAN != 0);
                require(self.passkeys.contains(&k), "ERR_UNKNOWN_PASSKEY");
                require(self.passkeys.len() > 1, "ERR_LAST_PASSKEY");
                self.passkeys.retain(|p| *p != k);
                "passkey_removed"
            }
            Change::AddToken(token, d) => {
                self.assert_open();
                guarded(roles & GUARDIAN != 0);
                require(token != rt::current_account() && token != self.pay_contract && token != self.intents, "ERR_SELF_REFERENCE");
                require(self.decimals(&token).is_none(), "ERR_TOKEN_DUPLICATE");
                require(self.tokens.len() < MAX_TOKENS, "ERR_TOKEN_COUNT");
                self.tokens.push((token, d));
                "token_enabled"
            }
            Change::RemoveToken(token) => {
                self.tokens.retain(|(id, _)| *id != token);
                "token_disabled"
            }
            Change::Unfreeze => {
                guarded(roles & GUARDIAN != 0);
                self.frozen_until_ns = 0;
                "unfrozen"
            }
            Change::SetGuardian(k) => {
                require(self.recovery.is_none(), "ERR_RECOVERY_ACTIVE");
                require(Some(k) != self.recovery_key, "ERR_KEY_NOT_INDEPENDENT");
                if roles != 0 {
                    self.guardian = k;
                    self.guardian_change = None;
                    "guardian_rotated"
                } else {
                    self.guardian_change = Some((k, t + GUARDIAN_CHANGE_DELAY_NS));
                    "guardian_change_proposed"
                }
            }
            Change::SetDesks(keys) => {
                self.assert_open();
                guarded(roles & GUARDIAN != 0);
                assert_independent(&keys, &[self.guardian, self.recovery_key.unwrap_or(self.guardian)]);
                self.desks = set_hash(&keys);
                "desks_changed"
            }
            Change::SetRecoveryKey(k) => {
                self.assert_open();
                guarded(roles & GUARDIAN != 0);
                require(k != Some(self.guardian), "ERR_KEY_NOT_INDEPENDENT");
                self.recovery_key = k;
                "recovery_key_changed"
            }
            Change::Upgrade(hash) => {
                self.assert_open();
                guarded(roles & GUARDIAN != 0);
                self.upgrade = Some((hash, t + UPGRADE_DELAY_NS));
                "upgrade_scheduled"
            }
            Change::CancelPending => {
                self.clear_pending();
                "pending_cancelled"
            }
        };
        emit(event, &object(|w| {
            w.u128("nonce", self.change_nonce as u128 - 1);
        }));
    }

    fn clear_pending(&mut self) {
        self.pending_limits = None;
        self.guardian_change = None;
        self.upgrade = None;
    }

    pub fn veto(&mut self, proofs: Proofs) {
        let digest = self.digest(Purpose::Veto, &time_payload(self.nonce, 0));
        require(self.proofs(&digest, &proofs) != 0, "ERR_GUARDIAN_REQUIRED");
        self.nonce += 1;
        self.clear_pending();
        emit("pending_vetoed", "{}");
    }

    pub fn freeze(&mut self, until_ns: u64, proofs: Proofs) {
        let t = rt::now();
        require(until_ns > t && until_ns <= t + MAX_FREEZE_NS, "ERR_FREEZE_WINDOW");
        require(self.last_freeze_ns == 0 || t >= self.last_freeze_ns + FREEZE_COOLDOWN_NS, "ERR_FREEZE_COOLDOWN");
        let digest = self.digest(Purpose::Freeze, &time_payload(self.nonce, until_ns));
        require(self.proofs(&digest, &proofs) != 0, "ERR_GUARDIAN_REQUIRED");
        self.frozen_until_ns = until_ns;
        self.last_freeze_ns = t;
        emit("frozen", &object(|w| {
            w.u128("until_ns", until_ns as u128);
        }));
    }

    pub fn begin_recovery(&mut self, new_key: PasskeyKey, expires_at_ns: u64, proofs: Proofs) {
        let t = rt::now();
        require(self.recovery.is_none(), "ERR_RECOVERY_ACTIVE");
        require(expires_at_ns > t && expires_at_ns <= t + RECOVERY_APPROVAL_TTL_NS, "ERR_EXPIRED");
        let digest = self.digest(Purpose::BeginRecovery, &recovery_payload(self.nonce, &new_key, expires_at_ns));
        require(self.proofs(&digest, &proofs).count_ones() >= 2, "ERR_TWO_PROOFS_REQUIRED");
        self.nonce += 1;
        let repeat = self.last_dispute_ns != 0 && t < self.last_dispute_ns + REPEAT_WINDOW_NS;
        let at_ns = t + if repeat { REPEAT_RECOVERY_DELAY_NS } else { RECOVERY_DELAY_NS };
        self.recovery = Some(Recovery { new_key, at_ns, repeat });
        emit("recovery_started", &object(|w| {
            w.u128("executable_at_ns", at_ns as u128).key("repeat").bool(repeat);
        }));
    }

    pub fn cancel_recovery(&mut self, approval: Option<Assertion>, proofs: Proofs) {
        let r = self.recovery.take().unwrap_or_else(|| rt::panic_str("ERR_NO_RECOVERY"));
        let digest = self.digest(Purpose::CancelRecovery, &passkey_payload(self.nonce, &r.new_key));
        let mut parties = self.proofs(&digest, &proofs).count_ones();
        if let Some(a) = &approval {
            self.customer(&digest, a);
            parties += 1;
        }
        require(parties > r.repeat as u32, "ERR_DISPUTE_NEEDS_SECOND_PARTY");
        self.nonce += 1;
        self.last_dispute_ns = rt::now();
        emit("recovery_cancelled", "{}");
    }

    pub fn complete_recovery(&mut self) {
        let r = self.recovery.take().unwrap_or_else(|| rt::panic_str("ERR_NO_RECOVERY"));
        require(rt::now() >= r.at_ns, "ERR_RECOVERY_NOT_READY");
        self.passkeys = alloc::vec![r.new_key];
        self.last_dispute_ns = 0;
        self.nonce += 1;
        self.clear_pending();
        emit("recovery_completed", "{}");
    }

    pub fn apply_guardian_change(&mut self) {
        require(self.recovery.is_none(), "ERR_RECOVERY_ACTIVE");
        let (k, at) = self.guardian_change.take().unwrap_or_else(|| rt::panic_str("ERR_NO_GUARDIAN_CHANGE"));
        require(rt::now() >= at, "ERR_GUARDIAN_CHANGE_NOT_READY");
        require(Some(k) != self.recovery_key, "ERR_KEY_NOT_INDEPENDENT");
        self.guardian = k;
        emit("guardian_change_applied", "{}");
    }

    fn ready_upgrade(&self) -> [u8; 32] {
        self.assert_open();
        let (hash, at) = self.upgrade.unwrap_or_else(|| rt::panic_str("ERR_NO_UPGRADE"));
        require(rt::now() >= at, "ERR_UPGRADE_NOT_READY");
        hash
    }

    pub fn apply_upgrade(&self) -> Promise {
        let hash = self.ready_upgrade();
        let mut a = Writer::new();
        a.raw("{").key("code_hash").str(&hex_encode(&hash)).raw("}");
        Promise::new(&self.governance)
            .call("is_release", a.0.as_bytes(), 0, GAS_VIEW)
            .then(&rt::current_account())
            .call("on_release", &hash, 0, GAS_RELEASE_CALLBACK)
    }

    pub fn on_release(&mut self, hash: &[u8]) -> Promise {
        require(rt::results_count() == 1, "ERR_NOT_A_CALLBACK");
        require(rt::result_bounded(0, 8).as_deref() == Ok(b"true"), "ERR_NOT_A_RELEASE");
        let ready = self.ready_upgrade();
        require(ready == hash, "ERR_NO_UPGRADE");
        self.upgrade = None;
        emit("upgrade_started", "{}");
        Promise::new(&rt::current_account()).use_global(&ready).call("migrate", b"", 0, GAS_MIGRATE)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        w.u8(self.tokens.len() as u8);
        for (id, d) in &self.tokens {
            w.short(id.as_str()).u8(*d);
        }
        w.short(self.pay_contract.as_str()).short(self.intents.as_str()).short(self.governance.as_str());
        w.short(&self.network_id).short(&self.rp_id).raw(&self.guardian).raw(&self.desks);
        write_opt_key(&mut w, &self.recovery_key);
        w.var(self.nonce as u128).var(self.change_nonce as u128).u8(self.passkeys.len() as u8);
        for k in &self.passkeys {
            w.raw(k);
        }
        write_limits(&mut w, &self.limits);
        match &self.pending_limits {
            Some((l, at)) => {
                write_limits(w.u8(1), l);
                w.u64(*at)
            }
            None => w.u8(0),
        };
        w.var(self.window.hour.0 as u128).u8(self.window.entries.len() as u8);
        for (h, a) in &self.window.entries {
            w.var(*h as u128).var(*a);
        }
        w.u8(self.recent.len() as u8);
        for r in &self.recent {
            w.raw(&r.id).var(r.expires_s as u128).u8(r.status as u8 | (r.cosigned as u8) << 2);
        }
        w.var(self.frozen_until_ns as u128).var(self.last_freeze_ns as u128).var(self.last_dispute_ns as u128);
        match &self.recovery {
            Some(r) => w.u8(1).raw(&r.new_key).u64(r.at_ns).u8(r.repeat as u8),
            None => w.u8(0),
        };
        write_timed(&mut w, &self.guardian_change);
        write_timed(&mut w, &self.upgrade);
        w.0
    }

    pub fn decode(b: &[u8]) -> Self {
        let mut r = StateReader::new(b);
        let account = |r: &mut StateReader| AccountId::from_trusted(r.short());
        let v = Self {
            tokens: r.list(|r| (account(r), r.u8())),
            pay_contract: account(&mut r),
            intents: account(&mut r),
            governance: account(&mut r),
            network_id: r.short(),
            rp_id: r.short(),
            guardian: r.array(),
            desks: r.array(),
            recovery_key: r.opt(|r| r.array()),
            nonce: r.var64(),
            change_nonce: r.var64(),
            passkeys: r.list(|r| r.array()),
            limits: read_limits(&mut r),
            pending_limits: r.opt(|r| (read_limits(r), r.u64())),
            window: SpendWindow { hour: U64(r.var64()), entries: r.list(|r| (r.var64(), r.var())) },
            recent: r.list(|r| {
                let (id, expires_s, flags) = (r.array(), r.var64(), r.u8());
                let status = match flags & 3 {
                    0 => OpStatus::Pending,
                    1 => OpStatus::Done,
                    _ => OpStatus::Failed,
                };
                RecentOp { id, expires_s, status, cosigned: flags & 4 != 0 }
            }),
            frozen_until_ns: r.var64(),
            last_freeze_ns: r.var64(),
            last_dispute_ns: r.var64(),
            recovery: r.opt(|r| Recovery { new_key: r.array(), at_ns: r.u64(), repeat: r.flag() }),
            guardian_change: r.opt(|r| (r.array(), r.u64())),
            upgrade: r.opt(|r| (r.array(), r.u64())),
        };
        r.finish();
        v
    }

    pub fn to_json(&self) -> String {
        let ed = |k: &[u8; 32]| PublicKey::ed25519(*k).to_string_repr();
        let time = |w: &mut Writer, k: &str, v: Option<u64>| {
            w.key(k);
            match v {
                Some(t) => w.quoted(t as u128),
                None => w.null(),
            };
        };
        object(|w| {
            w.key("version").uint(2).key("tokens").raw("[");
            for (t, d) in &self.tokens {
                w.item().raw("{").account("token", t).key("decimals").uint(*d as u128).raw("}");
            }
            w.raw("]").account("pay_contract", &self.pay_contract).account("intents", &self.intents).account("governance", &self.governance);
            w.key("network_id").str(&self.network_id).key("rp_id").str(&self.rp_id);
            w.key("guardian").str(&ed(&self.guardian)).key("desks").str(&hex_encode(&self.desks)).key("recovery_key");
            match &self.recovery_key {
                Some(k) => w.str(&ed(k)),
                None => w.null(),
            };
            w.u128("nonce", self.nonce as u128).u128("change_nonce", self.change_nonce as u128).key("passkeys").raw("[");
            for p in &self.passkeys {
                w.item().str(&b64_encode(p));
            }
            w.raw("]").u128("daily_limit", self.limits.daily).key("max_op_amount");
            match self.limits.max_op {
                Some(m) => w.quoted(m),
                None => w.null(),
            };
            let mut window = self.window.clone();
            window.roll(SpendWindow::hour_of(rt::now()));
            w.u128("spent_24h", window.spent()).u128("frozen_until_ns", self.frozen_until_ns as u128);
            time(w, "limits_at_ns", self.pending_limits.as_ref().map(|p| p.1));
            time(w, "recovery_at_ns", self.recovery.as_ref().map(|r| r.at_ns));
            w.key("recovery_passkey");
            match &self.recovery {
                Some(r) => w.str(&b64_encode(&r.new_key)),
                None => w.null(),
            };
            time(w, "guardian_change_at_ns", self.guardian_change.map(|g| g.1));
            time(w, "upgrade_at_ns", self.upgrade.map(|u| u.1));
        })
    }
}

fn load() -> ObibaAccount {
    let bytes = rt::read(STATE_KEY).unwrap_or_else(|| rt::panic_str("The contract is not initialized"));
    ObibaAccount::decode(&bytes)
}

fn save(c: &ObibaAccount) {
    rt::write(STATE_KEY, &c.encode());
}

fn mutate<T>(f: impl FnOnce(&mut ObibaAccount) -> T) -> T {
    rt::assert_no_deposit("account");
    let mut c = load();
    let out = f(&mut c);
    save(&c);
    out
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn new() {
    rt::assert_no_deposit("new");
    require(!rt::has(STATE_KEY), "The contract has already been initialized");
    let c = args(|r| {
        let (mut tokens, mut pay, mut intents, mut governance, mut network, mut rp) = (None, None, None, None, None, None);
        let (mut guardian, mut desks, mut passkey, mut daily) = (None, None, None, None);
        r.object(|r, k| match k {
            "tokens" => {
                let mut list = Vec::new();
                let res = r.array(|r| {
                    let (mut token, mut decimals) = (None, None);
                    r.object(|r, k| match k {
                        "token" => set(&mut token, r.account()),
                        "decimals" => set(&mut decimals, r.uint(MAX_TOKEN_DECIMALS as u128).map(|v| v as u8)),
                        _ => Ok(false),
                    })?;
                    list.push((token.ok_or(())?, decimals.ok_or(())?));
                    Ok(())
                });
                set(&mut tokens, res.map(|_| list))
            }
            "pay_contract" => set(&mut pay, r.account()),
            "intents" => set(&mut intents, r.account()),
            "governance" => set(&mut governance, r.account()),
            "network_id" => set(&mut network, r.string()),
            "rp_id" => set(&mut rp, r.string()),
            "guardian" => set(&mut guardian, read_ed25519(r)),
            "desks" => set(&mut desks, read_keys(r)),
            "passkey" => set(&mut passkey, read_key(r)),
            "daily_limit" => set(&mut daily, r.u128_str()),
            _ => Ok(false),
        })?;
        let (guardian, desks) = (guardian.ok_or(())?, desks.ok_or(())?);
        assert_independent(&desks, &[guardian]);
        Ok(ObibaAccount {
            tokens: tokens.ok_or(())?,
            pay_contract: pay.ok_or(())?,
            intents: intents.ok_or(())?,
            governance: governance.ok_or(())?,
            network_id: network.ok_or(())?,
            rp_id: rp.ok_or(())?,
            guardian,
            desks: set_hash(&desks),
            recovery_key: None,
            nonce: 0,
            change_nonce: 0,
            passkeys: alloc::vec![passkey.ok_or(())?],
            limits: Limits { daily: daily.ok_or(())?.0, max_op: None },
            pending_limits: None,
            window: SpendWindow::default(),
            recent: Vec::new(),
            frozen_until_ns: 0,
            last_freeze_ns: 0,
            recovery: None,
            last_dispute_ns: 0,
            guardian_change: None,
            upgrade: None,
        })
    });
    save(&c.check());
}

struct Signed<T> {
    value: Option<T>,
    approval: Option<Assertion>,
    proofs: Proofs,
    invoice: Option<SignedInvoice>,
}

fn signed<T>(field: &str, f: impl Fn(&mut Reader) -> R<T>) -> Signed<T> {
    args(|r| {
        let (mut value, mut approval, mut proofs, mut invoice) = (None, None, None, None);
        r.object(|r, k| match k {
            "approval" => set(&mut approval, Assertion::read(r)),
            "proofs" => set(&mut proofs, Proofs::read(r)),
            "invoice" => set(&mut invoice, SignedInvoice::read(r)),
            k if k == field => set(&mut value, f(r)),
            _ => Ok(false),
        })?;
        Ok(Signed { value, approval, proofs: proofs.unwrap_or_default(), invoice })
    })
}

fn need<T>(v: Option<T>) -> T {
    v.unwrap_or_else(|| rt::bad_args())
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn execute() {
    let s = signed("op", Op::read);
    mutate(|c| c.execute(need(s.value), s.invoice, need(s.approval), s.proofs)).as_return();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn on_op_result() {
    rt::assert_private("on_op_result");
    let cb = OpCallback::decode(&rt::input_bytes());
    mutate(|c| c.on_op_result(cb));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn change() {
    let s = signed("change", Change::read);
    mutate(|c| c.change(need(s.value), need(s.approval), s.proofs));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn veto() {
    let s = signed("", |_| Err::<(), ()>(()));
    mutate(|c| c.veto(s.proofs));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn freeze() {
    let s = signed("until_ns", |r| r.u64_str());
    mutate(|c| c.freeze(need(s.value).0, s.proofs));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn begin_recovery() {
    let s = signed("recovery", |r| {
        let (mut key, mut expires) = (None, None);
        r.object(|r, k| match k {
            "new_key" => set(&mut key, read_key(r)),
            "expires_at_ns" => set(&mut expires, r.u64_str()),
            _ => Ok(false),
        })?;
        Ok((key.ok_or(())?, expires.ok_or(())?.0))
    });
    let (key, expires_at_ns) = need(s.value);
    mutate(|c| c.begin_recovery(key, expires_at_ns, s.proofs));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn cancel_recovery() {
    let s = signed("", |_| Err::<(), ()>(()));
    mutate(|c| c.cancel_recovery(s.approval, s.proofs));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn complete_recovery() {
    mutate(|c| c.complete_recovery());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn apply_guardian_change() {
    mutate(|c| c.apply_guardian_change());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn apply_upgrade() {
    rt::assert_no_deposit("apply_upgrade");
    load().apply_upgrade().as_return();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn on_release() {
    rt::assert_private("on_release");
    let hash = rt::input_bytes();
    mutate(|c| c.on_release(&hash)).as_return();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn migrate() {
    rt::assert_private("migrate");
    load();
    emit("code_upgraded", "{}");
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_policy() {
    rt::ret(load().to_json().as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_op() {
    let id = op_key(&one("op_id", |r| r.string()));
    let out = match load().recent.iter().find(|r| r.id == id) {
        Some(r) => object(|w| {
            w.key("status").str(match r.status {
                OpStatus::Pending => "Pending",
                OpStatus::Done => "Done",
                OpStatus::Failed => "Failed",
            });
            w.key("cosigned").bool(r.cosigned);
        }),
        None => String::from("null"),
    };
    rt::ret(out.as_bytes());
}

#[cfg(test)]
mod tests;
