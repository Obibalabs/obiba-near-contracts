#![cfg_attr(target_arch = "wasm32", no_std)]
extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use obiba_common::codec::{hex_decode, BorshWriter, ByteReader};
use obiba_common::entry::{args, object as event_obj, one};
use obiba_common::json::{set, Reader, Writer, R};
use obiba_common::rt::{self, require, Promise};
use obiba_common::{
    ed25519_key, emit, invoice_preimage, is_hex_id, signature_bytes, upgrade, AccountId, PublicKey, SignedInvoice, HOUR_NS,
    MAX_MEMO_LEN, MAX_TOKENS, U128, U64,
};

const TGAS: u64 = 1_000_000_000_000;
pub const MAX_FEE_BPS: u16 = 100;
pub const PAID_RETENTION_NS: u64 = 24 * HOUR_NS;
pub const MAX_MSG_LEN: usize = 1024;
pub const GAS_FT_TRANSFER: u64 = 15 * TGAS;
pub const GAS_FORWARD: u64 = 45 * TGAS;
pub const GAS_CALLBACK: u64 = 10 * TGAS;
const STATE_KEY: &[u8] = b"s";

pub enum PromiseOrValue<T> {
    Promise(Promise),
    Value(T),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaidRecord {
    pub payer: AccountId,
    pub merchant: AccountId,
    pub token: AccountId,
    pub amount: U128,
    pub fee: U128,
    pub paid_at_ns: U64,
}

impl PaidRecord {
    fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        w.short(self.payer.as_str()).short(self.merchant.as_str()).short(self.token.as_str());
        w.var(self.amount.0).var(self.fee.0).var(self.paid_at_ns.0 as u128);
        w.0
    }

    fn decode(b: &[u8]) -> Option<Self> {
        let mut r = ByteReader::new(b);
        Some(PaidRecord {
            payer: AccountId::from_trusted(r.short()?),
            merchant: AccountId::from_trusted(r.short()?),
            token: AccountId::from_trusted(r.short()?),
            amount: U128(r.var()?),
            fee: U128(r.var()?),
            paid_at_ns: U64(r.var64()?),
        })
    }

    pub fn to_json(&self) -> String {
        let mut w = Writer::new();
        w.raw("{").account("payer", &self.payer).account("merchant", &self.merchant).account("token", &self.token);
        w.u128("amount", self.amount.0).u128("fee", self.fee.0).u128("paid_at_ns", self.paid_at_ns.0 as u128).raw("}");
        w.into_string()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObibaPay {
    pub tokens: Vec<AccountId>,
    pub network_id: String,
    pub governance: AccountId,
    pub operator: Option<AccountId>,
    pub invoice_key: PublicKey,
    pub fee_bps: u16,
    pub fee_receiver: AccountId,
    pub business_treasury: AccountId,
    pub paused: bool,
    q_head: u64,
    q_tail: u64,
}

fn now() -> u64 {
    rt::now()
}

fn key(prefix: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut k = alloc::vec![prefix];
    for p in parts {
        k.extend_from_slice(p);
    }
    k
}

fn merchant_key(merchant: &AccountId) -> Vec<u8> {
    key(b'm', &[merchant.as_str().as_bytes()])
}

fn paid_key(invoice_id: &str) -> Vec<u8> {
    key(b'p', &[invoice_id.as_bytes()])
}

fn queue_key(index: u64) -> Vec<u8> {
    key(b'q', &[&index.to_le_bytes()])
}

fn owed_key(token: &AccountId, merchant: &AccountId) -> Vec<u8> {
    key(b'w', &[token.as_str().as_bytes(), b":", merchant.as_str().as_bytes()])
}

fn fee_key(token: &AccountId) -> Vec<u8> {
    key(b'f', &[token.as_str().as_bytes()])
}

fn read_u128(k: &[u8]) -> u128 {
    rt::read(k).and_then(|v| v.as_slice().try_into().ok()).map(u128::from_le_bytes).unwrap_or(0)
}

fn write_u128(k: &[u8], v: u128) {
    if v == 0 {
        rt::remove(k);
    } else {
        rt::write(k, &v.to_le_bytes());
    }
}

fn ft_transfer(token: &AccountId, receiver: &AccountId, amount: u128, memo: &str) -> Promise {
    let mut args = Writer::new();
    args.raw("{").account("receiver_id", receiver).u128("amount", amount).key("memo").str(memo).raw("}");
    Promise::new(token).call("ft_transfer", args.0.as_bytes(), 1, GAS_FT_TRANSFER)
}

fn forward_args(token: &AccountId, merchant: &AccountId, amount: u128, invoice_id: &str) -> Vec<u8> {
    let mut w = BorshWriter::new();
    w.str(token.as_str()).str(merchant.as_str()).u128(amount).str(invoice_id);
    w.0
}

impl ObibaPay {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tokens: Vec<AccountId>,
        network_id: String,
        governance: AccountId,
        operator: AccountId,
        invoice_key: PublicKey,
        fee_bps: u16,
        fee_receiver: AccountId,
        business_treasury: AccountId,
    ) -> Self {
        let me = rt::current_account();
        require(fee_bps <= MAX_FEE_BPS, "ERR_FEE_TOO_HIGH");
        require(ed25519_key(&invoice_key).is_some(), "ERR_KEY_NOT_ED25519");
        require(!network_id.is_empty() && network_id.len() <= 16, "ERR_NETWORK_ID");
        require(governance != me && business_treasury != me && fee_receiver != me, "ERR_SELF_REFERENCE");
        require(!tokens.is_empty() && tokens.len() <= MAX_TOKENS, "ERR_TOKEN_COUNT");
        require(tokens.iter().enumerate().all(|(i, t)| *t != me && !tokens[..i].contains(t)), "ERR_TOKEN_DUPLICATE");
        Self {
            tokens,
            network_id,
            governance,
            operator: Some(operator),
            invoice_key,
            fee_bps,
            fee_receiver,
            business_treasury,
            paused: false,
            q_head: 0,
            q_tail: 0,
        }
    }

    pub fn on_forward(&mut self, token: AccountId, merchant: AccountId, amount: U128, invoice_id: String) {
        require(rt::results_count() == 1, "ERR_NOT_A_CALLBACK");
        let used = match rt::result_bounded(0, 64) {
            Err(_) => 0,
            Ok(b) => Reader::new(&b).u128_str().map_or(amount.0, |v| v.0.min(amount.0)),
        };
        let unpaid = amount.0 - used;
        if unpaid > 0 {
            let k = owed_key(&token, &merchant);
            let owed = read_u128(&k);
            write_u128(&k, owed.checked_add(unpaid).unwrap_or_else(|| rt::panic_str("owed overflow")));
            emit("forward_failed", &event_obj(|w| {
                w.account("token", &token).account("merchant", &merchant).u128("amount", unpaid).key("invoice_id").str(&invoice_id);
            }));
        }
    }

    pub fn retry_owed(&mut self, merchant: AccountId, token: AccountId) -> Promise {
        let k = owed_key(&token, &merchant);
        let amount = read_u128(&k);
        rt::remove(&k);
        require(amount > 0, "ERR_NOTHING_OWED");
        emit("owed_retry", &event_obj(|w| {
            w.account("token", &token).account("merchant", &merchant).u128("amount", amount);
        }));
        self.forward(token, merchant, amount, "retry")
    }

    pub fn add_token(&mut self, token: AccountId) {
        self.assert_governance();
        require(token != rt::current_account(), "ERR_SELF_TOKEN");
        require(!self.tokens.contains(&token), "ERR_TOKEN_EXISTS");
        require(self.tokens.len() < MAX_TOKENS, "ERR_TOKEN_COUNT");
        emit("token_enabled", &event_obj(|w| {
            w.account("token", &token);
        }));
        self.tokens.push(token);
    }

    pub fn disable_token(&mut self, token: AccountId) {
        self.assert_governance();
        self.tokens.retain(|t| *t != token);
        emit("token_disabled", &event_obj(|w| {
            w.account("token", &token);
        }));
    }

    pub fn pause(&mut self) {
        self.assert_governance();
        self.paused = true;
        emit("paused", "{}");
    }

    pub fn unpause(&mut self) {
        self.assert_governance();
        self.paused = false;
        emit("unpaused", "{}");
    }

    pub fn register_merchant(&mut self, merchant: AccountId) {
        rt::assert_no_deposit("register_merchant");
        require(self.operator.as_ref() == Some(&rt::predecessor()), "ERR_NOT_OPERATOR");
        require(is_hex_id(merchant.as_str()), "ERR_BUSINESS_ID");
        rt::write(&merchant_key(&merchant), b"");
        emit("merchant_registered", &event_obj(|w| {
            w.account("merchant", &merchant);
        }));
    }

    pub fn unregister_merchant(&mut self, merchant: AccountId) {
        self.assert_governance();
        rt::remove(&merchant_key(&merchant));
        emit("merchant_unregistered", &event_obj(|w| {
            w.account("merchant", &merchant);
        }));
    }

    pub fn set_operator(&mut self, operator: Option<AccountId>) {
        self.assert_governance();
        self.operator = operator;
        emit("operator_changed", "{}");
    }

    pub fn set_fee(&mut self, fee_bps: u16) {
        self.assert_governance();
        require(fee_bps <= MAX_FEE_BPS, "ERR_FEE_TOO_HIGH");
        self.fee_bps = fee_bps;
        emit("fee_changed", &event_obj(|w| {
            w.key("fee_bps").uint(fee_bps as u128);
        }));
    }

    pub fn set_invoice_key(&mut self, invoice_key: PublicKey) {
        self.assert_governance();
        require(ed25519_key(&invoice_key).is_some(), "ERR_KEY_NOT_ED25519");
        emit("invoice_key_changed", &event_obj(|w| {
            w.pk("invoice_key", &invoice_key);
        }));
        self.invoice_key = invoice_key;
    }

    pub fn set_fee_receiver(&mut self, fee_receiver: AccountId) {
        self.assert_governance();
        require(fee_receiver != rt::current_account(), "ERR_SELF_REFERENCE");
        emit("fee_receiver_changed", &event_obj(|w| {
            w.account("fee_receiver", &fee_receiver);
        }));
        self.fee_receiver = fee_receiver;
    }

    pub fn withdraw_fees(&mut self, token: AccountId, amount: U128) -> Promise {
        self.assert_governance();
        let k = fee_key(&token);
        let accrued = read_u128(&k);
        require(amount.0 > 0 && amount.0 <= accrued, "ERR_FEE_AMOUNT");
        write_u128(&k, accrued - amount.0);
        emit("fees_withdrawn", &event_obj(|w| {
            w.account("token", &token).u128("amount", amount.0).account("fee_receiver", &self.fee_receiver);
        }));
        let mut cb = BorshWriter::new();
        cb.str(token.as_str()).u128(amount.0);
        ft_transfer(&token, &self.fee_receiver, amount.0, "obiba:fees")
            .then(&rt::current_account())
            .call("on_fee_withdraw", &cb.0, 0, GAS_CALLBACK)
    }

    pub fn on_fee_withdraw(&mut self, token: AccountId, amount: U128) {
        require(rt::results_count() == 1, "ERR_NOT_A_CALLBACK");
        if rt::result_bounded(0, 0).is_err() {
            let k = fee_key(&token);
            let accrued = read_u128(&k);
            write_u128(&k, accrued.checked_add(amount.0).unwrap_or_else(|| rt::panic_str("fee overflow")));
            emit("fee_withdraw_failed", &event_obj(|w| {
                w.account("token", &token).u128("amount", amount.0);
            }));
        }
    }

    pub fn prune(&mut self, max: u32) -> u32 {
        let t = now();
        let mut removed = 0;
        for _ in 0..max.min(100) {
            if self.q_head >= self.q_tail {
                break;
            }
            let qk = queue_key(self.q_head);
            let Some(entry) = rt::read(&qk) else {
                self.q_head += 1;
                continue;
            };
            let mut r = ByteReader::new(&entry);
            let (Some(after), Some(id)) = (r.u64(), r.string()) else {
                self.q_head += 1;
                continue;
            };
            if after > t {
                break;
            }
            rt::remove(&qk);
            rt::remove(&paid_key(&id));
            self.q_head += 1;
            removed += 1;
        }
        removed
    }

    pub fn to_json(&self) -> String {
        event_obj(|w| {
            w.key("tokens").raw("[");
            for t in &self.tokens {
                w.item().str(t.as_str());
            }
            w.raw("]").key("network_id").str(&self.network_id).account("governance", &self.governance).key("operator");
            match &self.operator {
                Some(o) => w.str(o.as_str()),
                None => w.null(),
            };
            w.pk("invoice_key", &self.invoice_key).key("fee_bps").uint(self.fee_bps as u128);
            w.account("fee_receiver", &self.fee_receiver).account("business_treasury", &self.business_treasury);
            w.key("paused").bool(self.paused).key("invoice_payer_binding").bool(true);
        })
    }

    pub fn get_paid(&self, invoice_id: String) -> Option<PaidRecord> {
        rt::read(&paid_key(&invoice_id)).and_then(|b| PaidRecord::decode(&b))
    }

    pub fn get_owed(&self, merchant: AccountId, token: AccountId) -> U128 {
        U128(read_u128(&owed_key(&token, &merchant)))
    }

    pub fn get_accrued_fees(&self, token: AccountId) -> U128 {
        U128(read_u128(&fee_key(&token)))
    }

    pub fn is_merchant(&self, account: AccountId) -> bool {
        rt::has(&merchant_key(&account))
    }

    pub fn ft_on_transfer(&mut self, sender_id: AccountId, amount: U128, msg: String) -> PromiseOrValue<U128> {
        let token = rt::predecessor();
        require(self.tokens.contains(&token), "ERR_TOKEN_NOT_ACCEPTED");
        match self.check_invoice(&token, &sender_id, &amount, &msg) {
            Err(reason) => {
                emit("invoice_rejected", &event_obj(|w| {
                    w.account("payer", &sender_id).u128("amount", amount.0).key("reason").str(reason);
                }));
                PromiseOrValue::Value(amount)
            }
            Ok(signed) => {
                let invoice = signed.invoice;
                let fee = amount.0.checked_mul(u128::from(invoice.fee_bps)).unwrap_or_else(|| rt::panic_str("fee overflow")) / 10_000;
                let net = amount.0 - fee;
                let record = PaidRecord {
                    payer: sender_id.clone(),
                    merchant: invoice.merchant.clone(),
                    token: token.clone(),
                    amount,
                    fee: U128(fee),
                    paid_at_ns: U64(now()),
                };
                rt::write(&paid_key(&invoice.invoice_id), &record.encode());
                let mut entry = BorshWriter::new();
                entry.u64(invoice.expires_at_ns.0 + PAID_RETENTION_NS).str(&invoice.invoice_id);
                rt::write(&queue_key(self.q_tail), &entry.0);
                self.q_tail += 1;
                let fk = fee_key(&token);
                let accrued = read_u128(&fk);
                write_u128(&fk, accrued.checked_add(fee).unwrap_or_else(|| rt::panic_str("fee overflow")));
                emit("invoice_paid", &event_obj(|w| {
                    w.key("invoice_id").str(&invoice.invoice_id).account("payer", &sender_id).account("merchant", &invoice.merchant);
                    w.account("token", &token).u128("amount", amount.0).u128("fee", fee);
                }));
                if net > 0 {
                    self.forward(token, invoice.merchant, net, &invoice.invoice_id).detach();
                }
                PromiseOrValue::Value(U128(0))
            }
        }
    }

    fn assert_governance(&self) {
        rt::assert_one_yocto();
        require(rt::predecessor() == self.governance, "ERR_NOT_GOVERNANCE");
    }

    fn check_invoice(&self, token: &AccountId, payer: &AccountId, amount: &U128, msg: &str) -> Result<SignedInvoice, &'static str> {
        if self.paused {
            return Err("paused");
        }
        if msg.len() > MAX_MSG_LEN {
            return Err("msg_too_long");
        }
        let signed = SignedInvoice::parse(msg.as_bytes()).map_err(|_| "msg_invalid")?;
        let invoice = &signed.invoice;
        if invoice.payer.as_ref().is_some_and(|allowed| allowed != payer) {
            return Err("payer_mismatch");
        }
        if !is_hex_id(&invoice.invoice_id) {
            return Err("invoice_id_invalid");
        }
        if invoice.reference.as_ref().is_some_and(|r| r.len() > MAX_MEMO_LEN) {
            return Err("reference_too_long");
        }
        let signature = signature_bytes(&signed.signature).ok_or("signature_invalid")?;
        let key = ed25519_key(&self.invoice_key).ok_or("key_invalid")?;
        let digest = rt::sha256_array(&invoice_preimage(&self.network_id, &rt::current_account(), invoice));
        if !rt::verify_ed25519(&signature, &digest, &key) {
            return Err("signature_invalid");
        }
        if !rt::has(&merchant_key(&invoice.merchant)) {
            return Err("merchant_not_registered");
        }
        if now() >= invoice.expires_at_ns.0 {
            return Err("expired");
        }
        if rt::has(&paid_key(&invoice.invoice_id)) {
            return Err("already_paid");
        }
        if invoice.token != *token {
            return Err("token_mismatch");
        }
        if invoice.amount != *amount {
            return Err("amount_mismatch");
        }
        if invoice.fee_bps > MAX_FEE_BPS {
            return Err("fee_too_high");
        }
        Ok(signed)
    }

    fn forward(&self, token: AccountId, merchant: AccountId, amount: u128, invoice_id: &str) -> Promise {
        let mut memo = String::from("obiba-invoice:");
        memo.push_str(invoice_id);
        let mut msg = String::from("business:");
        msg.push_str(merchant.as_str());
        let mut a = Writer::new();
        a.raw("{").account("receiver_id", &self.business_treasury).u128("amount", amount).key("memo").str(&memo).key("msg").str(&msg).raw("}");
        Promise::new(&token)
            .call("ft_transfer_call", a.0.as_bytes(), 1, GAS_FORWARD)
            .then(&rt::current_account())
            .call("on_forward", &forward_args(&token, &merchant, amount, invoice_id), 0, GAS_CALLBACK)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = BorshWriter::new();
        w.var(self.tokens.len() as u128);
        for t in &self.tokens {
            w.short(t.as_str());
        }
        w.short(&self.network_id).short(self.governance.as_str());
        match &self.operator {
            Some(o) => w.u8(1).short(o.as_str()),
            None => w.u8(0),
        };
        w.bytes(self.invoice_key.as_bytes()).u16(self.fee_bps);
        w.short(self.fee_receiver.as_str()).short(self.business_treasury.as_str());
        w.u8(self.paused as u8).u64(self.q_head).u64(self.q_tail);
        w.0
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        let mut r = ByteReader::new(b);
        let mut tokens = Vec::new();
        for _ in 0..r.var()? {
            tokens.push(AccountId::from_trusted(r.short()?));
        }
        let v = Self {
            tokens,
            network_id: r.short()?,
            governance: AccountId::from_trusted(r.short()?),
            operator: match r.u8()? {
                0 => None,
                _ => Some(AccountId::from_trusted(r.short()?)),
            },
            invoice_key: PublicKey::from_bytes(r.bytes()?)?,
            fee_bps: u16::from_le_bytes(r.take(2)?.try_into().ok()?),
            fee_receiver: AccountId::from_trusted(r.short()?),
            business_treasury: AccountId::from_trusted(r.short()?),
            paused: r.bool()?,
            q_head: r.u64()?,
            q_tail: r.u64()?,
        };
        r.done().then_some(v)
    }
}

fn load() -> ObibaPay {
    let bytes = rt::read(STATE_KEY).unwrap_or_else(|| rt::panic_str("The contract is not initialized"));
    ObibaPay::decode(&bytes).unwrap_or_else(|| rt::panic_str("ERR_STATE"))
}

fn save(c: &ObibaPay) {
    rt::write(STATE_KEY, &c.encode());
}

fn two<A, B>(fa: &str, a: impl Fn(&mut Reader) -> R<A>, fb: &str, b: impl Fn(&mut Reader) -> R<B>) -> (A, B) {
    args(|r| {
        let (mut va, mut vb) = (None, None);
        r.object(|r, k| {
            if k == fa {
                set(&mut va, a(r))
            } else if k == fb {
                set(&mut vb, b(r))
            } else {
                Ok(false)
            }
        })?;
        Ok((va.ok_or(())?, vb.ok_or(())?))
    })
}

fn mutate<T>(method: &str, payable: bool, f: impl FnOnce(&mut ObibaPay) -> T) -> T {
    if !payable {
        rt::assert_no_deposit(method);
    }
    let mut c = load();
    let out = f(&mut c);
    save(&c);
    out
}

fn account(r: &mut Reader) -> R<AccountId> {
    r.account()
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn new() {
    rt::assert_private("new");
    rt::assert_no_deposit("new");
    require(!rt::has(STATE_KEY), "The contract has already been initialized");
    let c = args(|r| {
        let (mut tokens, mut network, mut governance, mut operator, mut key, mut fee, mut receiver, mut treasury) =
            (None, None, None, None, None, None, None, None);
        r.object(|r, k| match k {
            "tokens" => {
                let mut list = Vec::new();
                let res = r.array(|r| {
                    list.push(r.account()?);
                    Ok(())
                });
                set(&mut tokens, res.map(|_| list))
            }
            "network_id" => set(&mut network, r.string()),
            "governance" => set(&mut governance, r.account()),
            "operator" => set(&mut operator, r.account()),
            "invoice_key" => set(&mut key, r.public_key()),
            "fee_bps" => set(&mut fee, r.uint(u16::MAX as u128).map(|v| v as u16)),
            "fee_receiver" => set(&mut receiver, r.account()),
            "business_treasury" => set(&mut treasury, r.account()),
            _ => Ok(false),
        })?;
        Ok(ObibaPay::new(
            tokens.ok_or(())?,
            network.ok_or(())?,
            governance.ok_or(())?,
            operator.ok_or(())?,
            key.ok_or(())?,
            fee.ok_or(())?,
            receiver.ok_or(())?,
            treasury.ok_or(())?,
        ))
    });
    save(&c);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn on_forward() {
    rt::assert_private("on_forward");
    let input = rt::input_bytes();
    let mut r = ByteReader::new(&input);
    let parsed = (|| {
        let token = AccountId::parse_str(&r.string()?)?;
        let merchant = AccountId::parse_str(&r.string()?)?;
        let amount = r.u128()?;
        let id = r.string()?;
        r.done().then_some((token, merchant, amount, id))
    })();
    let (token, merchant, amount, id) = parsed.unwrap_or_else(|| rt::bad_args());
    mutate("on_forward", false, |c| c.on_forward(token, merchant, U128(amount), id));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn on_fee_withdraw() {
    rt::assert_private("on_fee_withdraw");
    let input = rt::input_bytes();
    let mut r = ByteReader::new(&input);
    let parsed = (|| {
        let token = AccountId::parse_str(&r.string()?)?;
        let amount = r.u128()?;
        r.done().then_some((token, amount))
    })();
    let (token, amount) = parsed.unwrap_or_else(|| rt::bad_args());
    mutate("on_fee_withdraw", false, |c| c.on_fee_withdraw(token, U128(amount)));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn retry_owed() {
    let (merchant, token) = two("merchant", account, "token", account);
    mutate("retry_owed", false, |c| c.retry_owed(merchant, token)).as_return();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn add_token() {
    let token = one("token", account);
    mutate("add_token", true, |c| c.add_token(token));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn disable_token() {
    let token = one("token", account);
    mutate("disable_token", true, |c| c.disable_token(token));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn pause() {
    mutate("pause", true, |c| c.pause());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn unpause() {
    mutate("unpause", true, |c| c.unpause());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn register_merchant() {
    let merchant = one("merchant", account);
    mutate("register_merchant", false, |c| c.register_merchant(merchant));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn unregister_merchant() {
    let merchant = one("merchant", account);
    mutate("unregister_merchant", true, |c| c.unregister_merchant(merchant));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn set_operator() {
    let operator = one("operator", account);
    mutate("set_operator", true, |c| c.set_operator(Some(operator)));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn remove_operator() {
    mutate("remove_operator", true, |c| c.set_operator(None));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn set_fee() {
    let fee = one("fee_bps", |r| r.uint(u16::MAX as u128).map(|v| v as u16));
    mutate("set_fee", true, |c| c.set_fee(fee));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn set_invoice_key() {
    let key = one("invoice_key", |r| r.public_key());
    mutate("set_invoice_key", true, |c| c.set_invoice_key(key));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn set_fee_receiver() {
    let receiver = one("fee_receiver", account);
    mutate("set_fee_receiver", true, |c| c.set_fee_receiver(receiver));
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn approve_code() {
    let hash = one("code_hash", |r| hex_decode(&r.string()?).and_then(|b| b.as_slice().try_into().ok()).ok_or(()));
    load().assert_governance();
    upgrade::approve(hash);
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn revoke_code() {
    load().assert_governance();
    upgrade::revoke();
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
pub extern "C-unwind" fn withdraw_fees() {
    let (token, amount) = two("token", account, "amount", |r| r.u128_str());
    mutate("withdraw_fees", true, |c| c.withdraw_fees(token, amount)).as_return();
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn prune() {
    let max = one("max", |r| r.uint(u32::MAX as u128).map(|v| v as u32));
    let removed = mutate("prune", false, |c| c.prune(max));
    let mut w = Writer::new();
    w.uint(removed as u128);
    rt::ret(w.0.as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn ft_on_transfer() {
    let (sender, amount, msg) = args(|r| {
        let (mut sender, mut amount, mut msg) = (None, None, None);
        r.object(|r, k| match k {
            "sender_id" => set(&mut sender, r.account()),
            "amount" => set(&mut amount, r.u128_str()),
            "msg" => set(&mut msg, r.string()),
            _ => Ok(false),
        })?;
        Ok((sender.ok_or(())?, amount.ok_or(())?, msg.ok_or(())?))
    });
    match mutate("ft_on_transfer", false, |c| c.ft_on_transfer(sender, amount, msg)) {
        PromiseOrValue::Promise(p) => p.as_return(),
        PromiseOrValue::Value(v) => {
            let mut w = Writer::new();
            w.quoted(v.0);
            rt::ret(w.0.as_bytes());
        }
    }
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_config() {
    rt::ret(load().to_json().as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_paid() {
    let id = one("invoice_id", |r| r.string());
    let out = load().get_paid(id).map(|p| p.to_json()).unwrap_or_else(|| String::from("null"));
    rt::ret(out.as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_owed() {
    let (merchant, token) = two("merchant", account, "token", account);
    let mut w = Writer::new();
    w.quoted(load().get_owed(merchant, token).0);
    rt::ret(w.0.as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn get_accrued_fees() {
    let token = one("token", account);
    let mut w = Writer::new();
    w.quoted(load().get_accrued_fees(token).0);
    rt::ret(w.0.as_bytes());
}

#[cfg_attr(target_arch = "wasm32", no_mangle)]
pub extern "C-unwind" fn is_merchant() {
    let a = one("account", account);
    let mut w = Writer::new();
    w.bool(load().is_merchant(a));
    rt::ret(w.0.as_bytes());
}

#[cfg(test)]
mod tests;
