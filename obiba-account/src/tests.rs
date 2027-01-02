use super::*;
use base64::Engine;
use ed25519_dalek::Signer;
use near_sdk::mock::MockAction;
use near_sdk::test_utils::{get_created_receipts, get_logs, VMContextBuilder};
use near_sdk::{testing_env, NearToken, PromiseResult, RuntimeFeesConfig};
use obiba_common::{Invoice, U128};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use sha2::{Digest, Sha256};
use std::panic::{catch_unwind, AssertUnwindSafe};

const T0: u64 = 1_800_000_000 * 1_000_000_000;
const RP: &str = "app.obibajk.com";
const ME: &str = "u-1.obiba.near";
const USDC: &str = "17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1";
const LIMIT: u128 = 50_000_000;

fn id(s: &str) -> AccountId {
    s.parse().unwrap()
}

fn context(who: &str, ts: u64, deposit: u128, input: &str) -> near_sdk::VMContext {
    let mut b = VMContextBuilder::new();
    b.current_account_id(ME.parse().unwrap())
        .predecessor_account_id(who.parse().unwrap())
        .signer_account_id(who.parse().unwrap())
        .block_timestamp(ts)
        .attached_deposit(NearToken::from_yoctonear(deposit))
        .account_balance(NearToken::from_near(5));
    let mut c = b.build();
    c.input = input.as_bytes().to_vec().into();
    c
}

fn at(ts: u64) {
    testing_env!(context("relay.near", ts, 0, ""));
}

fn result(ts: u64, r: PromiseResult) {
    testing_env!(context(ME, ts, 0, ""), near_sdk::test_vm_config(), RuntimeFeesConfig::test(), Default::default(), vec![r]);
}

fn ed(n: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[n; 32])
}

fn edk(n: u8) -> [u8; 32] {
    ed(n).verifying_key().to_bytes()
}

fn passkey(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

fn pk(n: u8) -> PasskeyKey {
    passkey(n).verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap()
}

fn tap_from(n: u8, digest: &[u8; 32], origin: &str, flags: u8) -> Assertion {
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    let client_data = format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#).into_bytes();
    let mut authenticator_data = Sha256::digest(RP).to_vec();
    authenticator_data.extend_from_slice(&[flags, 0, 0, 0, 0]);
    let mut m = authenticator_data.clone();
    m.extend_from_slice(&Sha256::digest(&client_data));
    let signature: Signature = passkey(n).sign_prehash(&Sha256::digest(&m)).unwrap();
    Assertion { key: pk(n), authenticator_data, client_data, signature: signature.to_bytes().into() }
}

fn tap(n: u8, digest: &[u8; 32]) -> Assertion {
    tap_from(n, digest, "https://app.obibajk.com", 0x1d)
}

fn sign(role: u8, n: u8, digest: &[u8; 32]) -> (u8, Base64VecU8) {
    (role, Base64VecU8(ed(n).sign(digest).to_bytes().to_vec()))
}

const TEAM: [u8; 2] = [2, 21];

fn quorum(signers: [Option<u8>; 2], digest: &[u8; 32]) -> Option<QuorumProof> {
    Some(QuorumProof { keys: TEAM.map(edk), sigs: signers.map(|n| n.map(|n| sign(0, n, digest).1)) })
}

fn proofs(roles: &[u8], digest: &[u8; 32]) -> Proofs {
    let single = roles.iter().filter(|r| **r != DESKS).map(|r| sign(*r, *r, digest)).collect();
    Proofs(single, roles.contains(&DESKS).then(|| quorum([Some(2), Some(21)], digest)).flatten())
}

fn init(daily: u128) -> ObibaAccount {
    ObibaAccount {
        tokens: vec![(id(USDC), 6)],
        pay_contract: id("pay.obiba.near"),
        intents: id("intents.near"),
        governance: id("gov.obiba.near"),
        network_id: "mainnet".into(),
        rp_id: RP.into(),
        guardian: edk(GUARDIAN),
        desks: set_hash(&TEAM.map(edk)),
        recovery_key: None,
        nonce: 0,
        change_nonce: 0,
        passkeys: vec![pk(10)],
        limits: Limits { daily, max_op: None },
        pending_limits: None,
        window: SpendWindow::default(),
        recent: vec![],
        frozen_until_ns: 0,
        last_freeze_ns: 0,
        recovery: None,
        last_dispute_ns: 0,
        guardian_change: None,
        upgrade: None,
    }
}

fn setup() -> ObibaAccount {
    testing_env!(context("obiba.near", T0, 0, ""));
    let c = init(LIMIT).check();
    at(T0);
    c
}

fn op(n: u8, amount: u128, ts: u64) -> Op {
    Op {
        op_id: format!("{n:032x}"),
        kind: OpKind::Transfer,
        token: id(USDC),
        receiver: id("alice.near"),
        amount: U128(amount),
        expires_at_ns: U64(ts + 600 * SEC_NS),
        memo: None,
    }
}

fn pay(c: &mut ObibaAccount, op: &Op, roles: &[u8]) {
    let d = c.digest(Purpose::Payment, &payment_payload(op, None));
    let _ = c.execute(op.clone(), None, tap(10, &d), proofs(roles, &d));
}

fn invoice(n: u8, amount: u128) -> SignedInvoice {
    SignedInvoice {
        invoice: Invoice {
            invoice_id: format!("{n:032x}"),
            merchant: id("cafe0000000000000000000000000001"),
            token: id(USDC),
            amount: U128(amount),
            fee_bps: 100,
            expires_at_ns: U64(T0 + HOUR_NS),
            reference: None,
            payer: None,
        },
        signature: Base64VecU8(vec![1; 64]),
    }
}

fn invoice_op(i: &SignedInvoice) -> Op {
    let mut o = op(1, i.invoice.amount.0, T0);
    o.kind = OpKind::PayInvoice;
    o.receiver = id("pay.obiba.near");
    o.memo = Some(i.invoice.invoice_id.clone());
    o
}

fn invoice_digest(c: &ObibaAccount, o: &Op, i: &SignedInvoice) -> [u8; 32] {
    let hash = Sha256::digest(invoice_preimage("mainnet", &id("pay.obiba.near"), &i.invoice)).into();
    c.digest(Purpose::Payment, &payment_payload(o, Some(hash)))
}

fn change(c: &mut ObibaAccount, x: Change, roles: &[u8]) {
    let d = c.digest(Purpose::Change, &change_payload(c.change_nonce, &x));
    c.change(x, tap(10, &d), proofs(roles, &d));
}

fn recover(c: &mut ObibaAccount, new: u8, roles: &[u8]) {
    let d = c.digest(Purpose::BeginRecovery, &recovery_payload(c.nonce, &pk(new), rt::now() + DAY_NS));
    c.begin_recovery(pk(new), rt::now() + DAY_NS, proofs(roles, &d));
}

fn dispute(c: &mut ObibaAccount, phone: Option<u8>, roles: &[u8]) {
    let new = c.recovery.as_ref().unwrap().new_key;
    let d = c.digest(Purpose::CancelRecovery, &passkey_payload(c.nonce, &new));
    let mut trial = c.clone();
    trial.cancel_recovery(phone.map(|n| tap(n, &d)), proofs(roles, &d));
    *c = trial;
}

fn callback(o: &Op, usd: u128) -> OpCallback {
    OpCallback {
        op_id: o.op_id.clone(),
        kind: o.kind,
        token: o.token.clone(),
        amount: o.amount.0,
        counted_usd: usd,
        decimals: 6,
        spent_hour: SpendWindow::hour_of(T0),
        cosigned: false,
    }
}

fn sent() -> Vec<(String, String, String)> {
    let mut out = vec![];
    for r in get_created_receipts() {
        for a in r.actions {
            if let MockAction::FunctionCallWeight { method_name, args, .. } = a {
                out.push((r.receiver_id.to_string(), String::from_utf8(method_name).unwrap(), String::from_utf8_lossy(&args).into_owned()));
            }
        }
    }
    out
}

fn fails(expected: &str, f: impl FnOnce()) {
    let e = catch_unwind(AssertUnwindSafe(f)).expect_err(expected);
    let text = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
    assert!(text.contains(expected), "expected {expected}, got {text}");
}

#[test]
fn a_payment_needs_the_customers_passkey() {
    let mut c = setup();
    let o = op(1, 10_000_000, T0);
    let d = c.digest(Purpose::Payment, &payment_payload(&o, None));
    for (approval, error) in [
        (tap(11, &d), "ERR_UNKNOWN_PASSKEY"),
        (tap(10, &[0; 32]), "ERR_BAD_PASSKEY_SIGNATURE"),
        (tap_from(10, &d, "https://evil.com", 5), "ERR_BAD_PASSKEY_SIGNATURE"),
        (tap_from(10, &d, "https://app.obibajk.com", 1), "ERR_BAD_PASSKEY_SIGNATURE"),
        (Assertion { key: pk(10), ..tap(11, &d) }, "ERR_BAD_PASSKEY_SIGNATURE"),
    ] {
        fails(error, || drop(c.clone().execute(o.clone(), None, approval, proofs(&[1, 2], &d))));
    }
    pay(&mut c, &o, &[]);
    let s = sent();
    assert_eq!(s[0].0, USDC);
    assert_eq!(s[0].2, format!(r#"{{"receiver_id":"alice.near","amount":"10000000","memo":"obiba:{:032x}"}}"#, 1));
    assert_eq!(s[1].1, "on_op_result");
}

#[test]
fn an_approval_covers_every_detail_of_the_payment() {
    let c = setup();
    let o = op(1, 10_000_000, T0);
    let d = c.digest(Purpose::Payment, &payment_payload(&o, None));
    let changes: [fn(&mut Op); 5] = [
        |o| o.amount.0 += 1,
        |o| o.receiver = id("mallory.near"),
        |o| o.op_id = format!("{:032x}", 9),
        |o| o.memo = Some("x".into()),
        |o| o.expires_at_ns.0 += 1,
    ];
    for x in changes {
        let mut o = o.clone();
        x(&mut o);
        fails("ERR_BAD_PASSKEY_SIGNATURE", || drop(c.clone().execute(o, None, tap(10, &d), Proofs::default())));
    }
    let mut other = c.clone();
    other.network_id = "testnet".into();
    fails("ERR_BAD_PASSKEY_SIGNATURE", || drop(other.execute(o, None, tap(10, &d), Proofs::default())));
}

#[test]
fn payments_cannot_be_replayed_expired_or_malformed() {
    let mut c = setup();
    pay(&mut c, &op(1, 1, T0), &[]);
    fails("ERR_OP_REPLAY", || pay(&mut c.clone(), &op(1, 1, T0), &[]));
    let cases: [(fn(&mut Op), &str); 7] = [
        (|o| o.expires_at_ns.0 = T0, "ERR_OP_EXPIRED"),
        (|o| o.expires_at_ns.0 = T0 + MAX_OP_TTL_NS + 1, "ERR_OP_TTL"),
        (|o| o.amount.0 = 0, "ERR_ZERO_AMOUNT"),
        (|o| o.receiver = id(ME), "ERR_SELF_TRANSFER"),
        (|o| o.op_id = "zz".into(), "ERR_OP_ID"),
        (|o| o.kind = OpKind::PayInvoice, "ERR_OP_KIND"),
        (|o| o.memo = Some("m".repeat(65)), "ERR_MEMO_TOO_LONG"),
    ];
    for (x, error) in cases {
        let mut o = op(2, 1, T0);
        x(&mut o);
        fails(error, || pay(&mut c.clone(), &o, &[]));
    }
}

#[test]
fn the_guardian_is_needed_above_the_daily_limit_and_cannot_pay_alone() {
    let mut c = setup();
    pay(&mut c, &op(1, LIMIT, T0), &[]);
    let over = op(2, 1, T0);
    fails("ERR_GUARDIAN_REQUIRED", || pay(&mut c.clone(), &over, &[]));
    fails("ERR_GUARDIAN_REQUIRED", || pay(&mut c.clone(), &over, &[DESKS]));
    let d = c.digest(Purpose::Payment, &payment_payload(&over, None));
    fails("ERR_BAD_PROOF", || drop(c.clone().execute(over.clone(), None, tap(10, &d), Proofs(vec![sign(GUARDIAN, 9, &d)], None))));
    fails("ERR_UNKNOWN_PASSKEY", || drop(c.clone().execute(over.clone(), None, tap(9, &d), proofs(&[GUARDIAN, DESKS], &d))));
    pay(&mut c, &over, &[GUARDIAN]);
    at(T0 + 24 * HOUR_NS);
    pay(&mut c, &op(3, LIMIT, T0 + 24 * HOUR_NS), &[]);
}

#[test]
fn unknown_tokens_always_need_the_guardian() {
    let mut c = setup();
    let mut o = op(1, 5, T0);
    o.token = id("odd.near");
    fails("ERR_GUARDIAN_REQUIRED", || pay(&mut c.clone(), &o, &[]));
    pay(&mut c, &o, &[GUARDIAN]);
    assert_eq!(c.window.spent(), 0);
}

#[test]
fn a_failed_payment_gives_its_allowance_back_once() {
    let mut c = setup();
    let o = op(1, 40_000_000, T0);
    pay(&mut c, &o, &[]);
    assert_eq!(c.window.spent(), 40_000_000);
    result(T0, PromiseResult::Failed);
    c.on_op_result(callback(&o, 40_000_000));
    c.on_op_result(callback(&o, 40_000_000));
    assert_eq!(c.window.spent(), 0);
    assert_eq!(c.recent[0].status, OpStatus::Failed);
    at(T0);
    fails("ERR_OP_REPLAY", || pay(&mut c.clone(), &o, &[]));
    fails("ERR_NOT_A_CALLBACK", || c.on_op_result(callback(&o, 1)));
}

#[test]
fn finished_payments_are_forgotten_only_after_they_expire() {
    let mut c = setup();
    let o = op(1, 5, T0);
    pay(&mut c, &o, &[]);
    pay(&mut c, &op(2, 5, T0), &[]);
    result(T0, PromiseResult::Successful(vec![]));
    c.on_op_result(callback(&o, 5));
    let later = T0 + 601 * SEC_NS;
    at(later);
    pay(&mut c, &op(3, 5, later), &[]);
    let ids: Vec<u8> = c.recent.iter().map(|r| r.id[15]).collect();
    assert_eq!(ids, vec![2, 3]);
}

#[test]
fn an_invoice_approval_covers_the_business_and_the_fee() {
    let mut c = setup();
    let i = invoice(7, 20_000_000);
    let o = invoice_op(&i);
    let d = invoice_digest(&c, &o, &i);
    let changes: [fn(&mut Invoice); 2] = [|i| i.merchant = id("cafe0000000000000000000000000002"), |i| i.fee_bps = 0];
    for x in changes {
        let mut j = i.clone();
        x(&mut j.invoice);
        fails("ERR_BAD_PASSKEY_SIGNATURE", || drop(c.clone().execute(o.clone(), Some(j), tap(10, &d), Proofs::default())));
    }
    fails("ERR_OP_KIND", || drop(c.clone().execute(o.clone(), None, tap(10, &d), Proofs::default())));
    let cases: [(fn(&mut Invoice), &str); 4] = [
        (|i| i.amount.0 += 1, "ERR_INVOICE_AMOUNT"),
        (|i| i.invoice_id = "f".repeat(32), "ERR_INVOICE_NOT_BOUND_TO_OP"),
        (|i| i.expires_at_ns.0 = T0, "ERR_INVOICE_EXPIRED"),
        (|i| i.payer = Some(id("bob.near")), "ERR_INVOICE_PAYER"),
    ];
    for (x, error) in cases {
        let mut j = i.clone();
        x(&mut j.invoice);
        fails(error, || drop(c.clone().execute(o.clone(), Some(j), tap(10, &d), Proofs::default())));
    }
    let _ = c.execute(o.clone(), Some(i.clone()), tap(10, &d), Proofs::default());
    let call = sent().into_iter().find(|s| s.1 == "ft_transfer_call").unwrap();
    let v: serde_json::Value = serde_json::from_str(&call.2).unwrap();
    assert_eq!(v["msg"], i.to_json());
    result(T0, PromiseResult::Successful(b"\"5000000\"".to_vec()));
    c.on_op_result(callback(&o, 20_000_000));
    assert_eq!(c.window.spent(), 5_000_000);
}

#[test]
fn an_intents_deposit_goes_only_to_the_intents_contract_and_the_approved_account() {
    let mut c = setup();
    let to = "ab".repeat(32);
    let mut o = op(1, 9_000_000, T0);
    o.kind = OpKind::Deposit;
    o.memo = Some(to.clone());
    fails("ERR_RECEIVER", || pay(&mut c.clone(), &o, &[]));
    o.receiver = id("intents.near");
    for bad in [None, Some("{\"x\":1}".to_string())] {
        let mut p = o.clone();
        p.memo = bad;
        fails("ERR_DEPOSIT_ACCOUNT", || pay(&mut c.clone(), &p, &[]));
    }
    let mut p = o.clone();
    p.token = id("odd.near");
    fails("ERR_TOKEN_NOT_ENABLED", || pay(&mut c.clone(), &p, &[GUARDIAN]));
    pay(&mut c, &o, &[]);
    let v: serde_json::Value = serde_json::from_str(&sent().into_iter().find(|s| s.1 == "ft_transfer_call").unwrap().2).unwrap();
    assert_eq!((v["receiver_id"].as_str(), v["msg"].as_str()), (Some("intents.near"), Some(to.as_str())));
}

#[test]
fn limits_drop_at_once_and_rise_only_with_the_guardian_after_a_day() {
    let mut c = setup();
    change(&mut c, Change::Limits { daily: 10, max_op: Some(100) }, &[]);
    assert_eq!(c.limits, Limits { daily: 10, max_op: Some(100) });
    fails("ERR_ABOVE_MAX_OP_AMOUNT", || pay(&mut c.clone(), &op(1, 101, T0), &[GUARDIAN]));
    for raise in [Change::Limits { daily: 11, max_op: Some(100) }, Change::Limits { daily: 10, max_op: None }, Change::Limits { daily: 10, max_op: Some(101) }] {
        fails("ERR_GUARDIAN_REQUIRED", || change(&mut c.clone(), raise, &[]));
    }
    change(&mut c, Change::Limits { daily: 10, max_op: None }, &[GUARDIAN]);
    at(T0 + RAISE_DELAY_NS - 1);
    fails("ERR_ABOVE_MAX_OP_AMOUNT", || pay(&mut c.clone(), &op(1, 101, T0 + RAISE_DELAY_NS - 1), &[GUARDIAN]));
    at(T0 + RAISE_DELAY_NS);
    pay(&mut c, &op(1, 1_000_000_000_000, T0 + RAISE_DELAY_NS), &[GUARDIAN]);
}

#[test]
fn a_change_approval_cannot_be_replayed_or_altered() {
    let mut c = setup();
    let x = Change::AddPasskey(pk(11));
    let d = c.digest(Purpose::Change, &change_payload(0, &x));
    fails("ERR_BAD_PASSKEY_SIGNATURE", || c.clone().change(Change::AddPasskey(pk(12)), tap(10, &d), proofs(&[GUARDIAN], &d)));
    c.change(x, tap(10, &d), proofs(&[GUARDIAN], &d));
    change(&mut c, Change::RemovePasskey(pk(11)), &[GUARDIAN]);
    fails("ERR_BAD_PASSKEY_SIGNATURE", || c.clone().change(Change::AddPasskey(pk(11)), tap(10, &d), proofs(&[GUARDIAN], &d)));
}

#[test]
fn sensitive_changes_need_the_guardian() {
    let c = setup();
    let all = [
        Change::AddPasskey(pk(11)),
        Change::RemovePasskey(pk(10)),
        Change::AddToken(id("dai.near"), 18),
        Change::Unfreeze,
        Change::SetDesks([9, 21].map(edk)),
        Change::SetRecoveryKey(Some([9; 32])),
        Change::Upgrade([9; 32]),
    ];
    for x in all {
        fails("ERR_GUARDIAN_REQUIRED", || change(&mut c.clone(), x.clone(), &[]));
        fails("ERR_GUARDIAN_REQUIRED", || change(&mut c.clone(), x, &[DESKS]));
    }
}

#[test]
fn passkey_rules_hold() {
    let mut c = setup();
    fails("ERR_LAST_PASSKEY", || change(&mut c.clone(), Change::RemovePasskey(pk(10)), &[GUARDIAN]));
    fails("ERR_PASSKEY_EXISTS", || change(&mut c.clone(), Change::AddPasskey(pk(10)), &[GUARDIAN]));
    for n in 11..15 {
        change(&mut c, Change::AddPasskey(pk(n)), &[GUARDIAN]);
    }
    fails("ERR_TOO_MANY_PASSKEYS", || change(&mut c.clone(), Change::AddPasskey(pk(15)), &[GUARDIAN]));
}

#[test]
fn a_new_token_shares_the_same_limit() {
    let mut c = setup();
    change(&mut c, Change::AddToken(id("dai.near"), 18), &[GUARDIAN]);
    let mut o = op(1, 50_000_000_000_000_000_001, T0);
    o.token = id("dai.near");
    fails("ERR_GUARDIAN_REQUIRED", || pay(&mut c.clone(), &o, &[]));
    o.amount.0 -= 1;
    pay(&mut c, &o, &[]);
    fails("ERR_GUARDIAN_REQUIRED", || pay(&mut c.clone(), &op(2, 1, T0), &[]));
    change(&mut c, Change::RemoveToken(id("dai.near")), &[]);
    assert_eq!(c.tokens.len(), 1);
}

#[test]
fn no_single_party_can_start_a_recovery() {
    let mut c = setup();
    for role in [GUARDIAN, DESKS] {
        fails("ERR_TWO_PROOFS_REQUIRED", || recover(&mut c.clone(), 50, &[role]));
    }
    fails("ERR_BAD_PROOF", || recover(&mut c.clone(), 50, &[GUARDIAN, RECOVERY_KEY]));
    let d = c.digest(Purpose::BeginRecovery, &recovery_payload(0, &pk(50), rt::now() + DAY_NS));
    let twice = Proofs(vec![sign(GUARDIAN, GUARDIAN, &d), sign(GUARDIAN, GUARDIAN, &d)], None);
    fails("ERR_TWO_PROOFS_REQUIRED", || c.clone().begin_recovery(pk(50), rt::now() + DAY_NS, twice));
    fails("ERR_BAD_PROOF", || c.clone().begin_recovery(pk(50), rt::now() + DAY_NS, Proofs(vec![sign(GUARDIAN, GUARDIAN, &d)], quorum([Some(2), Some(GUARDIAN)], &d))));
    change(&mut c, Change::SetRecoveryKey(Some(edk(RECOVERY_KEY))), &[GUARDIAN]);
    fails("ERR_TWO_PROOFS_REQUIRED", || recover(&mut c.clone(), 50, &[RECOVERY_KEY]));
    for pair in [[GUARDIAN, DESKS], [GUARDIAN, RECOVERY_KEY], [DESKS, RECOVERY_KEY]] {
        recover(&mut c.clone(), 50, &pair);
    }
}

#[test]
fn recovery_replaces_every_passkey_and_clears_what_a_thief_left_waiting() {
    let mut c = setup();
    change(&mut c, Change::AddPasskey(pk(11)), &[GUARDIAN]);
    change(&mut c, Change::Limits { daily: LIMIT * 9, max_op: None }, &[GUARDIAN]);
    change(&mut c, Change::SetGuardian([66; 32]), &[]);
    change(&mut c, Change::Upgrade([66; 32]), &[GUARDIAN]);
    recover(&mut c, 50, &[GUARDIAN, DESKS]);
    at(T0 + RECOVERY_DELAY_NS - 1);
    fails("ERR_RECOVERY_NOT_READY", || c.clone().complete_recovery());
    at(T0 + RECOVERY_DELAY_NS);
    c.complete_recovery();
    assert_eq!(c.passkeys, vec![pk(50)]);
    assert!(c.pending_limits.is_none() && c.guardian_change.is_none() && c.upgrade.is_none());
    at(T0 + 30 * DAY_NS);
    fails("ERR_NO_GUARDIAN_CHANGE", || c.clone().apply_guardian_change());
    fails("ERR_NO_UPGRADE", || drop(c.apply_upgrade()));
    fails("ERR_UNKNOWN_PASSKEY", || pay(&mut c.clone(), &op(1, 1, T0 + 30 * DAY_NS), &[]));
}

#[test]
fn the_customer_can_stop_a_false_recovery_alone() {
    let mut c = setup();
    recover(&mut c, 50, &[GUARDIAN, DESKS]);
    dispute(&mut c, Some(10), &[]);
    at(T0 + RECOVERY_DELAY_NS);
    fails("ERR_NO_RECOVERY", || c.clone().complete_recovery());
    pay(&mut c, &op(1, 1, T0 + RECOVERY_DELAY_NS), &[]);
}

#[test]
fn a_stolen_phone_cannot_keep_blocking_recovery() {
    let mut c = setup();
    recover(&mut c, 50, &[GUARDIAN, DESKS]);
    dispute(&mut c, Some(10), &[]);
    recover(&mut c, 50, &[GUARDIAN, DESKS]);
    fails("ERR_DISPUTE_NEEDS_SECOND_PARTY", || dispute(&mut c, Some(10), &[]));
    for x in [Change::SetGuardian([66; 32]), Change::Limits { daily: LIMIT * 2, max_op: None }, Change::AddPasskey(pk(66)), Change::RemovePasskey(pk(10))] {
        fails("ERR_RECOVERY_ACTIVE", || change(&mut c.clone(), x, &[GUARDIAN]));
    }
    fails("ERR_RECOVERY_ACTIVE", || pay(&mut c.clone(), &op(1, 1, T0), &[GUARDIAN]));
    at(T0 + REPEAT_RECOVERY_DELAY_NS - 1);
    fails("ERR_RECOVERY_NOT_READY", || c.clone().complete_recovery());
    at(T0 + REPEAT_RECOVERY_DELAY_NS);
    c.complete_recovery();
    assert_eq!(c.passkeys, vec![pk(50)]);
}

#[test]
fn a_second_recovery_is_stopped_by_the_customer_with_an_independent_party() {
    let mut c = setup();
    recover(&mut c, 50, &[GUARDIAN, DESKS]);
    dispute(&mut c, Some(10), &[]);
    recover(&mut c, 50, &[GUARDIAN, DESKS]);
    for one in [GUARDIAN, DESKS] {
        fails("ERR_DISPUTE_NEEDS_SECOND_PARTY", || dispute(&mut c, None, &[one]));
    }
    dispute(&mut c, Some(10), &[DESKS]);
    assert!(c.recovery.is_none());
}

#[test]
fn a_recovery_cannot_be_replayed_after_it_was_cancelled() {
    let mut c = setup();
    let d = c.digest(Purpose::BeginRecovery, &recovery_payload(0, &pk(50), rt::now() + DAY_NS));
    c.begin_recovery(pk(50), rt::now() + DAY_NS, proofs(&[GUARDIAN, DESKS], &d));
    dispute(&mut c, Some(10), &[]);
    fails("ERR_BAD_PROOF", || c.clone().begin_recovery(pk(50), rt::now() + DAY_NS, proofs(&[GUARDIAN, DESKS], &d)));
}

#[test]
fn the_long_wait_ends_after_thirty_days() {
    let mut c = setup();
    recover(&mut c, 50, &[GUARDIAN, DESKS]);
    dispute(&mut c, Some(10), &[]);
    at(T0 + REPEAT_WINDOW_NS);
    recover(&mut c, 50, &[GUARDIAN, DESKS]);
    assert!(!c.recovery.as_ref().unwrap().repeat);
}

#[test]
fn a_stolen_guardian_can_be_replaced_at_once_with_the_desks() {
    let mut c = setup();
    change(&mut c, Change::SetGuardian(edk(9)), &[DESKS]);
    assert_eq!(c.guardian, edk(9));
    let x = Change::SetDesks([9, 21].map(edk));
    let d = c.digest(Purpose::Change, &change_payload(c.change_nonce, &x));
    fails("ERR_KEY_NOT_INDEPENDENT", || c.change(x, tap(10, &d), Proofs(vec![sign(GUARDIAN, 9, &d)], None)));
}

#[test]
fn a_guardian_change_by_the_phone_alone_waits_and_can_be_vetoed() {
    let mut c = setup();
    change(&mut c, Change::SetGuardian(edk(9)), &[]);
    at(T0 + GUARDIAN_CHANGE_DELAY_NS - 1);
    fails("ERR_GUARDIAN_CHANGE_NOT_READY", || c.clone().apply_guardian_change());
    let d = c.digest(Purpose::Veto, &time_payload(c.nonce, 0));
    let mut vetoed = c.clone();
    fails("ERR_GUARDIAN_REQUIRED", || c.clone().veto(Proofs::default()));
    vetoed.veto(proofs(&[DESKS], &d));
    at(T0 + GUARDIAN_CHANGE_DELAY_NS);
    fails("ERR_NO_GUARDIAN_CHANGE", || vetoed.apply_guardian_change());
    c.apply_guardian_change();
    assert_eq!(c.guardian, edk(9));
}

#[test]
fn a_freeze_is_short_limited_and_lifted_only_with_the_guardian() {
    let mut c = setup();
    let freeze = |c: &mut ObibaAccount, until: u64| {
        let d = c.digest(Purpose::Freeze, &time_payload(c.nonce, until));
        c.freeze(until, proofs(&[GUARDIAN], &d));
    };
    fails("ERR_FREEZE_WINDOW", || freeze(&mut c.clone(), T0 + MAX_FREEZE_NS + 1));
    fails("ERR_GUARDIAN_REQUIRED", || c.clone().freeze(T0 + 1, Proofs::default()));
    freeze(&mut c, T0 + MAX_FREEZE_NS);
    fails("ERR_FROZEN", || pay(&mut c.clone(), &op(1, 1, T0), &[GUARDIAN]));
    fails("ERR_FROZEN", || change(&mut c.clone(), Change::AddPasskey(pk(11)), &[GUARDIAN]));
    fails("ERR_FREEZE_COOLDOWN", || freeze(&mut c.clone(), T0 + 2));
    let mut lifted = c.clone();
    change(&mut lifted, Change::Unfreeze, &[GUARDIAN]);
    pay(&mut lifted, &op(1, 1, T0), &[]);
    at(T0 + MAX_FREEZE_NS);
    pay(&mut c, &op(1, 1, T0 + MAX_FREEZE_NS), &[]);
}

#[test]
fn an_upgrade_needs_the_customer_the_guardian_a_wait_and_a_published_release() {
    let mut c = setup();
    let hash = [7; 32];
    change(&mut c, Change::Upgrade(hash), &[GUARDIAN]);
    at(T0 + UPGRADE_DELAY_NS - 1);
    fails("ERR_UPGRADE_NOT_READY", || drop(c.apply_upgrade()));
    at(T0 + UPGRADE_DELAY_NS);
    let _ = c.apply_upgrade();
    assert_eq!(sent()[0], ("gov.obiba.near".into(), "is_release".into(), format!(r#"{{"code_hash":"{}"}}"#, "07".repeat(32))));
    for reply in [PromiseResult::Successful(b"false".to_vec()), PromiseResult::Failed, PromiseResult::Successful(vec![])] {
        result(T0 + UPGRADE_DELAY_NS, reply);
        fails("ERR_NOT_A_RELEASE", || drop(c.clone().on_release(&hash)));
    }
    result(T0 + UPGRADE_DELAY_NS, PromiseResult::Successful(b"true".to_vec()));
    fails("ERR_NO_UPGRADE", || drop(c.clone().on_release(&[8; 32])));
    let mut cancelled = c.clone();
    change(&mut cancelled, Change::CancelPending, &[]);
    fails("ERR_NO_UPGRADE", || drop(cancelled.on_release(&hash)));
    let _ = c.on_release(&hash);
    assert!(c.upgrade.is_none());
}

#[test]
fn state_round_trips_and_rejects_damage() {
    let mut c = setup();
    change(&mut c, Change::SetRecoveryKey(Some(edk(RECOVERY_KEY))), &[GUARDIAN]);
    change(&mut c, Change::AddPasskey(pk(11)), &[GUARDIAN]);
    pay(&mut c, &op(1, 7, T0), &[]);
    pay(&mut c, &op(2, LIMIT, T0), &[GUARDIAN]);
    change(&mut c, Change::Limits { daily: LIMIT * 2, max_op: Some(LIMIT * 3) }, &[GUARDIAN]);
    change(&mut c, Change::SetGuardian(edk(9)), &[]);
    change(&mut c, Change::Upgrade([3; 32]), &[GUARDIAN]);
    recover(&mut c, 50, &[GUARDIAN, DESKS]);
    assert_eq!(ObibaAccount::decode(&c.encode()), c);
    let bytes = c.encode();
    fails("ERR_STATE", || drop(ObibaAccount::decode(&bytes[..bytes.len() - 1])));
    fails("ERR_STATE", || drop(ObibaAccount::decode(&[&bytes[..], &[0]].concat())));
    let v: serde_json::Value = serde_json::from_str(&c.to_json()).unwrap();
    assert_eq!(v["passkeys"].as_array().unwrap().len(), 2);
    assert_eq!(v["recovery_at_ns"], (T0 + RECOVERY_DELAY_NS).to_string());
    assert_eq!(v["recovery_passkey"], b64_encode(&pk(50)));
    assert!(serde_json::from_str::<serde_json::Value>(&setup().to_json()).unwrap()["recovery_passkey"].is_null());
}

#[test]
fn a_new_and_a_busy_account_fit_the_free_storage_allowance() {
    let used = |c: &ObibaAccount| 100 + 32 + 40 + STATE_KEY.len() + c.encode().len();
    let mut c = setup();
    assert!(used(&c) <= 770, "{} bytes", used(&c));
    for n in 0..5 {
        pay(&mut c, &op(n, 5_000_000, T0), &[]);
    }
    assert!(used(&c) <= 770, "{} bytes", used(&c));
}

fn init_json() -> String {
    let key = |n: u8| PublicKey::ed25519(edk(n)).to_string_repr();
    format!(
        r#"{{"tokens":[{{"token":"{USDC}","decimals":6}}],"pay_contract":"pay.obiba.near","intents":"intents.near","governance":"gov.obiba.near","network_id":"mainnet","rp_id":"{RP}","guardian":"{}","desks":["{}","{}"],"passkey":"{}","daily_limit":"{LIMIT}"}}"#,
        key(GUARDIAN),
        key(TEAM[0]),
        key(TEAM[1]),
        b64_encode(&pk(10))
    )
}

fn approval_json(a: &Assertion) -> String {
    format!(
        r#"{{"key":"{}","authenticator_data":"{}","client_data":"{}","signature":"{}"}}"#,
        b64_encode(&a.key),
        b64_encode(&a.authenticator_data),
        b64_encode(&a.client_data),
        b64_encode(&a.signature)
    )
}

#[test]
fn the_exported_calls_work_and_only_the_parent_creates_an_account() {
    testing_env!(context("mallory.near", T0, 0, &init_json()));
    fails("ERR_ONLY_PARENT_CAN_INIT", || new());
    testing_env!(context("obiba.near", T0, 0, &init_json()));
    new();
    assert_eq!(load(), init(LIMIT));
    fails("already been initialized", || new());
    let o = op(1, LIMIT + 1, T0);
    let d = load().digest(Purpose::Payment, &payment_payload(&o, None));
    let mut w = Writer::new();
    o.write(&mut w);
    let proof = b64_encode(&sign(GUARDIAN, GUARDIAN, &d).1 .0);
    let input = format!(r#"{{"op":{},"approval":{},"proofs":{{"guardian":"{proof}","desks":null}}}}"#, w.0, approval_json(&tap(10, &d)));
    testing_env!(context("relay.near", T0, 1, &input));
    fails("doesn't accept deposit", || execute());
    testing_env!(context("relay.near", T0, 0, &input));
    execute();
    assert!(get_logs()[0].contains(r#""event":"op_submitted""#));
    fails("ERR_OP_REPLAY", || execute());
    let x = Change::Limits { daily: 5, max_op: None };
    let d = load().digest(Purpose::Change, &change_payload(0, &x));
    let input = format!(r#"{{"change":{{"type":"limits","daily_limit":"5","max_op_amount":null}},"approval":{}}}"#, approval_json(&tap(10, &d)));
    testing_env!(context("relay.near", T0, 0, &input));
    super::change();
    assert_eq!(load().limits.daily, 5);
}

#[test]
fn internal_calls_are_private() {
    let calls: [extern "C-unwind" fn(); 3] = [on_op_result, on_release, migrate];
    for f in calls {
        testing_env!(context("mallory.near", T0, 0, ""));
        fails("is private", || f());
    }
}

fn recover_with(c: &mut ObibaAccount, guardian: bool, signers: [Option<u8>; 2]) {
    let d = c.digest(Purpose::BeginRecovery, &recovery_payload(c.nonce, &pk(50), rt::now() + DAY_NS));
    let own = if guardian { vec![sign(GUARDIAN, GUARDIAN, &d)] } else { vec![] };
    c.begin_recovery(pk(50), rt::now() + DAY_NS, Proofs(own, quorum(signers, &d)));
}

#[test]
fn both_desks_and_the_guardian_start_a_recovery() {
    recover_with(&mut setup(), true, [Some(2), Some(21)]);
}

#[test]
fn neither_desk_alone_nor_both_without_the_guardian_can_take_an_account() {
    for signers in [[Some(2), None], [None, Some(21)], [None, None]] {
        fails("ERR_BOTH_DESKS_REQUIRED", || recover_with(&mut setup(), true, signers));
        fails("ERR_BOTH_DESKS_REQUIRED", || recover_with(&mut setup(), false, signers));
    }
    fails("ERR_TWO_PROOFS_REQUIRED", || recover_with(&mut setup(), false, [Some(2), Some(21)]));
    fails("ERR_BAD_PROOF", || recover_with(&mut setup(), true, [Some(2), Some(2)]));
    fails("ERR_BAD_PROOF", || recover_with(&mut setup(), true, [Some(21), Some(2)]));
}

#[test]
fn a_made_up_team_is_refused() {
    let mut c = setup();
    let d = c.digest(Purpose::BeginRecovery, &recovery_payload(0, &pk(50), rt::now() + DAY_NS));
    for keys in [[30, 31], [21, 2], [2, 2]] {
        let q = QuorumProof { keys: keys.map(edk), sigs: keys.map(|n| Some(sign(0, n, &d).1)) };
        fails("ERR_UNKNOWN_DESKS", || c.begin_recovery(pk(50), rt::now() + DAY_NS, Proofs(vec![sign(GUARDIAN, GUARDIAN, &d)], Some(q))));
    }
}

#[test]
fn one_key_never_counts_as_two_parties() {
    let mut c = setup();
    change(&mut c, Change::SetGuardian(edk(2)), &[DESKS]);
    let begin = |c: &mut ObibaAccount, signers| {
        let d = c.digest(Purpose::BeginRecovery, &recovery_payload(c.nonce, &pk(50), rt::now() + DAY_NS));
        c.begin_recovery(pk(50), rt::now() + DAY_NS, Proofs(vec![sign(GUARDIAN, 2, &d)], quorum(signers, &d)));
    };
    fails("ERR_BOTH_DESKS_REQUIRED", || begin(&mut c.clone(), [Some(2), Some(21)]));
}

#[test]
fn a_compromised_desk_can_be_replaced_and_loses_its_say() {
    let mut c = setup();
    change(&mut c, Change::SetDesks([30, 21].map(edk)), &[GUARDIAN]);
    fails("ERR_UNKNOWN_DESKS", || recover_with(&mut c.clone(), true, [Some(2), Some(21)]));
    for keys in [[21, 21], [GUARDIAN, 21]] {
        fails("ERR_KEY_NOT_INDEPENDENT", || change(&mut c.clone(), Change::SetDesks(keys.map(edk)), &[GUARDIAN]));
    }
    fails("ERR_GUARDIAN_REQUIRED", || change(&mut c.clone(), Change::SetDesks([31, 21].map(edk)), &[]));
}

#[test]
fn a_stolen_phone_cannot_spoil_a_signed_recovery_with_other_changes() {
    let mut c = setup();
    let d = c.digest(Purpose::BeginRecovery, &recovery_payload(c.nonce, &pk(50), rt::now() + DAY_NS));
    change(&mut c, Change::CancelPending, &[]);
    change(&mut c, Change::Limits { daily: LIMIT, max_op: None }, &[]);
    c.begin_recovery(pk(50), rt::now() + DAY_NS, proofs(&[GUARDIAN, DESKS], &d));
    dispute(&mut c, Some(10), &[]);
    fails("ERR_BAD_PROOF", || c.begin_recovery(pk(50), rt::now() + DAY_NS, proofs(&[GUARDIAN, DESKS], &d)));
}

#[test]
fn a_plain_transfer_cannot_strand_money_in_our_contracts() {
    let mut c = setup();
    for receiver in ["intents.near", "pay.obiba.near"] {
        let mut o = op(1, 100, T0);
        o.receiver = id(receiver);
        fails("ERR_RECEIVER", || pay(&mut c, &o, &[]));
    }
}

#[test]
fn an_old_recovery_approval_cannot_be_used() {
    let c = setup();
    let last = T0 + RECOVERY_APPROVAL_TTL_NS;
    let begin = |expires: u64, signed: u64| {
        let d = c.digest(Purpose::BeginRecovery, &recovery_payload(0, &pk(50), signed));
        c.clone().begin_recovery(pk(50), expires, proofs(&[GUARDIAN, DESKS], &d));
    };
    at(T0);
    fails("ERR_EXPIRED", || begin(last + 1, last + 1));
    fails("ERR_BAD_PROOF", || begin(last, last - 1));
    at(last);
    fails("ERR_EXPIRED", || begin(last, last));
    at(last - 1);
    begin(last, last);
}

#[test]
fn freezing_does_not_spoil_a_signed_recovery() {
    let mut c = setup();
    let d = c.digest(Purpose::BeginRecovery, &recovery_payload(0, &pk(50), rt::now() + DAY_NS));
    let until = rt::now() + DAY_NS;
    let f = c.digest(Purpose::Freeze, &time_payload(0, until));
    c.freeze(until, proofs(&[GUARDIAN], &f));
    c.begin_recovery(pk(50), rt::now() + DAY_NS, proofs(&[GUARDIAN, DESKS], &d));
}
