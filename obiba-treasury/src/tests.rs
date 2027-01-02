use super::*;
use base64::Engine;
use ed25519_dalek::Signer;
use near_sdk::mock::MockAction;
use near_sdk::test_utils::{get_created_receipts, VMContextBuilder};
use near_sdk::{testing_env, NearToken, PromiseResult, RuntimeFeesConfig};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use sha2::{Digest, Sha256};
use std::panic::{catch_unwind, AssertUnwindSafe};

const T0: u64 = 1_800_000_000 * 1_000_000_000;
const RP: &str = "app.obibajk.com";
const USDC: &str = "usdc.near";

fn id(s: &str) -> AccountId {
    s.parse().unwrap()
}

fn context(who: &str, ts: u64, deposit: u128, input: &str) -> near_sdk::VMContext {
    let mut b = VMContextBuilder::new();
    b.current_account_id("treasury.obiba.near".parse().unwrap())
        .predecessor_account_id(who.parse().unwrap())
        .signer_account_id(who.parse().unwrap())
        .block_timestamp(ts)
        .attached_deposit(NearToken::from_yoctonear(deposit))
        .account_balance(NearToken::from_near(50));
    let mut c = b.build();
    c.input = input.as_bytes().to_vec().into();
    c
}

fn at(ts: u64) {
    testing_env!(context("operator.near", ts, 0, ""));
}

fn result(ts: u64, r: PromiseResult) {
    testing_env!(context("treasury.obiba.near", ts, 0, ""), near_sdk::test_vm_config(), RuntimeFeesConfig::test(), Default::default(), vec![r]);
}

fn ed(n: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[n; 32])
}

fn key_text(n: u8) -> String {
    PublicKey::ed25519(edk(n)).to_string_repr()
}

const TEAM: [u8; 2] = [2, 3];

fn edk(n: u8) -> [u8; 32] {
    ed(n).verifying_key().to_bytes()
}

fn panel(signers: [Option<u8>; 2], digest: &[u8; 32]) -> QuorumProof {
    QuorumProof { keys: TEAM.map(edk), sigs: signers.map(|n| n.map(|n| Base64VecU8(ed(n).sign(digest).to_bytes().to_vec()))) }
}

fn config() -> Config {
    Config {
        network_id: "mainnet".into(),
        rp_id: RP.into(),
        governance: id("gov.obiba.near"),
        operator: Some(id("operator.near")),
        guardian: PublicKey::ed25519(ed(1).verifying_key().to_bytes()),
        desks: set_hash(&TEAM.map(edk)),
        intents: id("intents.near"),
        tokens: vec![id(USDC)],
        paused: false,
        deposit_cap: u128::MAX,
    }
}

fn passkey(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

fn pk(n: u8) -> PasskeyKey {
    passkey(n).verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap()
}

fn assertion(n: u8, digest: &[u8; 32], origin: &str, rp: &str, flags: u8, kind: &str) -> Assertion {
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    let client_data = format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#).into_bytes();
    let mut authenticator_data = Sha256::digest(rp).to_vec();
    authenticator_data.push(flags);
    authenticator_data.extend_from_slice(&[0, 0, 0, 0]);
    let mut m = authenticator_data.clone();
    m.extend_from_slice(&Sha256::digest(&client_data));
    let signature: Signature = passkey(n).sign_prehash(&Sha256::digest(&m)).unwrap();
    Assertion { key: pk(n), authenticator_data, client_data, signature: signature.to_bytes().into() }
}

fn tap(n: u8, digest: &[u8; 32]) -> Assertion {
    assertion(n, digest, "https://app.obibajk.com", RP, 0x1d, "webauthn.get")
}

fn taps(who: &[u8], digest: &[u8; 32]) -> Vec<Assertion> {
    who.iter().map(|n| tap(*n, digest)).collect()
}

fn business(c: &Config, founder: u8, funds: u128) -> Id {
    at(T0);
    let b = c.register(pk(founder), [founder; 16]);
    let mut open = load_business(&b);
    open.daily_limit = u128::MAX;
    save_business(&b, &open);
    if funds > 0 {
        assert_eq!(c.on_deposit(&id(USDC), funds, &format!("business:{}", hex_encode(&b))), 0);
    }
    b
}

fn guard(n: u8, digest: &[u8; 32]) -> Option<Base64VecU8> {
    Some(Base64VecU8(ed(n).sign(digest).to_bytes().to_vec()))
}

fn act(c: &Config, b: &Id, who: &[u8], action: MemberAction) {
    let digest = c.action_digest(b, load_business(b).action_nonce, &action);
    c.member_action(*b, action, taps(who, &digest), guard(1, &digest));
}

fn two_person(c: &Config, b: &Id) {
    let members = vec![
        Member { key: pk(10), roles: ADMIN | APPROVER },
        Member { key: pk(11), roles: APPROVER },
        Member { key: pk(12), roles: ADMIN },
    ];
    act(c, b, &[10], MemberAction::SetPolicy(members, 2));
}

fn tree(lines: &[(String, u128)]) -> ([u8; 32], Vec<Line>) {
    let mut level: Vec<[u8; 32]> = lines.iter().enumerate().map(|(i, (r, a))| leaf(i as u32, &id(r), *a)).collect();
    level.resize(lines.len().next_power_of_two(), [0; 32]);
    let mut paths = vec![vec![]; lines.len()];
    let mut depth = 0;
    while level.len() > 1 {
        for (i, p) in paths.iter_mut().enumerate() {
            p.push(level[(i >> depth) ^ 1]);
        }
        level = level
            .chunks(2)
            .map(|p| {
                let mut b = vec![1u8];
                b.extend_from_slice(&p[0]);
                b.extend_from_slice(&p[1]);
                Sha256::digest(&b).into()
            })
            .collect();
        depth += 1;
    }
    let out = lines.iter().zip(paths).enumerate().map(|(i, ((r, a), path))| Line { index: i as u32, receiver: id(r), amount: *a, path }).collect();
    (level[0], out)
}

fn staff() -> Vec<(String, u128)> {
    vec![("ama.near".into(), 100), ("kofi.near".into(), 200), ("esi.near".into(), 300)]
}

fn order(b: &Id, n: u8) -> (Order, Vec<Line>) {
    let (root, lines) = tree(&staff());
    let o = Order {
        order_id: [n; 16],
        token: id(USDC),
        root,
        line_count: 3,
        total: 600,
        route: Route::Direct,
        accounts: vec![],
        first_at_ns: T0,
        min_interval_ns: 0,
        max_runs: 1,
        end_at_ns: T0 + DAY_NS,
        policy_version: load_business(b).policy_version,
    };
    (o, lines)
}

fn approve(c: &Config, b: &Id, o: &Order, who: &[u8]) {
    let digest = c.order_digest(b, o);
    c.approve_order(*b, o.clone(), taps(who, &digest), None);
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

fn payout(b: Id, o: &Order, l: &Line, run: u32) -> Payout {
    Payout { business: b, order_id: o.order_id, run, index: l.index, amount: l.amount, route: Route::Direct }
}

fn balance(b: &Id) -> u128 {
    read_amount(&balance_key(b, &id(USDC)))
}

fn total() -> u128 {
    read_amount(&total_key(&id(USDC)))
}

fn fails(expected: &str, f: impl FnOnce()) {
    let e = catch_unwind(AssertUnwindSafe(f)).expect_err(expected);
    let text = e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_default();
    assert!(text.contains(expected), "expected {expected}, got {text}");
}

fn recovery(c: &Config, b: &Id, old: u8, new: u8, g: u8, v: u8) {
    let d = c.recovery_digest(b, load_business(b).nonce, &pk(old), &pk(new), Some(T0 + DAY_NS));
    let sig = |n: u8| Base64VecU8(ed(n).sign(&d).to_bytes().to_vec());
    c.begin_recovery(*b, pk(old), pk(new), T0 + DAY_NS, sig(g), panel([Some(v), Some(3)], &d));
}

#[test]
fn a_payroll_is_approved_opened_and_paid_once() {
    let c = config();
    let b = business(&c, 10, 1000);
    let (o, lines) = order(&b, 1);
    approve(&c, &b, &o, &[10]);
    c.open_run(b, o.order_id);
    assert_eq!((balance(&b), total()), (400, 1000));
    at(T0);
    c.pay_lines(b, o.order_id, lines.clone());
    let transfers: Vec<_> = sent().into_iter().filter(|s| s.1 == "ft_transfer").collect();
    assert_eq!(transfers.len(), 3);
    assert_eq!(transfers[0], (USDC.into(), "ft_transfer".into(), r#"{"receiver_id":"ama.near","amount":"100"}"#.into()));
    for l in &lines {
        result(T0, PromiseResult::Successful(vec![]));
        c.on_payout(payout(b, &o, l, 0));
    }
    assert_eq!(total(), 400);
    fails("ERR_LINE_ALREADY_PAID", || c.pay_lines(b, o.order_id, vec![lines[0].clone()]));
    c.close_run(b, o.order_id);
    fails("ERR_NO_RUNS_LEFT", || c.open_run(b, o.order_id));
    assert_eq!(balance(&b), 400);
}

#[test]
fn a_failed_payout_can_be_retried_and_never_loses_money() {
    let c = config();
    let b = business(&c, 10, 600);
    let (o, lines) = order(&b, 1);
    approve(&c, &b, &o, &[10]);
    c.open_run(b, o.order_id);
    c.pay_lines(b, o.order_id, vec![lines[1].clone()]);
    fails("ERR_PAYOUTS_IN_PROGRESS", || c.close_run(b, o.order_id));
    result(T0, PromiseResult::Failed);
    c.on_payout(payout(b, &o, &lines[1], 0));
    assert_eq!(total(), 600);
    fails("ERR_STATE", || c.on_payout(payout(b, &o, &lines[1], 0)));
    at(T0);
    c.pay_lines(b, o.order_id, vec![lines[1].clone()]);
    result(T0, PromiseResult::Successful(vec![]));
    c.on_payout(payout(b, &o, &lines[1], 0));
    at(T0 + RUN_WINDOW_NS);
    fails("ERR_EXPIRED", || c.pay_lines(b, o.order_id, vec![lines[0].clone()]));
    c.close_run(b, o.order_id);
    assert_eq!((balance(&b), total()), (400, 400));
}

#[test]
fn altered_lines_are_refused() {
    let c = config();
    let b = business(&c, 10, 1000);
    let (o, lines) = order(&b, 1);
    approve(&c, &b, &o, &[10]);
    c.open_run(b, o.order_id);
    let changes: [fn(&mut Line); 5] = [
        |l| l.amount += 1,
        |l| l.receiver = id("mallory.near"),
        |l| l.index = 2,
        |l| l.index = 4,
        |l| l.path.clear(),
    ];
    for change in changes {
        let mut l = lines[0].clone();
        change(&mut l);
        fails("ERR_LINE_NOT_APPROVED", || c.pay_lines(b, o.order_id, vec![l]));
    }
}

#[test]
fn altered_orders_are_refused() {
    let c = config();
    let b = business(&c, 10, 1000);
    let (o, _) = order(&b, 1);
    let signed = taps(&[10], &c.order_digest(&b, &o));
    let changes: [fn(&mut Order); 6] = [
        |o| o.total += 1,
        |o| o.root[0] ^= 1,
        |o| o.order_id[0] ^= 1,
        |o| o.end_at_ns += 1,
        |o| o.line_count = 4,
        |o| o.first_at_ns += 1,
    ];
    for change in changes {
        let mut x = o.clone();
        change(&mut x);
        fails("ERR_BAD_PASSKEY_SIGNATURE", || c.approve_order(b, x, signed.clone(), None));
    }
    let mut other = c.clone();
    other.network_id = "testnet".into();
    fails("ERR_BAD_PASSKEY_SIGNATURE", || other.approve_order(b, o.clone(), signed.clone(), None));
    c.approve_order(b, o.clone(), signed.clone(), None);
    fails("ERR_ORDER_EXISTS", || c.approve_order(b, o, signed, None));
}

#[test]
fn passkey_responses_from_the_wrong_place_are_refused() {
    let c = config();
    let b = business(&c, 10, 1000);
    let (o, _) = order(&b, 1);
    let d = c.order_digest(&b, &o);
    let good = "https://app.obibajk.com";
    let mut forged = tap(11, &d);
    forged.key = pk(10);
    let mut trailing = tap(10, &d);
    trailing.client_data.push(b'x');
    let bad = [
        assertion(10, &d, "https://evil.com", RP, 5, "webauthn.get"),
        assertion(10, &d, "http://app.obibajk.com", RP, 5, "webauthn.get"),
        assertion(10, &d, "https://app.obibajk.com.evil.com", RP, 5, "webauthn.get"),
        assertion(10, &d, good, "evil.com", 5, "webauthn.get"),
        assertion(10, &d, good, RP, 1, "webauthn.get"),
        assertion(10, &d, good, RP, 4, "webauthn.get"),
        assertion(10, &d, good, RP, 5, "webauthn.create"),
        assertion(10, &[0; 32], good, RP, 5, "webauthn.get"),
        forged,
        trailing,
    ];
    for (i, a) in bad.into_iter().enumerate() {
        fails("ERR_BAD_PASSKEY_SIGNATURE", || {
            println!("case {i}");
            c.approve_order(b, o.clone(), vec![a], None)
        });
    }
    c.approve_order(b, o, vec![assertion(10, &d, good, RP, 5, "webauthn.get")], None);
}

#[test]
fn two_person_approval_needs_two_different_approvers() {
    let c = config();
    let b = business(&c, 10, 1000);
    two_person(&c, &b);
    let (o, _) = order(&b, 1);
    fails("ERR_NOT_ENOUGH_APPROVALS", || approve(&c, &b, &o, &[10]));
    fails("ERR_DUPLICATE_APPROVAL", || approve(&c, &b, &o, &[10, 10]));
    fails("ERR_NOT_ALLOWED", || approve(&c, &b, &o, &[10, 12]));
    fails("ERR_NOT_ALLOWED", || approve(&c, &b, &o, &[10, 99]));
    fails("ERR_NOT_ENOUGH_APPROVALS", || approve(&c, &b, &o, &[]));
    approve(&c, &b, &o, &[10, 11]);
}

#[test]
fn changing_members_needs_full_approval_and_cancels_open_payrolls() {
    let c = config();
    let b = business(&c, 10, 1000);
    two_person(&c, &b);
    let (o, lines) = order(&b, 1);
    approve(&c, &b, &o, &[10, 11]);
    c.open_run(b, o.order_id);
    let solo = vec![Member { key: pk(12), roles: 3 }];
    fails("ERR_NOT_ENOUGH_APPROVALS", || act(&c, &b, &[12], MemberAction::SetPolicy(solo.clone(), 1)));
    fails("ERR_THRESHOLD", || act(&c, &b, &[10, 11], MemberAction::SetPolicy(solo.clone(), 2)));
    act(&c, &b, &[12, 11], MemberAction::SetPolicy(solo, 1));
    fails("ERR_STALE_POLICY", || c.pay_lines(b, o.order_id, vec![lines[0].clone()]));
    c.close_run(b, o.order_id);
    assert_eq!(balance(&b), 1000);
    fails("ERR_STALE_POLICY", || c.open_run(b, o.order_id));
}

#[test]
fn one_business_can_never_reach_another() {
    let c = config();
    let a = business(&c, 10, 500);
    let z = business(&c, 20, 5000);
    let (o, lines) = order(&a, 1);
    fails("ERR_NOT_ALLOWED", || approve(&c, &z, &o, &[10]));
    let from_a = taps(&[10], &c.order_digest(&a, &o));
    fails("ERR_NOT_ALLOWED", || c.approve_order(z, o.clone(), from_a, None));
    approve(&c, &a, &o, &[10]);
    fails("ERR_INSUFFICIENT_BALANCE", || c.open_run(a, o.order_id));
    fails("ERR_UNKNOWN_ORDER", || c.open_run(z, o.order_id));
    fails("ERR_UNKNOWN_ORDER", || c.pay_lines(z, o.order_id, vec![lines[0].clone()]));
    assert_eq!((balance(&a), balance(&z), total()), (500, 5000, 5500));
}

#[test]
fn the_same_passkey_in_two_businesses_cannot_replay_an_approval() {
    let c = config();
    let a = business(&c, 10, 1000);
    at(T0);
    let z = c.register(pk(10), [99; 16]);
    let (o, _) = order(&a, 1);
    let signed = taps(&[10], &c.order_digest(&a, &o));
    fails("ERR_BAD_PASSKEY_SIGNATURE", || c.approve_order(z, o, signed, None));
}

#[test]
fn only_the_operator_registers_and_ids_belong_to_the_founder() {
    let c = config();
    at(T0);
    let mine = c.business_id(&pk(10), &[1; 16]);
    assert_ne!(mine, c.business_id(&pk(11), &[1; 16]));
    testing_env!(context("mallory.near", T0, 0, ""));
    fails("ERR_NOT_OPERATOR", || drop(c.register(pk(10), [1; 16])));
    at(T0);
    c.register(pk(10), [1; 16]);
    fails("ERR_BUSINESS_EXISTS", || drop(c.register(pk(10), [1; 16])));
}

#[test]
fn bad_deposits_are_returned_in_full() {
    let mut c = config();
    let b = business(&c, 10, 0);
    let good = format!("business:{}", hex_encode(&b));
    assert_eq!(c.on_deposit(&id("fake.near"), 50, &good), 50);
    assert_eq!(c.on_deposit(&id(USDC), 50, "business:00000000000000000000000000000000"), 50);
    assert_eq!(c.on_deposit(&id(USDC), 50, "hello"), 50);
    c.paused = true;
    assert_eq!(c.on_deposit(&id(USDC), 50, &good), 50);
    assert_eq!(total(), 0);
}

fn schedule(b: &Id) -> (Order, Vec<Line>) {
    let (mut o, l) = order(b, 5);
    o.max_runs = 3;
    o.min_interval_ns = 27 * DAY_NS;
    o.end_at_ns = T0 + 100 * DAY_NS;
    (o, l)
}

#[test]
fn a_schedule_runs_on_time_and_stops_at_its_limit() {
    let c = config();
    let b = business(&c, 10, 10_000);
    let (o, lines) = schedule(&b);
    approve(&c, &b, &o, &[10]);
    for n in 0..3u32 {
        let t = T0 + n as u64 * 28 * DAY_NS;
        at(t);
        c.open_run(b, o.order_id);
        c.pay_lines(b, o.order_id, lines.clone());
        for l in &lines {
            result(t, PromiseResult::Successful(vec![]));
            c.on_payout(payout(b, &o, l, n));
        }
        at(t);
        c.close_run(b, o.order_id);
        fails(if n < 2 { "ERR_NOT_DUE" } else { "ERR_NO_RUNS_LEFT" }, || c.open_run(b, o.order_id));
    }
    assert_eq!((balance(&b), total()), (8_200, 8_200));
}

#[test]
fn a_schedule_can_be_paused_by_one_person_but_resumed_only_by_full_approval() {
    let c = config();
    let b = business(&c, 10, 10_000);
    two_person(&c, &b);
    let (o, _) = schedule(&b);
    approve(&c, &b, &o, &[10, 11]);
    act(&c, &b, &[12], MemberAction::PauseOrder(o.order_id));
    fails("ERR_ORDER_NOT_ACTIVE", || c.open_run(b, o.order_id));
    fails("ERR_NOT_ENOUGH_APPROVALS", || act(&c, &b, &[10], MemberAction::ResumeOrder(o.order_id)));
    act(&c, &b, &[10, 11], MemberAction::ResumeOrder(o.order_id));
    c.open_run(b, o.order_id);
    act(&c, &b, &[11], MemberAction::CancelOrder(o.order_id));
    c.close_run(b, o.order_id);
    assert_eq!(balance(&b), 10_000);
    fails("ERR_ORDER_NOT_ACTIVE", || act(&c, &b, &[10, 11], MemberAction::ResumeOrder(o.order_id)));
}

#[test]
fn a_member_signature_cannot_be_replayed() {
    let c = config();
    let b = business(&c, 10, 1000);
    let (o, _) = schedule(&b);
    approve(&c, &b, &o, &[10]);
    let pause = MemberAction::PauseOrder(o.order_id);
    let old = taps(&[10], &c.action_digest(&b, load_business(&b).action_nonce, &pause));
    c.member_action(b, pause.clone(), old.clone(), None);
    act(&c, &b, &[10], MemberAction::ResumeOrder(o.order_id));
    fails("ERR_BAD_PASSKEY_SIGNATURE", || c.member_action(b, pause, old, None));
}

fn confidential(b: &Id, n: u8, account: &str) -> Order {
    let (mut o, _) = order(b, n);
    o.route = Route::Intents;
    o.accounts = vec![id(account)];
    o
}

#[test]
fn confidential_payroll_sends_only_the_approved_total_to_a_fresh_account() {
    let c = config();
    let b = business(&c, 10, 1000);
    let account = "ab".repeat(32);
    let o = confidential(&b, 1, &account);
    approve(&c, &b, &o, &[10]);
    c.open_run(b, o.order_id);
    at(T0);
    let _ = c.fund_run(b, o.order_id);
    let call = sent().into_iter().find(|s| s.1 == "ft_transfer_call").unwrap();
    assert_eq!(call.2, format!(r#"{{"receiver_id":"intents.near","amount":"600","msg":"{account}"}}"#));
    fails("ERR_LINE_ALREADY_PAID", || drop(c.fund_run(b, o.order_id)));
    let p = Payout { business: b, order_id: o.order_id, run: 0, index: 0, amount: 600, route: Route::Intents };
    result(T0, PromiseResult::Successful(b"\"600\"".to_vec()));
    c.on_payout(p);
    fails("ERR_LINE_ALREADY_PAID", || drop(c.fund_run(b, o.order_id)));
    c.close_run(b, o.order_id);
    assert_eq!((balance(&b), total()), (400, 400));
    fails("ERR_ACCOUNT_REUSED", || approve(&c, &b, &confidential(&b, 2, &account), &[10]));
    fails("ERR_ACCOUNTS", || approve(&c, &b, &confidential(&b, 3, "mallory.near"), &[10]));
}

#[test]
fn the_payroll_route_cannot_be_switched() {
    let c = config();
    let b = business(&c, 10, 2000);
    let o = confidential(&b, 1, &"cd".repeat(32));
    let (d, lines) = order(&b, 2);
    approve(&c, &b, &o, &[10]);
    approve(&c, &b, &d, &[10]);
    c.open_run(b, o.order_id);
    c.open_run(b, d.order_id);
    fails("ERR_ROUTE", || c.pay_lines(b, o.order_id, vec![lines[0].clone()]));
    fails("ERR_ROUTE", || drop(c.fund_run(b, d.order_id)));
}

#[test]
fn a_refused_or_partly_used_confidential_transfer_returns_the_rest() {
    for (reply, used) in [(PromiseResult::Failed, 0), (PromiseResult::Successful(b"\"0\"".to_vec()), 0), (PromiseResult::Successful(b"\"250\"".to_vec()), 250)] {
        testing_env!(context("operator.near", T0, 0, ""), near_sdk::test_vm_config(), RuntimeFeesConfig::test());
        let c = config();
        let salt = used as u8 + matches!(reply, PromiseResult::Failed) as u8;
        at(T0);
        let b = c.register(pk(10), [salt; 16]);
        act(&c, &b, &[10], MemberAction::SetLimit(600));
        at(T0 + DAY_NS);
        let before = total();
        c.on_deposit(&id(USDC), 600, &format!("business:{}", hex_encode(&b)));
        let mut o = confidential(&b, 1, &hex_encode(&[salt; 32]));
        o.end_at_ns = T0 + 2 * DAY_NS;
        approve(&c, &b, &o, &[10]);
        c.open_run(b, o.order_id);
        let _ = c.fund_run(b, o.order_id);
        result(T0 + DAY_NS, reply);
        c.on_payout(Payout { business: b, order_id: o.order_id, run: 0, index: 0, amount: 600, route: Route::Intents });
        at(T0 + DAY_NS + RUN_WINDOW_NS);
        c.close_run(b, o.order_id);
        assert_eq!((balance(&b), total() - before), (600 - used, 600 - used));
    }
}

#[test]
fn a_stolen_guardian_key_alone_cannot_recover_a_member() {
    let c = config();
    let b = business(&c, 10, 0);
    fails("ERR_BAD_PROOF", || recovery(&c, &b, 10, 50, 1, 1));
    fails("ERR_BAD_GUARDIAN_SIGNATURE", || recovery(&c, &b, 10, 50, 2, 2));
    recovery(&c, &b, 10, 50, 1, 2);
    at(T0 + RECOVERY_DELAY_NS - 1);
    fails("ERR_RECOVERY_NOT_READY", || c.complete_recovery(b));
    at(T0 + RECOVERY_DELAY_NS);
    c.complete_recovery(b);
    assert_eq!(load_business(&b).members[0].key, pk(50));
}

#[test]
fn an_owner_can_dispute_a_false_recovery() {
    let c = config();
    let b = business(&c, 10, 0);
    recovery(&c, &b, 10, 50, 1, 2);
    act(&c, &b, &[10], MemberAction::DisputeRecovery);
    at(T0 + RECOVERY_DELAY_NS);
    fails("ERR_NO_RECOVERY", || c.complete_recovery(b));
}

#[test]
fn a_stolen_phone_cannot_block_recovery_twice_or_spend_while_it_waits() {
    let c = config();
    let b = business(&c, 10, 1000);
    recovery(&c, &b, 10, 50, 1, 2);
    act(&c, &b, &[10], MemberAction::DisputeRecovery);
    recovery(&c, &b, 10, 50, 1, 2);
    fails("ERR_DISPUTE_NEEDS_SECOND_PARTY", || act(&c, &b, &[10], MemberAction::DisputeRecovery));
    let (o, _) = order(&b, 1);
    fails("ERR_RECOVERY_ACTIVE", || approve(&c, &b, &o, &[10]));
    fails("ERR_RECOVERY_ACTIVE", || act(&c, &b, &[10], MemberAction::SetPolicy(vec![Member { key: pk(66), roles: 3 }], 1)));
    at(T0 + REPEAT_RECOVERY_DELAY_NS - 1);
    fails("ERR_RECOVERY_NOT_READY", || c.complete_recovery(b));
    at(T0 + REPEAT_RECOVERY_DELAY_NS);
    c.complete_recovery(b);
    let mut late = order(&b, 1).0;
    late.end_at_ns = T0 + REPEAT_RECOVERY_DELAY_NS + DAY_NS;
    fails("ERR_NOT_ALLOWED", || approve(&c, &b, &late, &[10]));
    approve(&c, &b, &late, &[50]);
}

#[test]
fn a_second_recovery_can_be_stopped_by_another_member_or_the_desks() {
    let c = config();
    let b = business(&c, 10, 0);
    two_person(&c, &b);
    recovery(&c, &b, 10, 50, 1, 2);
    act(&c, &b, &[10], MemberAction::DisputeRecovery);
    recovery(&c, &b, 10, 50, 1, 2);
    act(&c, &b, &[11], MemberAction::DisputeRecovery);
    recovery(&c, &b, 10, 50, 1, 2);
    let d = c.recovery_digest(&b, load_business(&b).nonce, &pk(10), &pk(50), None);
    fails("ERR_BAD_PROOF", || c.desks_cancel(b, panel([Some(1), Some(3)], &d)));
    fails("ERR_BOTH_DESKS_REQUIRED", || c.desks_cancel(b, panel([Some(2), None], &d)));
    c.desks_cancel(b, panel([Some(2), Some(3)], &d));
    assert!(load_business(&b).recovery.is_none());
}

#[test]
fn pausing_stops_payments_but_not_cancellation() {
    let mut c = config();
    let b = business(&c, 10, 1000);
    let (o, lines) = order(&b, 1);
    approve(&c, &b, &o, &[10]);
    c.open_run(b, o.order_id);
    c.paused = true;
    fails("ERR_PAUSED", || c.pay_lines(b, o.order_id, vec![lines[0].clone()]));
    fails("ERR_PAUSED", || c.open_run(b, o.order_id));
    act(&c, &b, &[10], MemberAction::CancelOrder(o.order_id));
    c.close_run(b, o.order_id);
    assert_eq!(balance(&b), 1000);
}

#[test]
fn only_governance_reaches_the_admin_calls() {
    let calls: [(extern "C-unwind" fn(), String); 8] = [
        (pause, "{}".into()),
        (unpause, "{}".into()),
        (remove_operator, "{}".into()),
        (set_operator, r#"{"operator":"m.near"}"#.into()),
        (add_token, r#"{"token":"m.near"}"#.into()),
        (approve_code, format!(r#"{{"code_hash":"{}"}}"#, "ab".repeat(32))),
        (revoke_code, "{}".into()),
        (set_recovery_keys, format!(r#"{{"guardian":"{0}","desks":["{1}","{2}"]}}"#, key_text(5), key_text(6), key_text(7))),
    ];
    at(T0);
    rt::write(STATE_KEY, &config().encode());
    for (f, input) in &calls {
        testing_env!(context("operator.near", T0, 1, input));
        fails("ERR_NOT_GOVERNANCE", || f());
        testing_env!(context("gov.obiba.near", T0, 0, input));
        fails("1 yoctoNEAR", || f());
    }
    for (f, input) in &calls {
        testing_env!(context("gov.obiba.near", T0, 1, input));
        f();
    }
    let c = load();
    assert!(!c.paused);
    assert_eq!(c.operator, Some(id("m.near")));
    assert_eq!(Config::decode(&c.encode()).unwrap(), c);
}

#[test]
fn finished_orders_can_be_removed_without_allowing_replay() {
    let c = config();
    let b = business(&c, 10, 1000);
    let (o, _) = order(&b, 1);
    let signed = taps(&[10], &c.order_digest(&b, &o));
    c.approve_order(b, o.clone(), signed.clone(), None);
    fails("ERR_ORDER_NOT_ENDED", || c.remove_order(b, o.order_id));
    at(o.end_at_ns);
    c.remove_order(b, o.order_id);
    fails("ERR_EXPIRED", || c.approve_order(b, o, signed, None));
}

#[test]
fn random_activity_always_balances_for_every_business() {
    let c = config();
    let ids: Vec<Id> = (0..3).map(|i| business(&c, 10 + i, 2_000)).collect();
    let mut outside = 0u128;
    let mut paid_by = [0u128; 3];
    let mut deposited = [2_000u128; 3];
    let mut seed = 7u64;
    let mut roll = |n: u64| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };
    let mut live: Vec<(usize, Order, Vec<Line>)> = vec![];
    let mut flying: Vec<(usize, Payout)> = vec![];
    let mut t = T0;
    for step in 0..400u32 {
        t += roll(6) * HOUR_NS;
        at(t);
        let w = roll(3) as usize;
        let _ = catch_unwind(AssertUnwindSafe(|| match roll(7) {
            0 => {
                let v = roll(500) as u128 + 1;
                assert_eq!(c.on_deposit(&id(USDC), v, &format!("business:{}", hex_encode(&ids[w]))), 0);
                deposited[w] += v;
            }
            1 => {
                let (mut o, lines) = order(&ids[w], 0);
                o.order_id[..4].copy_from_slice(&step.to_le_bytes());
                o.first_at_ns = t;
                o.end_at_ns = t + DAY_NS;
                approve(&c, &ids[w], &o, &[10 + w as u8]);
                live.push((w, o.clone(), lines));
                c.open_run(ids[w], o.order_id);
            }
            2 | 3 if !live.is_empty() => {
                let (w, o, lines) = live[roll(live.len() as u64) as usize].clone();
                let l = lines[roll(3) as usize].clone();
                let run = load_order(&ids[w], &o.order_id).run.map_or(0, |r| r.number);
                c.pay_lines(ids[w], o.order_id, vec![l.clone()]);
                flying.push((w, payout(ids[w], &o, &l, run)));
            }
            4 | 5 if !flying.is_empty() => {
                let (w, p) = flying.swap_remove(roll(flying.len() as u64) as usize);
                let ok = roll(3) > 0;
                result(t, if ok { PromiseResult::Successful(vec![]) } else { PromiseResult::Failed });
                if ok {
                    outside += p.amount;
                    paid_by[w] += p.amount;
                }
                c.on_payout(p);
            }
            6 if !live.is_empty() => {
                let (w, o, _) = &live[roll(live.len() as u64) as usize];
                c.close_run(ids[*w], o.order_id);
            }
            _ => {}
        }));
        for (w, b) in ids.iter().enumerate() {
            let reserved: u128 = live.iter().filter(|(o, ..)| *o == w).filter_map(|(_, o, _)| load_order(b, &o.order_id).run).map(|r| r.remaining).sum();
            let moving: u128 = flying.iter().filter(|(o, _)| *o == w).map(|(_, p)| p.amount).sum();
            assert_eq!(balance(b) + reserved + moving + paid_by[w], deposited[w], "step {step}");
        }
        assert_eq!(total() + outside, deposited.iter().sum::<u128>());
    }
    assert!(outside > 0 && live.len() > 10);
}

#[test]
fn an_outsider_pays_for_the_records_an_approval_stores() {
    let c = config();
    let b = business(&c, 10, 0);
    let long = |n: u8| {
        let mut o = confidential(&b, n, &"ab".repeat(32));
        o.accounts = (0..36u8).map(|i| id(&hex_encode(&[[n; 16], [i; 16]].concat()))).collect();
        o.max_runs = 36;
        o.min_interval_ns = DAY_NS;
        o
    };
    approve(&c, &b, &long(5), &[10]);
    let before = near_sdk::env::storage_usage();
    approve(&c, &b, &long(1), &[10]);
    let bytes = near_sdk::env::storage_usage() - before;
    assert!((5_000..9_000).contains(&bytes), "{bytes}");
    let cost = bytes as u128 * STORAGE_BYTE_COST;
    testing_env!(context("mallory.near", T0, cost - 1, ""));
    fails("ERR_STORAGE_DEPOSIT", || approve(&c, &b, &long(2), &[10]));
    testing_env!(context("mallory.near", T0, cost, ""));
    approve(&c, &b, &long(3), &[10]);
    let mut nobody = config();
    nobody.operator = None;
    at(T0);
    fails("ERR_STORAGE_DEPOSIT", || approve(&nobody, &b, &long(4), &[10]));
}

#[test]
fn a_stolen_phone_cannot_spoil_a_signed_recovery_with_other_actions() {
    let c = config();
    let b = business(&c, 10, 0);
    let (o, _) = order(&b, 1);
    approve(&c, &b, &o, &[10]);
    let d = c.recovery_digest(&b, load_business(&b).nonce, &pk(10), &pk(50), Some(T0 + DAY_NS));
    act(&c, &b, &[10], MemberAction::PauseOrder(o.order_id));
    act(&c, &b, &[10], MemberAction::ResumeOrder(o.order_id));
    let sig = || Base64VecU8(ed(1).sign(&d).to_bytes().to_vec());
    c.begin_recovery(b, pk(10), pk(50), T0 + DAY_NS, sig(), panel([Some(2), Some(3)], &d));
    act(&c, &b, &[10], MemberAction::DisputeRecovery);
    fails("ERR_BAD_GUARDIAN_SIGNATURE", || c.begin_recovery(b, pk(10), pk(50), T0 + DAY_NS, sig(), panel([Some(2), Some(3)], &d)));
}

#[test]
fn a_new_business_needs_the_guardian_for_every_payment_until_a_limit_is_agreed() {
    let c = config();
    at(T0);
    let b = c.register(pk(10), [10; 16]);
    let (o, _) = order(&b, 1);
    let d = c.order_digest(&b, &o);
    fails("ERR_GUARDIAN_REQUIRED", || c.approve_order(b, o.clone(), taps(&[10], &d), None));
    fails("ERR_BAD_GUARDIAN_SIGNATURE", || c.approve_order(b, o.clone(), taps(&[10], &d), guard(2, &d)));
    fails("ERR_NOT_ENOUGH_APPROVALS", || c.approve_order(b, o.clone(), vec![], guard(1, &d)));
    c.approve_order(b, o, taps(&[10], &d), guard(1, &d));
}

#[test]
fn small_orders_cannot_add_up_past_the_daily_limit() {
    let c = config();
    let b = business(&c, 10, 0);
    act(&c, &b, &[10], MemberAction::SetLimit(1300));
    for n in 1..=2 {
        approve(&c, &b, &order(&b, n).0, &[10]);
    }
    fails("ERR_GUARDIAN_REQUIRED", || approve(&c, &b, &order(&b, 3).0, &[10]));
    let (o, _) = order(&b, 4);
    let d = c.order_digest(&b, &o);
    c.approve_order(b, o, taps(&[10], &d), guard(1, &d));
    at(T0 + DAY_NS);
    let mut next = order(&b, 5).0;
    next.end_at_ns = T0 + 2 * DAY_NS;
    approve(&c, &b, &next, &[10]);
}

#[test]
fn a_schedule_counts_every_run_against_the_limit() {
    let c = config();
    let b = business(&c, 10, 0);
    let (o, _) = schedule(&b);
    let all = o.total * o.max_runs as u128;
    act(&c, &b, &[10], MemberAction::SetLimit(all - 1));
    fails("ERR_GUARDIAN_REQUIRED", || approve(&c, &b, &o, &[10]));
    let mut huge = o.clone();
    huge.total = u128::MAX;
    fails("ERR_ORDER", || approve(&c, &b, &huge, &[10]));
}

#[test]
fn a_limit_drops_at_once_and_rises_only_with_the_guardian_after_a_day() {
    let c = config();
    let b = business(&c, 10, 0);
    act(&c, &b, &[10], MemberAction::SetLimit(100));
    assert_eq!(load_business(&b).daily_limit, 100);
    let raise = MemberAction::SetLimit(600);
    let d = c.action_digest(&b, load_business(&b).action_nonce, &raise);
    fails("ERR_GUARDIAN_REQUIRED", || c.member_action(b, raise.clone(), taps(&[10], &d), None));
    act(&c, &b, &[10], raise);
    assert_eq!(load_business(&b).daily_limit, 100);
    at(T0 + DAY_NS - 1);
    let mut o = order(&b, 1).0;
    o.end_at_ns = T0 + 2 * DAY_NS;
    fails("ERR_GUARDIAN_REQUIRED", || approve(&c, &b, &o, &[10]));
    at(T0 + DAY_NS);
    approve(&c, &b, &o, &[10]);
    assert_eq!(load_business(&b).daily_limit, 600);
}

#[test]
fn members_cannot_change_without_the_guardian() {
    let c = config();
    let b = business(&c, 10, 0);
    let a = MemberAction::SetPolicy(vec![Member { key: pk(66), roles: 3 }], 1);
    let d = c.action_digest(&b, 0, &a);
    fails("ERR_GUARDIAN_REQUIRED", || c.member_action(b, a, taps(&[10], &d), None));
}

#[test]
fn a_frozen_business_pays_nothing_and_a_freeze_cannot_be_renewed_at_once() {
    let c = config();
    let b = business(&c, 10, 2000);
    let (o, lines) = order(&b, 1);
    approve(&c, &b, &o, &[10]);
    c.open_run(b, o.order_id);
    let until = T0 + MAX_FREEZE_NS;
    let d = c.freeze_digest(&b, until);
    let sig = |n: u8| guard(n, &d).unwrap();
    fails("ERR_BAD_GUARDIAN_SIGNATURE", || c.freeze_business(b, until, sig(2)));
    fails("ERR_FREEZE_WINDOW", || c.freeze_business(b, until + 1, sig(1)));
    c.freeze_business(b, until, sig(1));
    fails("ERR_FROZEN", || c.pay_lines(b, o.order_id, lines.clone()));
    fails("ERR_FROZEN", || approve(&c, &b, &order(&b, 2).0, &[10]));
    fails("ERR_FROZEN", || act(&c, &b, &[10], MemberAction::SetPolicy(vec![Member { key: pk(66), roles: 3 }], 1)));
    let free = c.action_digest(&b, load_business(&b).action_nonce, &MemberAction::Unfreeze);
    fails("ERR_GUARDIAN_REQUIRED", || c.member_action(b, MemberAction::Unfreeze, taps(&[10], &free), None));
    act(&c, &b, &[10], MemberAction::Unfreeze);
    fails("ERR_FREEZE_COOLDOWN", || c.freeze_business(b, until, sig(1)));
    c.pay_lines(b, o.order_id, lines);
    let other = business(&c, 11, 0);
    fails("ERR_BAD_GUARDIAN_SIGNATURE", || c.freeze_business(other, until, sig(1)));
}

#[test]
fn freezing_does_not_spoil_a_signed_recovery() {
    let c = config();
    let b = business(&c, 10, 0);
    let d = c.recovery_digest(&b, 0, &pk(10), &pk(50), Some(T0 + DAY_NS));
    let until = T0 + DAY_NS;
    c.freeze_business(b, until, guard(1, &c.freeze_digest(&b, until)).unwrap());
    c.begin_recovery(b, pk(10), pk(50), T0 + DAY_NS, guard(1, &d).unwrap(), panel([Some(2), Some(3)], &d));
}

#[test]
fn an_old_recovery_approval_cannot_be_used() {
    let c = config();
    let b = business(&c, 10, 0);
    let begin = |expires: u64, signed: u64| {
        let d = c.recovery_digest(&b, 0, &pk(10), &pk(50), Some(signed));
        c.begin_recovery(b, pk(10), pk(50), expires, guard(1, &d).unwrap(), panel([Some(2), Some(3)], &d));
    };
    let last = T0 + RECOVERY_APPROVAL_TTL_NS;
    fails("ERR_EXPIRED", || begin(last + 1, last + 1));
    fails("ERR_BAD_GUARDIAN_SIGNATURE", || begin(last, last - 1));
    at(last);
    fails("ERR_EXPIRED", || begin(last, last));
    at(last - 1);
    begin(last, last);
}

#[test]
fn money_above_the_launch_cap_is_returned() {
    let mut c = config();
    c.deposit_cap = 1000;
    let b = business(&c, 10, 900);
    let msg = format!("business:{}", hex_encode(&b));
    assert_eq!(c.on_deposit(&id(USDC), 101, &msg), 101);
    assert_eq!(c.on_deposit(&id(USDC), u128::MAX, &msg), u128::MAX);
    assert_eq!(c.on_deposit(&id(USDC), 100, &msg), 0);
    assert_eq!((balance(&b), total()), (1000, 1000));
}

#[test]
fn a_passkey_response_from_inside_another_site_is_refused() {
    let c = config();
    let b = business(&c, 10, 0);
    let (o, _) = order(&b, 1);
    let d = c.order_digest(&b, &o);
    for (end, ok) in [(r#""crossOrigin":true}"#, false), (r#""crossOrigin":false,"topOrigin":"https://evil.example"}"#, false), (r#""other":1}"#, true)] {
        let mut a = tap(10, &d);
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(d);
        a.client_data = format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://{RP}",{end}"#).into_bytes();
        let mut m = a.authenticator_data.clone();
        m.extend_from_slice(&Sha256::digest(&a.client_data));
        let signature: Signature = passkey(10).sign_prehash(&Sha256::digest(&m)).unwrap();
        a.signature = signature.to_bytes().into();
        assert_eq!(a.verify(RP, &d), ok, "{end}");
    }
}

#[test]
fn business_records_survive_storage() {
    let c = config();
    let b = business(&c, 10, 0);
    let mut x = load_business(&b);
    x.pending_limit = Some((7, T0));
    x.window = SpendWindow { entries: vec![(5, 6), (7, u128::MAX)], hour: U64(9) };
    x.frozen_until_ns = 1;
    x.last_freeze_ns = 2;
    assert_eq!(Business::decode(&x.encode()), Some(x));
    assert_eq!(Config::decode(&c.encode()), Some(c));
}
