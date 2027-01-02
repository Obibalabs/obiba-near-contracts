use base64::Engine;
use near_sdk::test_utils::VMContextBuilder;
use near_sdk::testing_env;
use obiba_account::{change_payload, passkey_payload, payment_payload, recovery_payload, time_payload, Change, Limits, ObibaAccount, Purpose};
use obiba_common::codec::hex_encode;
use obiba_common::json::Reader;
use obiba_common::webauthn::PasskeyKey;
use obiba_common::{invoice_preimage, Op, PublicKey, SignedInvoice, SpendWindow};
use obiba_treasury::{leaf, merkle_root, Config, Member, MemberAction, Order};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const FILE: &str = "../test-vectors/approvals-v2.json";
const NETWORK: &str = "mainnet";
const ACCOUNT: &str = "u-7k3x9q2m4p.obiba.near";
const TREASURY: &str = "treasury.obiba.near";
const PAY: &str = "pay.obiba.near";
const USDC: &str = "17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1";

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn point(n: u8) -> PasskeyKey {
    p256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap().verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap()
}

fn ed(n: u8) -> PublicKey {
    PublicKey::ed25519(ed25519_dalek::SigningKey::from_bytes(&[n; 32]).verifying_key().to_bytes())
}

fn on(account: &str) {
    let mut b = VMContextBuilder::new();
    b.current_account_id(account.parse().unwrap());
    testing_env!(b.build());
}

fn read<T>(v: &Value, f: impl Fn(&mut Reader) -> Result<T, ()>) -> T {
    let bytes = v.to_string().into_bytes();
    let mut r = Reader::new(&bytes);
    let out = f(&mut r).unwrap_or_else(|_| panic!("the contract refuses {v}"));
    r.end().unwrap();
    out
}

fn account() -> ObibaAccount {
    ObibaAccount {
        tokens: vec![],
        pay_contract: PAY.parse().unwrap(),
        intents: "intents.near".parse().unwrap(),
        governance: "gov.obiba.near".parse().unwrap(),
        network_id: NETWORK.into(),
        rp_id: "app.obibajk.com".into(),
        guardian: [0; 32],
        desks: [0; 32],
        recovery_key: None,
        nonce: 0,
        change_nonce: 0,
        passkeys: vec![],
        limits: Limits { daily: 0, max_op: None },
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

fn payments() -> Vec<Value> {
    let op = |kind: &str, receiver: &str, memo: Value| {
        json!({"op_id": "0192f5c3a1b27c4d8e9f00112233aabb", "kind": kind, "token": USDC, "receiver": receiver, "amount": "12345678",
            "expires_at_ns": "1800000600000000000", "memo": memo})
    };
    let invoice = |payer: Value| {
        json!({"invoice": {"invoice_id": "a".repeat(32), "merchant": "cafe0000000000000000000000000001", "token": USDC, "amount": "12345678",
            "fee_bps": 100, "expires_at_ns": "1800000900000000000", "reference": "Order 7", "payer": payer}, "signature": b64(&[7; 64])})
    };
    let list = [
        ("transfer", op("Transfer", "alice.near", Value::Null), Value::Null),
        ("transfer_with_memo", op("Transfer", "alice.near", json!("Akwaaba ₵")), Value::Null),
        ("deposit", op("Deposit", "intents.near", json!("ab".repeat(32))), Value::Null),
        ("invoice", op("PayInvoice", PAY, json!("a".repeat(32))), invoice(Value::Null)),
        ("invoice_for_one_payer", op("PayInvoice", PAY, json!("a".repeat(32))), invoice(json!(ACCOUNT))),
    ];
    list.into_iter()
        .map(|(name, op, invoice)| {
            let hash = (!invoice.is_null()).then(|| {
                let i = read(&invoice, SignedInvoice::read);
                Sha256::digest(invoice_preimage(NETWORK, &PAY.parse().unwrap(), &i.invoice)).into()
            });
            let payload = payment_payload(&read(&op, Op::read), hash);
            json!({"name": name, "op": op, "invoice": invoice, "digest": hex_encode(&account().digest(Purpose::Payment, &payload))})
        })
        .collect()
}

fn changes() -> Vec<Value> {
    let key = |n: u8| ed(n).to_string_repr();
    [
        json!({"type": "limits", "daily_limit": "500000000", "max_op_amount": null}),
        json!({"type": "limits", "daily_limit": "0", "max_op_amount": "250000000"}),
        json!({"type": "add_passkey", "passkey": b64(&point(11))}),
        json!({"type": "remove_passkey", "passkey": b64(&point(11))}),
        json!({"type": "add_token", "token": USDC, "decimals": 6}),
        json!({"type": "remove_token", "token": USDC}),
        json!({"type": "unfreeze"}),
        json!({"type": "set_guardian", "public_key": key(5)}),
        json!({"type": "set_desks", "public_keys": [key(6), key(8)]}),
        json!({"type": "set_recovery_key", "public_key": key(7)}),
        json!({"type": "set_recovery_key", "public_key": null}),
        json!({"type": "upgrade", "code_hash": "09".repeat(32)}),
        json!({"type": "cancel_pending"}),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, change)| {
        let nonce = (i as u64) << 33 | 3;
        let payload = change_payload(nonce, &read(&change, Change::read));
        json!({"nonce": nonce.to_string(), "change": change, "digest": hex_encode(&account().digest(Purpose::Change, &payload))})
    })
    .collect()
}

fn treasury() -> Value {
    on(TREASURY);
    let c = Config {
        network_id: NETWORK.into(),
        rp_id: "app.obibajk.com".into(),
        governance: "gov.obiba.near".parse().unwrap(),
        operator: None,
        guardian: ed(1),
        desks: [0; 32],
        intents: "intents.near".parse().unwrap(),
        tokens: vec![],
        paused: false,
        deposit_cap: 0,
    };
    let business = c.business_id(&point(20), &[1; 16]);
    let order = |route: &str, accounts: Value| {
        json!({"order_id": "02".repeat(16), "token": USDC, "root": "03".repeat(32), "line_count": 5, "total": "15000000", "route": route,
            "accounts": accounts, "first_at_ns": "1800000000000000000", "min_interval_ns": "2592000000000000", "max_runs": 2,
            "end_at_ns": "1810000000000000000", "policy_version": 4})
    };
    let orders: Vec<Value> = [order("direct", json!([])), order("intents", json!(["ab".repeat(32), "cd".repeat(32)]))]
        .into_iter()
        .map(|o| json!({"order": o, "digest": hex_encode(&c.order_digest(&business, &read(&o, Order::read)))}))
        .collect();
    let members = vec![Member { key: point(20), roles: 3 }, Member { key: point(21), roles: 1 }];
    let member_json: Vec<Value> = members.iter().map(|m| json!({"key": b64(&m.key), "roles": m.roles})).collect();
    let id = "02".repeat(16);
    let actions: Vec<Value> = [
        (json!({"type": "pause_order", "order_id": id}), MemberAction::PauseOrder([2; 16])),
        (json!({"type": "cancel_order", "order_id": id}), MemberAction::CancelOrder([2; 16])),
        (json!({"type": "resume_order", "order_id": id}), MemberAction::ResumeOrder([2; 16])),
        (json!({"type": "set_policy", "members": member_json, "threshold": 2}), MemberAction::SetPolicy(members, 2)),
        (json!({"type": "dispute_recovery"}), MemberAction::DisputeRecovery),
        (json!({"type": "set_limit", "daily_limit": "2500000000"}), MemberAction::SetLimit(2_500_000_000)),
        (json!({"type": "unfreeze"}), MemberAction::Unfreeze),
    ]
    .into_iter()
    .map(|(j, a)| json!({"nonce": "9", "action": j, "digest": hex_encode(&c.action_digest(&business, 9, &a))}))
    .collect();
    let until = 1_800_000_000_000_000_000u64;
    let recovery: Vec<Value> = [Some(until), None]
        .into_iter()
        .map(|e| json!({"nonce": "9", "cancel": e.is_none(), "expires_at_ns": e.map(|e| e.to_string()), "digest": hex_encode(&c.recovery_digest(&business, 9, &point(20), &point(22), e))}))
        .collect();
    json!({"contract": TREASURY, "founder": b64(&point(20)), "salt": "01".repeat(16), "business": hex_encode(&business), "orders": orders,
        "actions": actions, "recovery": {"old_key": b64(&point(20)), "new_key": b64(&point(22)), "cases": recovery}, "freeze": {"until_ns": until.to_string(), "digest": hex_encode(&c.freeze_digest(&business, until))}, "lists": lists()})
}

fn lists() -> Vec<Value> {
    [1usize, 2, 3, 5, 8]
        .into_iter()
        .map(|n| {
            let lines: Vec<(String, u128)> = (0..n).map(|i| (format!("staff-{i}.near"), 1_000_000 + i as u128)).collect();
            let mut levels = vec![lines.iter().enumerate().map(|(i, (a, v))| leaf(i as u32, &a.parse().unwrap(), *v)).collect::<Vec<_>>()];
            levels[0].resize(n.next_power_of_two(), [0; 32]);
            while levels.last().unwrap().len() > 1 {
                let next = levels.last().unwrap().chunks(2).map(|p| Sha256::digest([&[1u8][..], &p[0], &p[1]].concat()).into()).collect();
                levels.push(next);
            }
            let root = levels.last().unwrap()[0];
            let rows: Vec<Value> = lines
                .iter()
                .enumerate()
                .map(|(i, (a, v))| {
                    let path: Vec<[u8; 32]> = (0..levels.len() - 1).map(|l| levels[l][(i >> l) ^ 1]).collect();
                    assert_eq!(merkle_root(levels[0][i], i as u32, &path), Some(root));
                    json!({"index": i, "receiver": a, "amount": v.to_string(), "path": path.iter().map(|p| hex_encode(p)).collect::<Vec<_>>()})
                })
                .collect();
            json!({"root": hex_encode(&root), "lines": rows})
        })
        .collect()
}

#[test]
fn the_published_approval_values_match_the_contracts() {
    on(ACCOUNT);
    let c = account();
    let time = |p: Purpose| hex_encode(&c.digest(p, &time_payload(8, 1_800_000_000_000_000_000)));
    let until = 1_800_000_000_000_000_000u64;
    let v = json!({
        "network_id": NETWORK, "account": ACCOUNT, "pay_contract": PAY, "payments": payments(), "changes": changes(),
        "recovery": {"nonce": "8", "new_key": b64(&point(50)), "expires_at_ns": until.to_string(),
            "begin": hex_encode(&c.digest(Purpose::BeginRecovery, &recovery_payload(8, &point(50), until))),
            "cancel": hex_encode(&c.digest(Purpose::CancelRecovery, &passkey_payload(8, &point(50))))},
        "guardian": {"nonce": "8", "until_ns": "1800000000000000000", "freeze": time(Purpose::Freeze),
            "veto": hex_encode(&c.digest(Purpose::Veto, &time_payload(8, 0)))},
        "treasury": treasury(),
    });
    if std::env::var("OBIBA_WRITE_VECTORS").is_ok() {
        std::fs::write(FILE, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
    }
    let saved: Value = serde_json::from_str(&std::fs::read_to_string(FILE).unwrap()).unwrap();
    assert_eq!(saved, v);
}
