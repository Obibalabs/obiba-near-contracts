use base64::Engine;
use ed25519_dalek::Signer;
use near_sdk::test_utils::VMContextBuilder;
use near_sdk::testing_env;
use near_workspaces::network::Sandbox;
use near_workspaces::result::ExecutionFinalResult;
use near_workspaces::types::{Gas, NearToken};
use near_workspaces::{Account, AccountId, Contract, Worker};
use obiba_account::{change_payload, payment_payload, recovery_payload, Change, Limits, ObibaAccount, Purpose};
use obiba_common::codec::hex_encode;
use obiba_common::json::Writer;
use obiba_common::webauthn::{Assertion, PasskeyKey};
use obiba_common::{invoice_preimage, Base64VecU8, Invoice, Op, OpKind, PublicKey, SignedInvoice, SpendWindow, U128, U64};
use obiba_treasury::{leaf, Config, Order, Route};
use p256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const RP: &str = "app.obibajk.com";
const DAY: u64 = 24 * 3600;

fn wasm(name: &str) -> Vec<u8> {
    std::fs::read(format!("../target/near/{name}/{name}.wasm")).expect("run ./build.sh first")
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn id(a: &AccountId) -> obiba_common::AccountId {
    a.as_str().parse().unwrap()
}

fn ed(n: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[n; 32])
}

fn edk(n: u8) -> [u8; 32] {
    ed(n).verifying_key().to_bytes()
}

fn ed_text(n: u8) -> String {
    PublicKey::ed25519(edk(n)).to_string_repr()
}

fn passkey(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

fn pk(n: u8) -> PasskeyKey {
    passkey(n).verifying_key().to_encoded_point(true).as_bytes().try_into().unwrap()
}

fn tap(n: u8, digest: &[u8; 32]) -> Value {
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
    let client = format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"https://{RP}","crossOrigin":false}}"#);
    let mut auth = Sha256::digest(RP).to_vec();
    auth.extend_from_slice(&[0x1d, 0, 0, 0, 0]);
    let mut m = auth.clone();
    m.extend_from_slice(&Sha256::digest(client.as_bytes()));
    let mut sig: Signature = passkey(n).sign_prehash(&Sha256::digest(&m)).unwrap();
    let low = sig.normalize_s().unwrap_or(sig);
    sig = if n == 10 { Signature::from_scalars(low.r(), -low.s()).unwrap() } else { low };
    let a = Assertion { key: pk(n), authenticator_data: auth, client_data: client.into_bytes(), signature: sig.to_bytes().into() };
    json!({"key": b64(&a.key), "authenticator_data": b64(&a.authenticator_data), "client_data": b64(&a.client_data), "signature": b64(&a.signature)})
}

fn proof(n: u8, digest: &[u8; 32]) -> String {
    b64(&ed(n).sign(digest).to_bytes())
}

fn json_of(f: impl FnOnce(&mut Writer)) -> Value {
    let mut w = Writer::new();
    f(&mut w);
    serde_json::from_str(&w.0).unwrap()
}

fn become_contract(who: &AccountId) {
    let mut b = VMContextBuilder::new();
    b.current_account_id(who.as_str().parse().unwrap());
    testing_env!(b.build());
}

struct Env {
    worker: Worker<Sandbox>,
    usdc: Contract,
    intents: Contract,
    pay: Contract,
    treasury: Contract,
    gov: Contract,
    signers: Vec<Account>,
    guard: Account,
    relay: Account,
    parent: Account,
    user: Contract,
    alice: Account,
    business: String,
}

fn ok(r: &ExecutionFinalResult) {
    assert!(r.is_success() && r.receipt_failures().is_empty(), "{:?}", r.failures());
}

fn refused(r: &ExecutionFinalResult, error: &str) {
    let text = format!("{:?}", r.failures());
    assert!(text.contains(error), "expected {error}, got {text}");
}

async fn call(by: &Account, to: &AccountId, method: &str, args: Value) -> anyhow::Result<ExecutionFinalResult> {
    Ok(by.call(to, method).args_json(args).gas(Gas::from_tgas(300)).transact().await?)
}

async fn view(c: &Contract, method: &str, args: Value) -> anyhow::Result<Value> {
    Ok(c.view(method).args_json(args).await?.json()?)
}

impl Env {
    async fn now(&self) -> anyhow::Result<u64> {
        Ok(self.worker.view_block().await?.timestamp())
    }

    async fn age(&self, who: &AccountId, seconds: u64) -> anyhow::Result<()> {
        let now = self.now().await?;
        let shift = seconds * 1_000_000_000;
        let range = now - 40 * DAY * 1_000_000_000..now + 40 * DAY * 1_000_000_000;
        let mut changed = 0;
        for (key, mut value) in self.worker.view_state(who).await? {
            let mut i = 0;
            while i + 8 <= value.len() {
                let t = u64::from_le_bytes(value[i..i + 8].try_into()?);
                if range.contains(&t) {
                    value[i..i + 8].copy_from_slice(&(t - shift).to_le_bytes());
                    changed += 1;
                    i += 7;
                }
                i += 1;
            }
            self.worker.patch_state(who, &key, &value).await?;
        }
        assert!(changed > 0, "nothing was waiting");
        Ok(())
    }

    async fn balance(&self, who: &AccountId) -> anyhow::Result<u128> {
        Ok(view(&self.usdc, "ft_balance_of", json!({"account_id": who})).await?.as_str().unwrap().parse()?)
    }

    async fn ledger(&self) -> anyhow::Result<u128> {
        let v = view(&self.treasury, "get_balance", json!({"business": self.business, "token": self.usdc.id()})).await?;
        Ok(v.as_str().unwrap().parse()?)
    }

    async fn register(&self, who: &AccountId) -> anyhow::Result<()> {
        let r = self.usdc.call("storage_deposit").args_json(json!({"account_id": who})).deposit(NearToken::from_millinear(125)).transact().await?;
        ok(&r);
        Ok(())
    }

    fn digest(&self, purpose: Purpose, payload: &[u8]) -> [u8; 32] {
        become_contract(self.user.id());
        let c = ObibaAccount {
            tokens: vec![],
            pay_contract: id(self.pay.id()),
            intents: id(self.intents.id()),
            governance: id(self.gov.id()),
            network_id: "sandbox".into(),
            rp_id: RP.into(),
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
        };
        c.digest(purpose, payload)
    }

    async fn op(&self, n: u8, kind: OpKind, to: &AccountId, amount: u128, memo: Option<String>) -> anyhow::Result<Op> {
        Ok(Op {
            op_id: format!("{n:032x}"),
            kind,
            token: id(self.usdc.id()),
            receiver: id(to),
            amount: U128(amount),
            expires_at_ns: U64(self.now().await? + 1800 * 1_000_000_000),
            memo,
        })
    }

    async fn execute(&self, op: &Op, invoice: Option<&SignedInvoice>, key: u8) -> anyhow::Result<ExecutionFinalResult> {
        let hash = invoice.map(|i| Sha256::digest(invoice_preimage("sandbox", &id(self.pay.id()), &i.invoice)).into());
        let d = self.digest(Purpose::Payment, &payment_payload(op, hash));
        let mut args = json!({"op": json_of(|w| op.write(w)), "approval": tap(key, &d), "proofs": {"guardian": proof(1, &d)}});
        if let Some(i) = invoice {
            args["invoice"] = json_of(|w| i.write(w));
        }
        call(&self.relay, self.user.id(), "execute", args).await
    }

    async fn invoice(&self, n: u8, amount: u128, business: &str) -> anyhow::Result<SignedInvoice> {
        let invoice = Invoice {
            invoice_id: format!("{n:032x}"),
            merchant: business.parse().unwrap(),
            token: id(self.usdc.id()),
            amount: U128(amount),
            fee_bps: 100,
            expires_at_ns: U64(self.now().await? + 3000 * 1_000_000_000),
            reference: None,
            payer: Some(id(self.user.id())),
        };
        let d = Sha256::digest(invoice_preimage("sandbox", &id(self.pay.id()), &invoice));
        Ok(SignedInvoice { invoice, signature: Base64VecU8(ed(3).sign(&d).to_bytes().to_vec()) })
    }

    async fn pay_invoice(&self, n: u8, i: &SignedInvoice) -> anyhow::Result<ExecutionFinalResult> {
        let op = self.op(n, OpKind::PayInvoice, self.pay.id(), i.invoice.amount.0, Some(i.invoice.invoice_id.clone())).await?;
        self.execute(&op, Some(i), 10).await
    }

    fn business_bytes(&self) -> [u8; 16] {
        obiba_common::codec::hex_decode(&self.business).unwrap().try_into().unwrap()
    }

    fn treasury_config(&self) -> Config {
        become_contract(self.treasury.id());
        Config {
            network_id: "sandbox".into(),
            rp_id: RP.into(),
            governance: id(self.gov.id()),
            operator: None,
            guardian: PublicKey::ed25519(edk(1)),
            desks: [0; 32],
            intents: id(self.intents.id()),
            tokens: vec![],
            paused: false,
            deposit_cap: 0,
        }
    }

    async fn approve_order(&self, o: &Order, key: u8) -> anyhow::Result<ExecutionFinalResult> {
        let d = self.treasury_config().order_digest(&self.business_bytes(), o);
        let args = json!({"business": self.business, "approvals": [tap(key, &d)], "guardian_sig": proof(1, &d), "order": {
            "order_id": hex_encode(&o.order_id), "token": o.token.as_str(), "root": hex_encode(&o.root), "line_count": o.line_count,
            "total": o.total.to_string(), "route": if o.route == Route::Direct { "direct" } else { "intents" },
            "accounts": o.accounts.iter().map(|a| a.as_str()).collect::<Vec<_>>(), "first_at_ns": o.first_at_ns.to_string(),
            "min_interval_ns": o.min_interval_ns.to_string(), "max_runs": o.max_runs, "end_at_ns": o.end_at_ns.to_string(),
            "policy_version": o.policy_version}});
        call(&self.relay, self.treasury.id(), "approve_order", args).await
    }

    async fn propose(&self, by: usize, method: &str, args: Value) -> anyhow::Result<String> {
        let r = call(&self.signers[by], self.gov.id(), method, args).await?;
        ok(&r);
        Ok(r.json()?)
    }

    async fn gov(&self, by: usize, method: &str, proposal: &str) -> anyhow::Result<ExecutionFinalResult> {
        call(&self.signers[by], self.gov.id(), method, json!({"id": proposal})).await
    }

    async fn change(&self, nonce: u64, c: &Change, body: Value) -> anyhow::Result<ExecutionFinalResult> {
        let d = self.digest(Purpose::Change, &change_payload(nonce, c));
        call(&self.relay, self.user.id(), "change", json!({"change": body, "approval": tap(10, &d), "proofs": {"guardian": proof(1, &d)}})).await
    }
}

async fn setup() -> anyhow::Result<Env> {
    let worker = near_workspaces::sandbox().await?;
    let root = worker.root_account()?;
    let new = |parent: Account, name: &'static str, near: u128| async move {
        parent.create_subaccount(name).initial_balance(NearToken::from_near(near)).transact().await?.into_result().map_err(anyhow::Error::from)
    };
    let usdc = new(root.clone(), "usdc", 60).await?.deploy(&wasm("obiba_mock_ft")).await?.into_result()?;
    ok(&usdc.call("new").args_json(json!({"owner_id": usdc.id(), "total_supply": "1000000000000"})).transact().await?);
    let intents = new(root.clone(), "intents", 20).await?.deploy(&wasm("obiba_mock_ft")).await?.into_result()?;
    ok(&intents.call("new").args_json(json!({"owner_id": intents.id(), "total_supply": "1"})).transact().await?);
    let parent = new(root.clone(), "obiba", 200).await?;
    let gov = new(parent.clone(), "gov", 10).await?.deploy(&wasm("obiba_governance")).await?.into_result()?;
    let pay = new(parent.clone(), "pay", 10).await?.deploy(&wasm("obiba_pay")).await?.into_result()?;
    let treasury = new(parent.clone(), "treasury", 10).await?.deploy(&wasm("obiba_treasury")).await?.into_result()?;
    let mut signers = vec![];
    for n in ["sa", "sb", "sc", "sx", "sy", "sz"] {
        signers.push(new(root.clone(), n, 5).await?);
    }
    let guard = new(root.clone(), "guard", 5).await?;
    let relay = new(root.clone(), "relay", 50).await?;
    let alice = new(root.clone(), "alice", 5).await?;
    let names = |r: std::ops::Range<usize>| signers[r].iter().map(|s| s.id().to_string()).collect::<Vec<_>>();
    ok(&gov.call("new").args_json(json!({"signers": names(0..3), "guardian": guard.id(), "standby": names(3..6)})).transact().await?);
    ok(&pay
        .call("new")
        .args_json(json!({"tokens": [usdc.id()], "network_id": "sandbox", "governance": gov.id(), "operator": relay.id(), "invoice_key": ed_text(3),
            "fee_bps": 100, "fee_receiver": alice.id(), "business_treasury": treasury.id()}))
        .transact()
        .await?);
    ok(&treasury
        .call("new")
        .args_json(json!({"network_id": "sandbox", "rp_id": RP, "governance": gov.id(), "operator": relay.id(), "guardian": ed_text(1),
            "desks": [ed_text(2), ed_text(3)], "intents": intents.id(), "tokens": [usdc.id()], "deposit_cap": "1000000000"}))
        .transact()
        .await?);
    let user_id: AccountId = format!("u-1.{}", parent.id()).parse()?;
    let r = parent
        .batch(&user_id)
        .create_account()
        .transfer(NearToken::from_near(2))
        .deploy(&wasm("obiba_account"))
        .call(
            near_workspaces::operations::Function::new("new")
                .args_json(json!({"tokens": [{"token": usdc.id(), "decimals": 6}], "pay_contract": pay.id(), "intents": intents.id(),
                    "governance": gov.id(), "network_id": "sandbox", "rp_id": RP, "guardian": ed_text(1), "desks": [ed_text(2), ed_text(3)],
                    "passkey": b64(&pk(10)), "daily_limit": "0"}))
                .gas(Gas::from_tgas(50)),
        )
        .transact()
        .await?;
    ok(&r);
    let user = Contract::from_secret_key(user_id, parent.secret_key().clone(), &worker);
    let r = call(&relay, treasury.id(), "register_business", json!({"founder": b64(&pk(20)), "salt": "01".repeat(16)})).await?;
    ok(&r);
    let business: String = r.json()?;
    ok(&call(&relay, pay.id(), "register_merchant", json!({"merchant": business})).await?);
    let e = Env { worker, usdc, intents, pay, treasury, gov, signers, guard, relay, parent, user, alice, business };
    for who in [e.pay.id(), e.treasury.id(), e.user.id(), e.alice.id(), e.intents.id()] {
        e.register(who).await?;
    }
    let r = e.usdc.call("ft_transfer").args_json(json!({"receiver_id": e.user.id(), "amount": "100000000"})).deposit(NearToken::from_yoctonear(1)).transact().await?;
    ok(&r);
    Ok(e)
}

fn staff(e: &Env, names: &[&AccountId], amount: u128) -> ([u8; 32], Vec<Value>) {
    become_contract(e.treasury.id());
    let mut level: Vec<[u8; 32]> = names.iter().enumerate().map(|(i, a)| leaf(i as u32, &id(a), amount)).collect();
    assert_eq!(level.len(), 2);
    let paths = [vec![hex_encode(&level[1])], vec![hex_encode(&level[0])]];
    let mut b = vec![1u8];
    b.extend_from_slice(&level.remove(0));
    b.extend_from_slice(&level.remove(0));
    let lines = names.iter().zip(paths).enumerate().map(|(i, (a, p))| json!({"index": i, "receiver": a, "amount": amount.to_string(), "path": p})).collect();
    (Sha256::digest(&b).into(), lines)
}

#[tokio::test]
async fn customer_payment_invoice_and_payroll_work_together() -> anyhow::Result<()> {
    let e = setup().await?;
    assert!(e.worker.view_access_keys(e.user.id()).await?.is_empty());
    let o = e.op(1, OpKind::Transfer, e.alice.id(), 1_000_000, None).await?;
    refused(&e.execute(&o, None, 11).await?, "ERR_UNKNOWN_PASSKEY");
    let r = e.execute(&o, None, 10).await?;
    ok(&r);
    println!("GAS payment {}", r.total_gas_burnt);
    refused(&e.execute(&o, None, 10).await?, "ERR_OP_REPLAY");
    assert_eq!(e.balance(e.alice.id()).await?, 1_000_000);

    let i = e.invoice(7, 50_000_000, &e.business).await?;
    let r = e.pay_invoice(2, &i).await?;
    ok(&r);
    println!("GAS invoice {}", r.total_gas_burnt);
    assert_eq!(e.ledger().await?, 49_500_000);
    assert_eq!(e.balance(e.treasury.id()).await?, 49_500_000);
    assert_eq!(e.balance(e.pay.id()).await?, 500_000);
    let before = e.balance(e.user.id()).await?;
    let _ = e.pay_invoice(3, &i).await?;
    assert_eq!(e.balance(e.user.id()).await?, before);
    let forged = SignedInvoice { signature: Base64VecU8(vec![1; 64]), ..e.invoice(8, 1_000_000, &e.business).await? };
    let _ = e.pay_invoice(4, &forged).await?;
    let unknown = e.invoice(9, 1_000_000, &"0".repeat(32)).await?;
    let _ = e.pay_invoice(5, &unknown).await?;
    assert_eq!(e.balance(e.user.id()).await?, before);

    let now = e.now().await?;
    let (root, lines) = staff(&e, &[e.alice.id(), e.guard.id()], 10_000_000);
    let mut order = Order {
        order_id: [1; 16],
        token: id(e.usdc.id()),
        root,
        line_count: 2,
        total: 20_000_000,
        route: Route::Direct,
        accounts: vec![],
        first_at_ns: now,
        min_interval_ns: 0,
        max_runs: 1,
        end_at_ns: now + DAY * 1_000_000_000,
        policy_version: 1,
    };
    refused(&e.approve_order(&order, 10).await?, "ERR_NOT_ALLOWED");
    ok(&e.approve_order(&order, 20).await?);
    let run = json!({"business": e.business, "order_id": "01".repeat(16)});
    ok(&call(&e.relay, e.treasury.id(), "open_run", run.clone()).await?);
    let mut pay_both = run.clone();
    pay_both["lines"] = json!(lines);
    let r = call(&e.relay, e.treasury.id(), "pay_lines", pay_both).await?;
    assert_eq!(r.receipt_failures().len(), 1);
    println!("GAS two payroll lines {}", r.total_gas_burnt);
    assert_eq!(e.balance(e.alice.id()).await?, 11_000_000);
    e.register(e.guard.id()).await?;
    let mut again = run.clone();
    again["lines"] = json!([lines[0]]);
    refused(&call(&e.relay, e.treasury.id(), "pay_lines", again.clone()).await?, "ERR_LINE_ALREADY_PAID");
    again["lines"] = json!([lines[1]]);
    ok(&call(&e.relay, e.treasury.id(), "pay_lines", again).await?);
    assert_eq!(e.balance(e.guard.id()).await?, 10_000_000);
    ok(&call(&e.relay, e.treasury.id(), "close_run", run).await?);

    order.order_id = [2; 16];
    order.route = Route::Intents;
    order.accounts = vec!["ab".repeat(32).parse().unwrap()];
    ok(&e.approve_order(&order, 20).await?);
    let run = json!({"business": e.business, "order_id": "02".repeat(16)});
    ok(&call(&e.relay, e.treasury.id(), "open_run", run.clone()).await?);
    let r = call(&e.relay, e.treasury.id(), "fund_run", run.clone()).await?;
    ok(&r);
    assert!(r.logs().iter().any(|l| l.contains(&format!("credited {} 20000000 {}", e.treasury.id(), "ab".repeat(32)))));
    ok(&call(&e.relay, e.treasury.id(), "close_run", run).await?);
    assert_eq!(e.balance(e.intents.id()).await?, 20_000_000);
    assert_eq!(e.ledger().await?, 9_500_000);
    let total = view(&e.treasury, "get_total", json!({"token": e.usdc.id()})).await?;
    assert_eq!(total.as_str().unwrap().parse::<u128>()?, e.balance(e.treasury.id()).await?);
    Ok(())
}

#[tokio::test]
async fn governance_pauses_and_changes_fees_only_as_agreed() -> anyhow::Result<()> {
    let e = setup().await?;
    refused(&call(&e.relay, e.pay.id(), "pause", json!({})).await?, "1 yoctoNEAR");
    ok(&call(&e.signers[2], e.gov.id(), "pause", json!({"target": e.pay.id()})).await?);
    assert_eq!(view(&e.pay, "get_config", json!({})).await?["paused"], true);
    let p = e.propose(0, "propose_call", json!({"receiver": e.pay.id(), "method": "unpause", "args": "{}"})).await?;
    refused(&e.gov(0, "execute", &p).await?, "ERR_NOT_APPROVED");
    ok(&e.gov(1, "approve", &p).await?);
    ok(&e.gov(1, "execute", &p).await?);
    assert_eq!(view(&e.pay, "get_config", json!({})).await?["paused"], false);

    let fee = json!({"receiver": e.pay.id(), "method": "set_fee", "args": "{\"fee_bps\":80}"});
    let p = e.propose(0, "propose_call", fee.clone()).await?;
    ok(&e.gov(1, "approve", &p).await?);
    refused(&e.gov(0, "execute", &p).await?, "ERR_NOT_READY");
    let bad = e.propose(2, "propose_call", fee).await?;
    ok(&e.gov(1, "approve", &bad).await?);
    ok(&call(&e.guard, e.gov.id(), "veto", json!({"id": bad})).await?);
    e.age(e.gov.id(), DAY).await?;
    refused(&e.gov(0, "execute", &bad).await?, "ERR_UNKNOWN_PROPOSAL");
    ok(&e.gov(0, "execute", &p).await?);
    assert_eq!(view(&e.pay, "get_config", json!({})).await?["fee_bps"], 80);
    Ok(())
}

#[tokio::test]
async fn standby_signers_take_over_after_two_keys_are_stolen() -> anyhow::Result<()> {
    let e = setup().await?;
    let thief = json!({"signers": ["m.near", "n.near", "o.near"]});
    let p = e.propose(1, "propose_signers", thief).await?;
    ok(&e.gov(2, "approve", &p).await?);
    ok(&call(&e.guard, e.gov.id(), "begin_standby", json!({})).await?);
    refused(&call(&e.relay, e.gov.id(), "complete_standby", json!({})).await?, "ERR_NOT_READY");
    e.age(e.gov.id(), 7 * DAY).await?;
    refused(&e.gov(1, "execute", &p).await?, "ERR_LOCKED");
    ok(&call(&e.relay, e.gov.id(), "complete_standby", json!({})).await?);
    refused(&call(&e.signers[1], e.gov.id(), "propose_code", json!({"code_hash": "ab".repeat(32)})).await?, "ERR_NOT_SIGNER");
    e.propose(3, "propose_code", json!({"code_hash": "ab".repeat(32)})).await?;
    Ok(())
}

fn next_version(name: &str) -> Vec<u8> {
    let mut code = wasm(name);
    code.extend_from_slice(&[0, 3, 1, b'v', b'2']);
    code
}

#[tokio::test]
async fn upgrades_need_approval_and_keep_money_and_records() -> anyhow::Result<()> {
    let e = setup().await?;
    ok(&e.pay_invoice(1, &e.invoice(7, 10_000_000, &e.business).await?).await?);
    let treasury_code = next_version("obiba_treasury");
    let account_code = next_version("obiba_account");
    let treasury_hash = hex_encode(&Sha256::digest(&treasury_code));
    let account_hash: [u8; 32] = Sha256::digest(&account_code).into();
    let deploy = |code: Vec<u8>| e.relay.call(e.treasury.id(), "deploy_code").args(code).gas(Gas::from_tgas(300)).transact();
    refused(&deploy(treasury_code.clone()).await?, "ERR_NO_CODE_APPROVED");

    let args = json!({"code_hash": treasury_hash}).to_string();
    let p = e.propose(0, "propose_call", json!({"receiver": e.treasury.id(), "method": "approve_code", "args": args})).await?;
    ok(&e.gov(1, "approve", &p).await?);
    let release = e.propose(0, "propose_release", json!({"code_hash": hex_encode(&account_hash)})).await?;
    ok(&e.usdc.call("publish").args(account_code).gas(Gas::from_tgas(300)).transact().await?);
    ok(&e.change(0, &Change::Upgrade(account_hash), json!({"type": "upgrade", "code_hash": hex_encode(&account_hash)})).await?);
    refused(&call(&e.relay, e.user.id(), "apply_upgrade", json!({})).await?, "ERR_UPGRADE_NOT_READY");
    e.age(e.gov.id(), DAY).await?;
    e.age(e.user.id(), DAY).await?;
    ok(&e.gov(0, "execute", &p).await?);
    refused(&deploy(wasm("obiba_treasury")).await?, "ERR_CODE_HASH");
    let r = deploy(treasury_code.clone()).await?;
    ok(&r);
    println!("GAS treasury upgrade {}", r.total_gas_burnt);
    assert_eq!(hex_encode(&Sha256::digest(&e.treasury.view_code().await?)), treasury_hash);
    assert_eq!(e.ledger().await?, 9_900_000);
    refused(&deploy(treasury_code).await?, "ERR_NO_CODE_APPROVED");

    refused(&call(&e.relay, e.user.id(), "apply_upgrade", json!({})).await?, "ERR_UPGRADE_NOT_READY");
    e.age(e.user.id(), DAY).await?;
    refused(&call(&e.relay, e.user.id(), "apply_upgrade", json!({})).await?, "ERR_NOT_A_RELEASE");
    ok(&e.gov(1, "approve", &release).await?);
    e.age(e.gov.id(), DAY).await?;
    ok(&e.gov(1, "execute", &release).await?);
    let r = call(&e.relay, e.user.id(), "apply_upgrade", json!({})).await?;
    ok(&r);
    println!("GAS account upgrade {}", r.total_gas_burnt);
    assert!(r.logs().iter().any(|l| l.contains("code_upgraded")));
    let o = e.op(9, OpKind::Transfer, e.alice.id(), 1_000_000, None).await?;
    ok(&e.execute(&o, None, 10).await?);
    Ok(())
}

#[tokio::test]
async fn a_lost_phone_is_recovered_only_with_the_guardian_and_both_desks() -> anyhow::Result<()> {
    let e = setup().await?;
    let until = e.now().await? + DAY / 2 * 1_000_000_000;
    let d = e.digest(Purpose::BeginRecovery, &recovery_payload(0, &pk(50), until));
    let begin = |proofs: Value| call(&e.relay, e.user.id(), "begin_recovery", json!({"recovery": {"new_key": b64(&pk(50)), "expires_at_ns": until.to_string()}, "proofs": proofs}));
    refused(&begin(json!({"guardian": proof(1, &d)})).await?, "ERR_TWO_PROOFS_REQUIRED");
    let panel = |sigs: Value| json!({"keys": [ed_text(2), ed_text(3)], "sigs": sigs});
    refused(&begin(json!({"guardian": proof(1, &d), "desks": panel(json!([proof(1, &d), proof(3, &d)]))})).await?, "ERR_BAD_PROOF");
    refused(&begin(json!({"guardian": proof(1, &d), "desks": panel(json!([proof(2, &d), null]))})).await?, "ERR_BOTH_DESKS_REQUIRED");
    let r = begin(json!({"guardian": proof(1, &d), "desks": panel(json!([proof(2, &d), proof(3, &d)]))})).await?;
    ok(&r);
    println!("GAS begin recovery {}", r.total_gas_burnt);
    refused(&call(&e.relay, e.user.id(), "complete_recovery", json!({})).await?, "ERR_RECOVERY_NOT_READY");
    e.age(e.user.id(), DAY).await?;
    ok(&call(&e.relay, e.user.id(), "complete_recovery", json!({})).await?);
    let o = e.op(1, OpKind::Transfer, e.alice.id(), 1_000_000, None).await?;
    refused(&e.execute(&o, None, 10).await?, "ERR_UNKNOWN_PASSKEY");
    ok(&e.execute(&o, None, 50).await?);
    assert!(e.parent.view_account().await?.balance.as_near() > 0);
    Ok(())
}
