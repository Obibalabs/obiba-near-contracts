<h1 align="center">Obiba</h1>

<p align="center"><b>A bank account on NEAR that no bank controls.</b></p>

<p align="center">Self-custodial stablecoin accounts with the safety of a bank: passkey payments, daily limits, a guardian co-signer, account recovery, business payroll and signed-invoice payments.<br/>Enforced by the contract. Not by us.</p>

<p align="center"><a href="#how-it-works">How it works</a> · <a href="#for-businesses">For businesses</a> · <a href="#live-on-near-mainnet">Live on NEAR mainnet</a> · <a href="#run-it">Run it</a></p>

---

Crypto gives you custody but no safety net. Banks give you a safety net but take custody. **Obiba gives you both.** Your money sits in your own NEAR account, and the rules that protect it live on-chain, enforced on every payment.

|             **0**              |             **12 h**             |             **2 of 3**              |              **189**              |
| :----------------------------: | :------------------------------: | :---------------------------------: | :-------------------------------: |
| access keys on a user account  | wait before a recovery completes | signers to change the shared rules  | tests, 5 full runs on a local chain |

## Live on NEAR mainnet

Payments, business Treasury and governance are deployed on NEAR mainnet. None of them holds an access key, so nobody can change the code without governance.

| Contract | Address | Live code hash |
| -------- | ------- | -------------- |
| Payments | [`pay.obibajk.near`](https://nearblocks.io/address/pay.obibajk.near) | `GEWXZZ8umoumQmoxDxJ76dMKDa5Covt3q8coJqP9RBnK` |
| Business Treasury | [`treasury.obibajk.near`](https://nearblocks.io/address/treasury.obibajk.near) | `9GURt1jhJeuPYaR2qYpHtNsY4ittUfXykRHrz7f1d44G` |
| Governance | [`governance.obibajk.near`](https://nearblocks.io/address/governance.obibajk.near) | `AAitPGW1zavQ69Eo5WH8ZaU9UeQRZXhzqv4gV15dyGha` |
| Customer accounts | Created under `obibajk.near` | `Hksc4sbDPAdr44wBhRNcyE6Krv9rbQcgstPKHQU5SdXi` |

## How it works

```mermaid
flowchart LR
    Passkey["<b>Your passkey</b><br/>approves every payment"] --> Account["<b>obiba-account</b><br/>your own account"]
    Guardian["<b>Guardian</b><br/>co-signs above the limit"] -.-> Account
    Account -->|send| Anyone["Any NEAR account"]
    Account -->|deposit| Intents["NEAR Intents"]
    Account -->|pay invoice| Pay["<b>obiba-pay</b><br/>verifies, settles, takes the fee"]
    Pay --> Treasury["<b>obiba-treasury</b><br/>one ledger per business"]
    Treasury -->|payroll| Team["Team members"]
    Governance["<b>obiba-governance</b><br/>2 of 3 signers, public delay"] -.->|rules| Pay
    Governance -.->|rules| Treasury
```

|                                      |                                                                                                                            |
| ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| **Your face or fingerprint pays**    | The contract checks a passkey signature over the exact payment. The account holds no access keys at all. |
| **Spend freely, up to your limit**   | A rolling 24-hour limit, counted in dollars across every stablecoin.                                                       |
| **Big payments need two signatures** | Above the limit, the guardian must also sign that exact payment. On its own, the guardian can't move a cent.                |
| **Lose your device, not your money** | Recovery takes 12 hours and needs separate approvals. Your existing passkey can stop it.                                    |
| **Invoices that can't be gamed**     | `obiba-pay` settles only an exact match to an Obiba-signed invoice. Anything else bounces back in the same transaction.    |
| **Every stablecoin, one limit**      | Every token shares the same limit, and new ones go live without a redeploy.                                                                         |

## For businesses

- **A Treasury for each business.** Its own balance, members and approval rule: one approver or two.
- **Payroll in one approval.** One signature covers every payout, the total and the end date. Each line is paid once.
- **Recurring payroll.** Approve a schedule once, for up to 36 runs. Any approver or admin can pause or cancel it.
- **Confidential payroll.** Through NEAR Intents, the contract sees the approved total. Who was paid, and how much each, stays out of it.

## Built different

- **One contract, every user.** `obiba-account` is a NEAR global contract: deployed once, shared by every account.
- **No SDK, no bloat.** All four contracts are `no_std` Rust on a runtime we wrote ourselves. Builds are reproducible to the byte.
- **Nothing gets stuck.** Failed transfers give the limit back, and failed business payouts are held and retryable.
- **Changes happen in the open.** Fee, invoice key and token changes need two of three signers and wait 24 hours in public. The fee can never exceed 1%.
- **Your code changes only if you agree.** Moving an account to a new version needs your passkey, the guardian and 48 hours.

## Run it

```bash
./build.sh                                                     # rustc 1.96.0 + wasm-opt 133
(cd mock-ft && cargo near build non-reproducible-wasm --no-abi)
cargo test --workspace -- --test-threads=2                    # 189 tests
```

---

## Reference

<details>
<summary><b>How a payment flows</b></summary>

```mermaid
sequenceDiagram
    participant D as Passkey
    participant A as obiba-account
    participant T as Stablecoin
    participant P as obiba-pay
    participant B as obiba-treasury

    D->>A: execute(op, invoice, approval)
    A->>A: passkey · not frozen · within limit (or guardian signed) · not a replay
    A->>T: ft_transfer_call(amount, invoice)
    T->>P: ft_on_transfer
    P->>P: invoice signature · business · payer · expiry · token · amount · fee
    alt valid
        P->>B: amount − fee, credited to the business
    else invalid
        P-->>A: full refund
    end
    A->>A: mark done or failed, release unused limit
```

Anyone can deliver a request. It works only with the customer's passkey signature.

</details>

<details>
<summary><b>obiba-account: rules</b></summary>

| Rule            | Value                                                                                            |
| --------------- | ------------------------------------------------------------------------------------------------ |
| Daily limit     | Rolling 24 h, in 6-decimal USD, shared across tokens, rounded up                                 |
| Per-payment cap | Optional `max_op_amount`; when set, refused even with the guardian                               |
| Raise a limit   | Passkey + guardian, then 24 h                                                                    |
| Lower a limit   | Passkey alone, immediate                                                                         |
| Payment expiry  | At most 1 h ahead                                                                                |
| Replay          | Every op has a unique 128-bit `op_id`                                                            |
| Passkeys        | Up to 5; adding or removing one needs the guardian                                               |
| Freeze          | Up to 72 h, once per 7 days; lowering limits still works                                         |
| Guardian change | Immediate with the guardian, both desks or the recovery key; 7 days with the passkey alone       |
| Upgrade         | Passkey + guardian, then 48 h, and only to a version published by governance                     |
| Tokens          | Up to 16; decimals fixed once registered; unregistered tokens need the guardian                  |

</details>

<details>
<summary><b>obiba-account: recovery</b></summary>

Starting a recovery takes two of these three proofs:

- the guardian
- Obiba's support and security desks, which must both sign
- the customer's own recovery key, if they set one

| Step               | First recovery                                     | Second within 30 days of a dispute |
| ------------------ | -------------------------------------------------- | ---------------------------------- |
| Wait               | 12 h                                               | 7 days                             |
| To cancel          | Any one party, including an existing passkey       | Two parties                        |

Payments are blocked while a recovery waits. Completing it replaces every passkey and clears any waiting limit, guardian or code change.

</details>

<details>
<summary><b>obiba-account: methods</b></summary>

Every call is signed, so anyone can relay it.

| Method                                    | Signed by                                                   |
| ----------------------------------------- | ----------------------------------------------------------- |
| `execute(op, approval, invoice?, proofs?)` | Passkey, plus the guardian above the limit                  |
| `change(change, approval, proofs?)`       | Passkey, plus the guardian where the table below says so    |
| `freeze(until_ns, proofs)`                | Guardian, both desks or the recovery key                    |
| `veto(proofs)`                            | Guardian, both desks or the recovery key                    |
| `begin_recovery(recovery, proofs)`        | Two proofs over the new key and an end time                 |
| `cancel_recovery(approval?, proofs?)`     | One party, or two for a repeat                              |

`execute` handles three kinds of payment: `Transfer`, `PayInvoice` and `Deposit` (NEAR Intents only).

| `change` type                                                                             | Guardian?              |
| ----------------------------------------------------------------------------------------- | ---------------------- |
| `limits`                                                                                  | To raise               |
| `add_passkey`, `remove_passkey`, `add_token`, `unfreeze`, `set_desks`, `set_recovery_key`, `upgrade` | Yes         |
| `remove_token`, `cancel_pending`                                                          | No                     |
| `set_guardian`                                                                            | No, with a 7-day delay |

**No signature, once the wait is over:** `complete_recovery`, `apply_guardian_change`, `apply_upgrade`.

**Views:** `get_policy()`, `get_op(op_id)`.

**Init** (only the parent account can call it):

```json
{
  "tokens": [{ "token": "usdc.near", "decimals": 6 }],
  "pay_contract": "pay.obibajk.near",
  "intents": "intents.near",
  "governance": "governance.obibajk.near",
  "network_id": "mainnet",
  "rp_id": "app.example.com",
  "guardian": "ed25519:…",
  "desks": ["ed25519:…", "ed25519:…"],
  "passkey": "<base64 compressed P-256 key>",
  "daily_limit": "100000000"
}
```

USD amounts have 6 decimals (`100000000` = $100). A user account is created in one batch from the parent: create account, fund, use the global contract by hash, call `new`. No access key is added.

</details>

<details>
<summary><b>obiba-pay: methods</b></summary>

**Payment:** `ft_on_transfer(sender_id, amount, msg)`, called by the token. `msg` is the signed invoice:

```json
{
  "invoice": {
    "invoice_id": "aa11bb22cc33dd44ee55ff6600778899",
    "merchant": "0123456789abcdef0123456789abcdef",
    "token": "usdc.near",
    "amount": "12345678",
    "fee_bps": 100,
    "expires_at_ns": "1800003600000000000",
    "reference": "table-4",
    "payer": "ama.obibajk.near"
  },
  "signature": "<base64 ed25519>"
}
```

`merchant` is the business ID in `obiba-treasury`. `payer` is optional and limits the invoice to one account.

Accepted only if not paused, token enabled, signature valid, business registered, payer allowed, not expired, not already paid, and token and amount match exactly. The fee is part of the signed invoice and capped at 1% (100 bps).

| Caller                        | Methods                                                                                                                                                                 |
| ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Governance, after 24 h        | `set_fee`, `set_invoice_key`, `set_fee_receiver`, `add_token`, `disable_token`, `set_operator`, `unregister_merchant`, `approve_code`, `revoke_code`                    |
| Governance, immediate         | `pause`, `unpause`, `withdraw_fees` (to the fee receiver only), `remove_operator`                                                                                      |
| Operator                      | `register_merchant`                                                                                                                                                     |
| Anyone                        | `retry_owed(merchant, token)`, `prune(max)`, `deploy_code` (approved code only)                                                                                        |

**Views:** `get_config()`, `get_paid(invoice_id)`, `get_owed(merchant, token)`, `get_accrued_fees(token)`, `is_merchant(account)`.

**Init:**

```json
{
  "tokens": ["usdc.near"],
  "network_id": "mainnet",
  "governance": "governance.obibajk.near",
  "operator": "operator.obibajk.near",
  "invoice_key": "ed25519:…",
  "fee_bps": 100,
  "fee_receiver": "fees.obibajk.near",
  "business_treasury": "treasury.obibajk.near"
}
```

</details>

<details>
<summary><b>obiba-treasury: rules</b></summary>

| Rule              | Value                                                                                                     |
| ----------------- | --------------------------------------------------------------------------------------------------------- |
| Members           | Up to 16 passkeys, each an approver, an admin or both                                                     |
| Approvals         | One or two different approvers, set by the business                                                       |
| Order             | Up to 1,024 payouts, fixed by a Merkle root, with the total and end date                                  |
| One-off order     | Ends within 7 days                                                                                        |
| Recurring order   | Up to 36 runs, at least 24 h apart, within 400 days                                                       |
| Run               | Must be paid within 7 days of opening; unspent money returns to the balance                               |
| Member change     | Needs the full approval rule and an admin; stops every order approved under the old members               |
| Pause and cancel  | Any one approver or admin; resuming needs the full approval rule                                          |
| Confidential run  | Sends the approved total to a one-time NEAR Intents account named in the approval                         |
| Recovery          | Guardian and both desks replace one member's passkey, with the same waits as a personal account           |

A business ID comes from the founder's passkey, so an operator can't claim someone else's business.

</details>

<details>
<summary><b>obiba-treasury: methods</b></summary>

| Caller                      | Methods                                                                                                                                                      |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Members, by passkey         | `approve_order`, `pause_order`, `cancel_order`, `resume_order`, `set_policy`, `set_limit`, `unfreeze_business`, `dispute_recovery`                                                             |
| Anyone, for approved orders | `open_run`, `pay_lines` (up to 8 per call), `fund_run`, `close_run`, `remove_order` (after the end date)                                                     |
| Guardian and desks          | `begin_recovery`; both desks alone: `desks_cancel`; guardian alone: `freeze_business`                                                                                                           |
| Anyone, once allowed        | `complete_recovery` after the wait, `deploy_code` (approved code only)                                                                                                                                          |
| Operator                    | `register_business`                                                                                                                                          |
| Governance, after 24 h      | `set_operator`, `set_recovery_keys`, `add_token`, `set_deposit_cap`, `approve_code`, `revoke_code`                                                                              |
| Governance, immediate       | `pause`, `unpause`, `remove_operator`                                                                                                                        |

**Deposits:** `ft_transfer_call` with the message `business:<id>`. Unknown businesses and tokens are refunded.

**Views:** `get_business(business)`, `get_balance(business, token)`, `get_total(token)`, `get_order(business, order_id)`, `is_paused()`.

</details>

<details>
<summary><b>obiba-governance: rules</b></summary>

Three signers. One proposes, a second approves the exact action, contract and arguments.

| Action                                                                        | Needs                                      |
| ----------------------------------------------------------------------------- | ------------------------------------------ |
| Fees, keys, tokens, operators, code upgrades, account releases                | 2 signers + 24 h                           |
| Unpause, withdraw fees to the fixed receiver, remove an operator              | 2 signers                                  |
| Change signers, emergency guardian or standby set; restore a suspended signer | 2 signers + 7 days                         |
| Pause a contract                                                              | Any 1 signer, or the emergency guardian    |
| Suspend a signer, cancel a proposal                                           | 2 signers; a proposer can withdraw an unapproved proposal alone |
| Veto a waiting action                                                         | Emergency guardian                         |

A proposal must be approved within 7 days and used within 7 days of becoming ready. The emergency guardian can pause a contract, veto a waiting action and start the switch to standby signers. Upgrading a customer's account always needs that customer's passkey.

**Methods:** `propose_call`, `propose_signers`, `propose_guardian`, `propose_standby`, `propose_reinstate`, `propose_code`, `propose_release`, `approve`, `cancel`, `veto`, `execute`, `suspend`, `withdraw_suspension`, `pause`, `begin_standby`, `cancel_standby`, `complete_standby`, `deploy_code`.

**Views:** `get_state()`, `get_proposal(id)`, `is_release(code_hash)`.

</details>

<details>
<summary><b>Signed messages</b></summary>

Each signature covers the sha256 of a Borsh preimage, domain-separated so it can't be reused for another purpose, account, contract or network. Customers and business members sign with P-256 passkeys. The guardian, desks, recovery key and invoice key use ed25519.

| Message           | Preimage starts with                                                                  |
| ----------------- | ------------------------------------------------------------------------------------- |
| Account           | `"obiba-account/v2"`, network, account, purpose, payload                              |
| Invoice           | `"obiba-invoice/v1"`, or `v2` when it names a payer, then network, pay contract, invoice |
| Payroll order     | `"obiba-order/v1"`, network, treasury, business, order                                |
| Member action     | `"obiba-member/v1"`, network, treasury, business, nonce, action                       |
| Business recovery | `"obiba-recovery/v2"`, network, treasury, business, nonce, old key, new key, end time |
| Business freeze   | `"obiba-freeze/v1"`, network, treasury, business, end time                            |

Account purposes: `Payment`, `Change`, `BeginRecovery`, `CancelRecovery`, `Freeze`, `Veto`. Everything except `Payment` carries a nonce that must match. Changes and recovery count separately, so one cannot block the other. A freeze is limited by its own waiting time instead of using up a nonce.

[`test-vectors/approvals-v2.json`](test-vectors/approvals-v2.json) has worked values for off-chain signers to check against, and [`test-vectors/vectors.json`](test-vectors/vectors.json) covers invoices and the v1 account messages.

</details>

<details>
<summary><b>Events</b></summary>

`EVENT_JSON:{"standard":"obiba","version":"1.0.0","event":"…","data":[…]}`

- **obiba-account:** `op_submitted`, `op_executed`, `op_failed`, `limits_lowered`, `limits_raise_scheduled`, `passkey_added`, `passkey_removed`, `token_enabled`, `token_disabled`, `frozen`, `unfrozen`, `guardian_rotated`, `guardian_change_proposed`, `guardian_change_applied`, `desks_changed`, `recovery_key_changed`, `recovery_started`, `recovery_cancelled`, `recovery_completed`, `pending_cancelled`, `pending_vetoed`, `upgrade_scheduled`, `upgrade_started`, `code_upgraded`
- **obiba-pay:** `invoice_paid`, `invoice_rejected`, `forward_failed`, `owed_retry`, `fees_withdrawn`, `fee_withdraw_failed`, `paused`, `unpaused`, `merchant_registered`, `merchant_unregistered`, `token_enabled`, `token_disabled`, `fee_changed`, `invoice_key_changed`, `fee_receiver_changed`, `operator_changed`
- **obiba-treasury:** `business_registered`, `deposited`, `order_approved`, `order_paused`, `order_resumed`, `order_cancelled`, `run_opened`, `run_closed`, `payout_done`, `payout_failed`, `policy_changed`, `recovery_started`, `recovery_cancelled`, `recovery_disputed`, `recovery_completed`, `paused`, `unpaused`, `operator_changed`, `operator_removed`, `recovery_keys_changed`, `token_added`, `code_change_authorized`, `code_change_revoked`
- **obiba-governance:** `proposed`, `executed`, `approved`, `vetoed`, `cancel_requested`, `cancelled`, `call_succeeded`, `call_failed`, `pause_requested`, `suspend_voted`, `suspended`, `standby_started`, `standby_cancelled`, `standby_completed`
- **Code upgrades, all shared contracts:** `code_approved`, `code_upgraded`; also `code_approval_revoked` on obiba-pay and obiba-treasury

</details>

<details>
<summary><b>Build, test and deploy</b></summary>

**Build** with Rust 1.96.0 (`wasm32v1-none` target) and wasm-opt 133. `build.sh` refuses other versions so the hashes stay reproducible:

| Contract                | Size         | sha256                                                             |
| ----------------------- | ------------ | ------------------------------------------------------------------ |
| `obiba_account.wasm`    | 63,343 bytes | `f8f82f35ce83f87c07b69be72c5dec8457d9799ec8b78cb744e30b94d6751bcd` |
| `obiba_pay.wasm`        | 45,606 bytes | `e2553d9863ad91230288e5525f96ec7a6a0ca13f23ea7a8a94bb890c80fb5c2c` |
| `obiba_treasury.wasm`   | 78,112 bytes | `7ad438b8ad5d2a63348bc0f1c69112e2ee84ea2c15c00901fd2ee76b4801f089` |
| `obiba_governance.wasm` | 37,366 bytes | `8836c52b33ab60dae2b813140bbf44f9f4041a0eada50cfc46c153be6b34d2cd` |

**Test:**

| Suite                                                          | Tests |
| -------------------------------------------------------------- | ----- |
| `obiba-common` (codecs, spend window, property tests, vectors) | 26    |
| `obiba-account`                                                | 38    |
| `obiba-pay`                                                    | 39    |
| `obiba-treasury`                                               | 38    |
| `obiba-governance`                                             | 42    |
| Signed approval vectors                                        | 1     |
| Sandbox (real wasm on near-sandbox)                            | 5     |

The sandbox tests cover five full journeys: a customer payment, invoice and payroll run; governance changes and pauses; standby signers taking over; upgrades that keep money and records; and moving an account to a new phone.

**Deploy:**

1. `./build.sh` and check the hashes.
2. Deploy `obiba-governance`, `obiba-treasury` and `obiba-pay`, each with its `new` call in the same transaction.
3. Remove the deploy key from each one, so only governance can change it.
4. Register `obiba-pay`, `obiba-treasury` and the fee receiver for storage on each token.
5. Deploy `obiba_account.wasm` as a global contract by hash.
6. Create user accounts from the parent account.

</details>

<details>
<summary><b>Security model</b></summary>

- Every payment starts with the customer's passkey.
- Payments above the daily limit need the guardian too, and raising the limit waits 24 h.
- No single key can recover an account. Every recovery waits at least 12 h and can be cancelled.
- Recovery approvals carry an end time and are refused after it.
- The guardian co-signs payroll above a business's daily limit, and can freeze a business for a short time.
- Payments must match their invoice exactly or are refunded.
- Direct payroll pays each approved line once per run. Confidential payroll sends the approved total to the one-time account named in the approval.
- Two of three signers and a public delay stand behind every fee, key, token and code change; the fee is capped at 1%.
- Every signature is bound to its account and network, and cannot be replayed.
- The Treasury has a deposit cap that only governance can change.

</details>

## Layout

```
common/            shared no_std runtime, codecs, types, passkey checks, spend window
obiba-account/     per-user account contract
obiba-pay/         invoice payments contract
obiba-treasury/    business balances, payroll and approvals
obiba-governance/  2-of-3 control of the shared contracts
mock-ft/           test stablecoin (sandbox only)
tests/             sandbox tests on the real wasm
test-vectors/      signed-message vectors
build.sh           reproducible build
```
