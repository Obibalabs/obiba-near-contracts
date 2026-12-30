use super::*;
use near_sdk::mock::MockAction;
use near_sdk::test_utils::{get_created_receipts, get_logs, VMContextBuilder};
use near_sdk::{testing_env, NearToken};

const T0: u64 = 1_800_000_000 * 1_000_000_000;

fn id(s: &str) -> AccountId {
    s.parse().unwrap()
}
fn list(names: &[&str]) -> Vec<AccountId> {
    names.iter().map(|n| id(n)).collect()
}

fn ctx(who: &str, ts: u64, input: &str) {
    let mut b = VMContextBuilder::new();
    b.current_account_id("gov.obiba.near".parse().unwrap())
        .predecessor_account_id(who.parse().unwrap())
        .signer_account_id(who.parse().unwrap())
        .block_timestamp(ts)
        .attached_deposit(NearToken::from_yoctonear(0))
        .account_balance(NearToken::from_near(5));
    let mut c = b.build();
    c.input = input.as_bytes().to_vec().into();
    testing_env!(c);
}

fn at(who: &str, ts: u64) {
    ctx(who, ts, "");
}

fn setup() -> Governance {
    at("gov.obiba.near", T0);
    Governance::new(list(&["a.near", "b.near", "c.near"]), id("guard.near"), list(&["x.near", "y.near", "z.near"]))
}

fn call(method: &str) -> Action {
    Action::Call { receiver: id("pay.obiba.near"), method: method.into(), args: "{\"fee_bps\":90}".into() }
}

fn calls() -> Vec<(String, String, String)> {
    let mut out = vec![];
    for r in get_created_receipts() {
        for a in r.actions {
            if let MockAction::FunctionCallWeight { method_name, args, attached_deposit, .. } = a {
                assert!(attached_deposit.as_yoctonear() <= 1);
                out.push((r.receiver_id.to_string(), String::from_utf8(method_name).unwrap(), String::from_utf8_lossy(&args).into_owned()));
            }
        }
    }
    out
}

fn passed(g: &mut Governance, action: Action, first: &str, second: &str) -> u64 {
    at(first, T0);
    let p = g.propose(action);
    at(second, T0);
    g.approve(p);
    p
}

fn suspend_c(g: &mut Governance, ts: u64) {
    at("a.near", ts);
    assert!(!g.suspend(id("c.near")));
    at("b.near", ts);
    assert!(g.suspend(id("c.near")));
}

#[test]
fn two_approvals_and_the_delay_are_needed_for_a_fee_change() {
    let mut g = setup();
    let p = passed(&mut g, call("propose_fee"), "a.near", "b.near");
    at("a.near", T0 + ACTION_DELAY_NS);
    assert!(g.execute(p).is_some());
    let sent = calls();
    assert_eq!(sent[0], ("pay.obiba.near".into(), "propose_fee".into(), "{\"fee_bps\":90}".into()));
    assert!(g.pending.is_empty());
}

#[test]
#[should_panic(expected = "ERR_NOT_READY")]
fn a_fee_change_cannot_run_early() {
    let mut g = setup();
    let p = passed(&mut g, call("set_fee"), "a.near", "b.near");
    at("a.near", T0 + ACTION_DELAY_NS - 1);
    g.execute(p);
}

#[test]
#[should_panic(expected = "ERR_NOT_APPROVED")]
fn one_approval_is_never_enough() {
    let mut g = setup();
    at("a.near", T0);
    let p = g.propose(call("unpause"));
    at("a.near", T0 + 2 * DAY_NS);
    g.execute(p);
}

#[test]
#[should_panic(expected = "ERR_ALREADY_APPROVED")]
fn a_signer_cannot_approve_twice() {
    let mut g = setup();
    at("a.near", T0);
    let p = g.propose(call("set_fee"));
    g.approve(p);
}

#[test]
#[should_panic(expected = "ERR_NOT_SIGNER")]
fn a_stranger_cannot_propose() {
    let mut g = setup();
    at("mallory.near", T0);
    g.propose(call("set_fee"));
}

#[test]
#[should_panic(expected = "ERR_NOT_SIGNER")]
fn a_stranger_cannot_approve() {
    let mut g = setup();
    at("a.near", T0);
    let p = g.propose(call("set_fee"));
    at("mallory.near", T0);
    g.approve(p);
}

#[test]
fn unpause_needs_two_approvals_but_no_delay() {
    let mut g = setup();
    let p = passed(&mut g, call("unpause"), "a.near", "b.near");
    at("b.near", T0);
    assert!(g.execute(p).is_some());
}

#[test]
#[should_panic(expected = "ERR_EXPIRED")]
fn an_unapproved_proposal_expires() {
    let mut g = setup();
    at("a.near", T0);
    let p = g.propose(call("set_fee"));
    at("b.near", T0 + APPROVAL_TTL_NS);
    g.approve(p);
}

#[test]
#[should_panic(expected = "ERR_EXPIRED")]
fn an_approved_proposal_expires_if_left_unused() {
    let mut g = setup();
    let p = passed(&mut g, call("set_fee"), "a.near", "b.near");
    at("a.near", T0 + ACTION_DELAY_NS + EXECUTION_TTL_NS);
    g.execute(p);
}

#[test]
#[should_panic(expected = "ERR_UNKNOWN_PROPOSAL")]
fn a_proposal_runs_only_once() {
    let mut g = setup();
    let p = passed(&mut g, call("unpause"), "a.near", "b.near");
    at("a.near", T0);
    g.execute(p);
    g.execute(p);
}

#[test]
#[should_panic(expected = "ERR_SELF_CALL")]
fn governance_cannot_call_itself_to_skip_the_delay() {
    let mut g = setup();
    at("a.near", T0);
    g.propose(Action::Call { receiver: id("gov.obiba.near"), method: "unpause".into(), args: "{}".into() });
}

#[test]
fn replacing_a_signer_waits_seven_days_and_clears_old_proposals() {
    let mut g = setup();
    let old = passed(&mut g, call("set_fee"), "a.near", "c.near");
    let p = passed(&mut g, Action::SetSigners(list(&["a.near", "b.near", "d.near"])), "a.near", "b.near");
    at("a.near", T0 + AUTHORITY_DELAY_NS);
    g.execute(p);
    assert_eq!(g.signers, list(&["a.near", "b.near", "d.near"]));
    assert!(!g.pending.contains(&old));
    assert!(read_proposal(old).is_none());
}

#[test]
#[should_panic(expected = "ERR_NOT_READY")]
fn replacing_a_signer_cannot_run_before_seven_days() {
    let mut g = setup();
    let p = passed(&mut g, Action::SetSigners(list(&["a.near", "b.near", "d.near"])), "a.near", "b.near");
    at("a.near", T0 + AUTHORITY_DELAY_NS - 1);
    g.execute(p);
}

#[test]
fn every_authority_change_has_the_seven_day_delay() {
    let l = list(&["d.near", "e.near", "f.near"]);
    for a in [Action::SetSigners(l.clone()), Action::SetStandby(l), Action::SetGuardian(id("g.near")), Action::Reinstate(id("c.near"))] {
        assert_eq!(a.delay_ns(), AUTHORITY_DELAY_NS);
    }
    assert_eq!(Action::ApproveCode([1; 32]).delay_ns(), ACTION_DELAY_NS);
}

#[test]
#[should_panic(expected = "ERR_DUPLICATE_AUTHORITY")]
fn one_party_cannot_hold_two_roles() {
    let mut g = setup();
    at("a.near", T0);
    g.propose(Action::SetGuardian(id("a.near")));
}

#[test]
#[should_panic(expected = "ERR_SIGNER_COUNT")]
fn the_signer_count_cannot_change() {
    let mut g = setup();
    at("a.near", T0);
    g.propose(Action::SetSigners(list(&["a.near", "b.near"])));
}

#[test]
fn one_stolen_key_can_pause_but_not_execute_anything() {
    let mut g = setup();
    at("c.near", T0);
    let _ = g.pause(id("pay.obiba.near"));
    assert_eq!(calls()[0], ("pay.obiba.near".into(), "pause".into(), "{}".into()));
    let p = g.propose(call("set_fee"));
    assert!(g.pending.contains(&p));
    assert!(read_proposal(p).unwrap().ready_at_ns.is_none());
}

#[test]
fn two_signers_suspend_a_stolen_key_at_once_and_its_approvals_die() {
    let mut g = setup();
    let from_c = passed(&mut g, call("set_fee"), "c.near", "a.near");
    let with_c = passed(&mut g, call("set_fee"), "a.near", "c.near");
    let without_c = passed(&mut g, call("set_fee"), "a.near", "b.near");
    suspend_c(&mut g, T0 + 5);
    assert!(!g.pending.contains(&from_c));
    let p = read_proposal(with_c).unwrap();
    assert_eq!(p.approvals, list(&["a.near"]));
    assert_eq!(p.ready_at_ns, None);
    assert!(read_proposal(without_c).unwrap().ready_at_ns.is_some());
    at("b.near", T0 + DAY_NS);
    g.approve(with_c);
    assert_eq!(read_proposal(with_c).unwrap().ready_at_ns, Some(T0 + 2 * DAY_NS));
}

#[test]
fn a_suspended_key_can_do_nothing() {
    for attempt in 0..7 {
        let r = std::panic::catch_unwind(move || {
            let mut g = setup();
            at("a.near", T0);
            let p = g.propose(call("set_fee"));
            suspend_c(&mut g, T0);
            at("c.near", T0);
            match attempt {
                0 => drop(g.propose(call("unpause"))),
                1 => g.approve(p),
                2 => drop(g.cancel(p)),
                3 => drop(g.execute(p)),
                4 => drop(g.pause(id("pay.obiba.near"))),
                5 => drop(g.suspend(id("a.near"))),
                _ => g.withdraw_suspension(id("a.near")),
            }
        });
        assert!(r.is_err(), "attempt {attempt}");
    }
}

#[test]
fn one_signer_cannot_suspend_another_alone() {
    let mut g = setup();
    at("c.near", T0);
    assert!(!g.suspend(id("a.near")));
    assert!(!g.suspend(id("a.near")));
    assert!(g.suspended.is_none());
}

#[test]
fn stale_suspension_votes_do_not_count() {
    let mut g = setup();
    at("a.near", T0);
    g.suspend(id("c.near"));
    at("b.near", T0 + APPROVAL_TTL_NS);
    assert!(!g.suspend(id("c.near")));
}

#[test]
#[should_panic(expected = "ERR_ALREADY_SUSPENDED")]
fn only_one_key_can_be_suspended_at_a_time() {
    let mut g = setup();
    suspend_c(&mut g, T0);
    at("a.near", T0);
    g.suspend(id("b.near"));
}

#[test]
fn the_two_remaining_signers_can_replace_a_suspended_key_after_seven_days() {
    let mut g = setup();
    suspend_c(&mut g, T0);
    let p = passed(&mut g, Action::SetSigners(list(&["a.near", "b.near", "d.near"])), "a.near", "b.near");
    at("b.near", T0 + AUTHORITY_DELAY_NS);
    g.execute(p);
    assert!(g.suspended.is_none());
    at("d.near", T0 + AUTHORITY_DELAY_NS);
    g.propose(call("set_fee"));
}

#[test]
fn a_key_suspended_by_mistake_returns_only_after_two_approvals_and_the_delay() {
    let mut g = setup();
    suspend_c(&mut g, T0);
    let p = passed(&mut g, Action::Reinstate(id("c.near")), "a.near", "b.near");
    at("a.near", T0 + AUTHORITY_DELAY_NS);
    g.execute(p);
    at("c.near", T0 + AUTHORITY_DELAY_NS);
    g.propose(call("set_fee"));
}

#[test]
fn two_signers_cancel_a_suspicious_proposal_at_once() {
    let mut g = setup();
    let p = passed(&mut g, call("set_fee"), "c.near", "a.near");
    at("a.near", T0 + 1);
    assert!(!g.cancel(p));
    at("b.near", T0 + 1);
    assert!(g.cancel(p));
    assert!(g.pending.is_empty());
}

#[test]
fn one_stolen_key_cannot_cancel_an_approved_proposal() {
    let mut g = setup();
    let p = passed(&mut g, call("set_fee"), "a.near", "b.near");
    at("c.near", T0);
    assert!(!g.cancel(p));
    assert!(g.pending.contains(&p));
}

#[test]
fn a_stolen_key_cannot_fill_the_queue() {
    let mut g = setup();
    at("c.near", T0);
    for _ in 0..MAX_PER_SIGNER {
        g.propose(call("set_fee"));
    }
    at("a.near", T0);
    g.propose(call("set_fee"));
    let full = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        at("c.near", T0);
        g.propose(call("set_fee"));
    }));
    assert!(full.is_err());
}

#[test]
fn the_guardian_vetoes_what_two_stolen_keys_approve() {
    let mut g = setup();
    for a in [Action::ApproveCode([9; 32]), Action::SetSigners(list(&["m.near", "n.near", "o.near"])), Action::SetGuardian(id("m.near")), Action::SetStandby(list(&["m.near", "n.near", "o.near"])), call("set_fee")] {
        let p = passed(&mut g, a, "b.near", "c.near");
        at("guard.near", T0 + 1);
        g.veto(p);
        assert!(!g.pending.contains(&p));
    }
}

#[test]
fn the_guardian_can_pause_and_nothing_more() {
    let mut g = setup();
    at("guard.near", T0);
    let _ = g.pause(id("pay.obiba.near"));
    for attempt in 0..5 {
        let r = std::panic::catch_unwind(move || {
            let mut g = setup();
            let p = passed(&mut g, call("unpause"), "a.near", "b.near");
            at("guard.near", T0);
            match attempt {
                0 => drop(g.propose(call("unpause"))),
                1 => g.approve(p),
                2 => drop(g.execute(p)),
                3 => drop(g.suspend(id("a.near"))),
                _ => drop(g.cancel(p)),
            }
        });
        assert!(r.is_err(), "attempt {attempt}");
    }
}

#[test]
fn two_stolen_keys_cannot_remove_the_guardian_even_after_suspending_the_honest_signer() {
    let mut g = setup();
    at("b.near", T0);
    g.suspend(id("a.near"));
    at("c.near", T0);
    assert!(g.suspend(id("a.near")));
    let p = passed(&mut g, Action::SetGuardian(id("m.near")), "b.near", "c.near");
    at("guard.near", T0 + 1);
    g.veto(p);
    assert_eq!(g.guardian, id("guard.near"));
}

#[test]
fn a_stolen_guardian_cannot_block_its_removal_by_all_three_signers() {
    let mut g = setup();
    let p = passed(&mut g, Action::SetGuardian(id("new-guard.near")), "a.near", "b.near");
    at("c.near", T0);
    g.approve(p);
    let vetoed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        at("guard.near", T0 + 1);
        g.veto(p);
    }));
    assert!(vetoed.is_err());
    at("a.near", T0 + AUTHORITY_DELAY_NS);
    g.execute(p);
    assert_eq!(g.guardian, id("new-guard.near"));
}

#[test]
fn after_two_stolen_keys_the_preapproved_standby_signers_take_over() {
    let mut g = setup();
    let p = passed(&mut g, Action::SetSigners(list(&["m.near", "n.near", "o.near"])), "b.near", "c.near");
    at("guard.near", T0 + 1);
    g.begin_standby();
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        at("b.near", T0 + AUTHORITY_DELAY_NS);
        g.execute(p);
    }));
    assert!(run.is_err());
    at("anyone.near", T0 + 1 + AUTHORITY_DELAY_NS);
    g.complete_standby();
    assert_eq!(g.signers, list(&["x.near", "y.near", "z.near"]));
    assert!(g.pending.is_empty() && g.standby.is_empty() && g.standby_at_ns.is_none());
}

#[test]
fn two_stolen_keys_cannot_stop_the_standby_takeover() {
    let mut g = setup();
    at("guard.near", T0);
    g.begin_standby();
    for who in ["b.near", "c.near"] {
        at(who, T0 + 1);
        assert!(!g.cancel_standby());
    }
    at("b.near", T0 + 2);
    g.suspend(id("a.near"));
    at("c.near", T0 + 2);
    g.suspend(id("a.near"));
    assert!(g.standby_at_ns.is_some());
}

#[test]
fn all_three_signers_can_stop_a_false_takeover_by_a_stolen_guardian() {
    let mut g = setup();
    at("guard.near", T0);
    g.begin_standby();
    for (who, done) in [("a.near", false), ("b.near", false), ("c.near", true)] {
        at(who, T0 + 1);
        assert_eq!(g.cancel_standby(), done);
    }
    assert!(g.standby_at_ns.is_none());
}

#[test]
#[should_panic(expected = "ERR_NOT_READY")]
fn the_standby_takeover_cannot_finish_early() {
    let mut g = setup();
    at("guard.near", T0);
    g.begin_standby();
    at("guard.near", T0 + AUTHORITY_DELAY_NS - 1);
    g.complete_standby();
}

#[test]
#[should_panic(expected = "ERR_NOT_GUARDIAN")]
fn a_signer_cannot_start_the_standby_takeover() {
    let mut g = setup();
    at("a.near", T0);
    g.begin_standby();
}

#[test]
fn suspending_a_key_also_drops_approved_code() {
    let mut g = setup();
    let p = passed(&mut g, Action::ApproveCode([7; 32]), "a.near", "c.near");
    at("a.near", T0 + ACTION_DELAY_NS);
    g.execute(p);
    assert_eq!(upgrade::approved(), Some([7; 32]));
    suspend_c(&mut g, T0 + ACTION_DELAY_NS);
    assert_eq!(upgrade::approved(), None);
}

#[test]
fn approved_code_expires() {
    at("gov.obiba.near", T0);
    upgrade::approve([7; 32]);
    at("gov.obiba.near", T0 + upgrade::CODE_APPROVAL_TTL_NS);
    assert_eq!(upgrade::approved(), None);
}

#[test]
fn only_the_exact_approved_code_can_be_deployed() {
    ctx("a.near", T0, "good code");
    upgrade::approve(rt::sha256_array(b"good code"));
    let _ = upgrade::deploy();
    let r = std::panic::catch_unwind(|| {
        ctx("a.near", T0, "evil code");
        let _ = upgrade::deploy();
    });
    assert!(r.is_err());
}

#[test]
fn state_and_proposals_round_trip() {
    let mut g = setup();
    let actions = [
        call("set_fee"),
        Action::SetSigners(list(&["d.near", "e.near", "f.near"])),
        Action::SetGuardian(id("g.near")),
        Action::SetStandby(vec![]),
        Action::ApproveCode([3; 32]),
    ];
    for a in actions {
        let p = passed(&mut g, a, "a.near", "b.near");
        let stored = read_proposal(p).unwrap();
        assert_eq!(Proposal::decode(&stored.encode()).unwrap(), stored);
        serde_json::from_str::<serde_json::Value>(&proposal_json(&stored)).unwrap();
    }
    at("a.near", T0);
    g.suspend(id("c.near"));
    at("guard.near", T0);
    g.begin_standby();
    at("a.near", T0);
    g.cancel_standby();
    assert_eq!(Governance::decode(&g.encode()).unwrap(), g);
    let v: serde_json::Value = serde_json::from_str(&g.to_json()).unwrap();
    assert_eq!(v["signers"][0], "a.near");
    let mut extra = g.encode();
    extra.push(0);
    assert!(Governance::decode(&extra).is_none());
}

#[test]
fn exported_calls_work_end_to_end_and_only_initialize_once() {
    let init = r#"{"signers":["a.near","b.near","c.near"],"guardian":"guard.near","standby":[]}"#;
    ctx("gov.obiba.near", T0, init);
    new();
    ctx("a.near", T0, r#"{"receiver":"pay.obiba.near","method":"unpause","args":"{}"}"#);
    propose_call();
    ctx("b.near", T0, r#"{"id":"0"}"#);
    approve();
    ctx("b.near", T0, r#"{"id":"0"}"#);
    execute();
    assert_eq!(calls()[0].1, "unpause");
    assert!(get_logs().iter().any(|l| l.contains("\"executed\"")));
    assert!(std::panic::catch_unwind(|| {
        ctx("gov.obiba.near", T0, r#"{"signers":["m.near","n.near","o.near"],"guardian":"p.near","standby":[]}"#);
        new();
    })
    .is_err());
    assert!(std::panic::catch_unwind(|| {
        ctx("mallory.near", T0, "");
        migrate();
    })
    .is_err());
}

#[test]
fn an_account_release_needs_two_approvals_and_the_public_delay() {
    let mut g = setup();
    let p = passed(&mut g, Action::Publish([4; 32]), "a.near", "b.near");
    assert_eq!(Proposal::decode(&read_proposal(p).unwrap().encode()).unwrap().action, Action::Publish([4; 32]));
    assert!(!rt::has(&release_key(&[4; 32])));
    at("a.near", T0 + ACTION_DELAY_NS);
    g.execute(p);
    assert!(rt::has(&release_key(&[4; 32])));
    assert!(!rt::has(&release_key(&[5; 32])));
}
