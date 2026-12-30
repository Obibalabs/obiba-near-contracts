use crate::codec::hex_encode;
use crate::entry::object;
use crate::rt::{self, require, Promise};
use crate::{emit, HOUR_NS};

const CODE_KEY: &[u8] = b"u";
const GAS_MIGRATE: u64 = 30_000_000_000_000;
pub const CODE_APPROVAL_TTL_NS: u64 = 7 * 24 * HOUR_NS;

pub fn approve(hash: [u8; 32]) {
    let mut record = hash.to_vec();
    record.extend_from_slice(&(rt::now() + CODE_APPROVAL_TTL_NS).to_le_bytes());
    rt::write(CODE_KEY, &record);
    emit("code_approved", &object(|w| {
        w.key("code_hash").str(&hex_encode(&hash));
    }));
}

pub fn revoke() {
    require(rt::remove(CODE_KEY).is_some(), "ERR_NO_CODE_APPROVED");
    emit("code_approval_revoked", "{}");
}

pub fn clear() {
    rt::remove(CODE_KEY);
}

pub fn approved() -> Option<[u8; 32]> {
    let record = rt::read(CODE_KEY)?;
    let expires = u64::from_le_bytes(record.get(32..40)?.try_into().ok()?);
    if rt::now() >= expires {
        return None;
    }
    record[..32].try_into().ok()
}

pub fn deploy() -> Promise {
    rt::assert_no_deposit("deploy_code");
    let hash = approved().unwrap_or_else(|| rt::panic_str("ERR_NO_CODE_APPROVED"));
    let code = rt::input_bytes();
    require(rt::sha256_array(&code) == hash, "ERR_CODE_HASH");
    Promise::new(&rt::current_account()).deploy(&code).call("migrate", b"", 0, GAS_MIGRATE)
}

pub fn finish() {
    rt::assert_private("migrate");
    require(rt::remove(CODE_KEY).is_some(), "ERR_NO_CODE_APPROVED");
    emit("code_upgraded", "{}");
}
