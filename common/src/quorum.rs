use alloc::vec::Vec;

use crate::codec::{b58_decode, BorshWriter};
use crate::json::{set, Reader, R};
use crate::rt::{self, require};
use crate::{signature_bytes, Base64VecU8};

pub const DESK_COUNT: usize = 2;
pub const QUORUM: usize = 2;
const TAG: &str = "obiba-recovery-desks/v1";

pub type DeskKeys = [[u8; 32]; DESK_COUNT];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumProof {
    pub keys: DeskKeys,
    pub sigs: [Option<Base64VecU8>; DESK_COUNT],
}

pub fn read_ed25519(r: &mut Reader) -> R<[u8; 32]> {
    let text = r.string()?;
    b58_decode(text.strip_prefix("ed25519:").ok_or(())?).and_then(|b| b.as_slice().try_into().ok()).ok_or(())
}

fn read_pair<T>(r: &mut Reader, item: impl Fn(&mut Reader) -> R<T>) -> R<[T; DESK_COUNT]> {
    let mut list = Vec::with_capacity(DESK_COUNT);
    r.array(|r| {
        if list.len() == DESK_COUNT {
            return Err(());
        }
        list.push(item(r)?);
        Ok(())
    })?;
    list.try_into().map_err(|_| ())
}

pub fn read_keys(r: &mut Reader) -> R<DeskKeys> {
    read_pair(r, read_ed25519)
}

pub fn assert_independent(keys: &DeskKeys, others: &[[u8; 32]]) {
    let distinct = keys.iter().enumerate().all(|(i, k)| !keys[..i].contains(k) && !others.contains(k));
    require(distinct, "ERR_KEY_NOT_INDEPENDENT");
}

pub fn set_hash(keys: &DeskKeys) -> [u8; 32] {
    let mut w = BorshWriter::new();
    w.str(TAG);
    for k in keys {
        w.raw(k);
    }
    rt::sha256_array(&w.0)
}

impl QuorumProof {
    pub fn read(r: &mut Reader) -> R<Self> {
        let (mut keys, mut sigs) = (None, None);
        r.object(|r, k| match k {
            "keys" => set(&mut keys, read_keys(r)),
            "sigs" => set(&mut sigs, read_pair(r, |r| r.opt(|r| r.base64()))),
            _ => Ok(false),
        })?;
        Ok(Self { keys: keys.ok_or(())?, sigs: sigs.ok_or(())? })
    }

    pub fn check(&self, set: &[u8; 32], digest: &[u8; 32], others: &[[u8; 32]]) {
        require(set_hash(&self.keys) == *set, "ERR_UNKNOWN_DESKS");
        let mut counted = 0;
        for (key, sig) in self.keys.iter().zip(&self.sigs) {
            let Some(sig) = sig else { continue };
            require(signature_bytes(sig).is_some_and(|s| rt::verify_ed25519(&s, digest, key)), "ERR_BAD_PROOF");
            counted += !others.contains(key) as usize;
        }
        require(counted >= QUORUM, "ERR_BOTH_DESKS_REQUIRED");
    }
}
