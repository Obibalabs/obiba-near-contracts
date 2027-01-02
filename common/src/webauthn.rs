use crate::codec::b64_encode;
use crate::json::{set, Reader, R};
use crate::rt;
use alloc::string::String;
use alloc::vec::Vec;

pub type PasskeyKey = [u8; 33];
const USER_PRESENT_AND_VERIFIED: u8 = 0b101;
const MAX_CLIENT_DATA_LEN: usize = 1024;
const MAX_AUTHENTICATOR_DATA_LEN: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assertion {
    pub key: PasskeyKey,
    pub authenticator_data: Vec<u8>,
    pub client_data: Vec<u8>,
    pub signature: [u8; 64],
}

pub fn read_key(r: &mut Reader) -> R<PasskeyKey> {
    let key: PasskeyKey = r.base64()?.0.as_slice().try_into().map_err(|_| ())?;
    if key[0] == 2 || key[0] == 3 {
        Ok(key)
    } else {
        Err(())
    }
}

fn base64url(bytes: &[u8]) -> String {
    b64_encode(bytes)
        .chars()
        .filter(|c| *c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect()
}

impl Assertion {
    pub fn read(r: &mut Reader) -> R<Self> {
        let (mut key, mut auth, mut client, mut sig) = (None, None, None, None);
        r.object(|r, k| match k {
            "key" => set(&mut key, read_key(r)),
            "authenticator_data" => set(&mut auth, r.base64()),
            "client_data" => set(&mut client, r.base64()),
            "signature" => set(&mut sig, r.base64()),
            _ => Ok(false),
        })?;
        Ok(Assertion {
            key: key.ok_or(())?,
            authenticator_data: auth.ok_or(())?.0,
            client_data: client.ok_or(())?.0,
            signature: sig.ok_or(())?.0.as_slice().try_into().map_err(|_| ())?,
        })
    }

    fn client_data_matches(&self, rp_id: &str, challenge: &[u8; 32]) -> R<bool> {
        let (mut kind, mut given, mut origin, mut framed) = (None, None, None, None);
        let mut r = Reader::new(&self.client_data);
        r.object(|r, k| match k {
            "type" => set(&mut kind, r.string()),
            "challenge" => set(&mut given, r.string()),
            "origin" => set(&mut origin, r.string()),
            "crossOrigin" => set(&mut framed, r.bool()),
            "topOrigin" => Err(()),
            _ => Ok(false),
        })?;
        r.end()?;
        Ok(kind.as_deref() == Some("webauthn.get")
            && framed != Some(true)
            && given.is_some_and(|g| g == base64url(challenge))
            && origin.as_deref().and_then(|o| o.strip_prefix("https://")) == Some(rp_id))
    }

    pub fn verify(&self, rp_id: &str, challenge: &[u8; 32]) -> bool {
        let auth = &self.authenticator_data;
        if auth.len() < 37 || auth.len() > MAX_AUTHENTICATOR_DATA_LEN || self.client_data.len() > MAX_CLIENT_DATA_LEN {
            return false;
        }
        if auth[..32] != rt::sha256_array(rp_id.as_bytes()) || auth[32] & USER_PRESENT_AND_VERIFIED != USER_PRESENT_AND_VERIFIED {
            return false;
        }
        if self.client_data_matches(rp_id, challenge) != Ok(true) {
            return false;
        }
        let mut message = auth.clone();
        message.extend_from_slice(&rt::sha256_array(&self.client_data));
        rt::verify_p256(&self.signature, &rt::sha256_array(&message), &self.key)
    }
}
