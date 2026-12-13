//! Experimental application-layer authorization, for new laboratory chains.
//! Each account has an independent co-signing pair, pinned before its first
//! action. The signature cache authenticates bytes. Only the state machine
//! can check that the pair belongs to this account on this network.
use crate::{genesis::Genesis, sigcache, wire};
use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ml_dsa::{KeyInit, MlDsa87, Verifier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use slh_dsa::Sha2_256s;
use std::collections::BTreeSet;

const MAGIC: &[u8] = b"TCPQ1";
const ML_KEY: usize = 2592;
const SLH_KEY: usize = 64;
const ML_SIGNATURE: usize = 4627;
const SLH_SIGNATURE: usize = 29792;
pub const TRAILER: usize = MAGIC.len() + ML_KEY + SLH_KEY + ML_SIGNATURE + SLH_SIGNATURE;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountPin {
    #[serde(with = "pos::decimal::u64")]
    pub id: u64,
    pub pin: String,
}

pub(crate) fn read_pins<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<AccountPin>, D::Error> {
    let pins = Vec::<AccountPin>::deserialize(d)?;
    if pins.is_empty() {
        return Err(serde::de::Error::custom(
            "omit pqc_lab_v1 on an ordinary network",
        ));
    }
    Ok(pins)
}

pub(crate) fn validate_genesis(config: &Genesis) -> Result<()> {
    let pins = &config.pqc_lab_v1;
    if pins.is_empty() {
        return Ok(());
    }
    ensure!(
        config.profile == pos::Profile::Laboratory,
        "PQC requires a laboratory genesis"
    );
    ensure!(
        config.protected_registration,
        "PQC requires protected registration"
    );
    ensure!(
        pins.len() == config.ledger.accounts.len(),
        "one PQ pin per genesis account"
    );
    let mut seen = BTreeSet::new();
    for (entry, account) in pins.iter().zip(&config.ledger.accounts) {
        ensure!(
            entry.id == account.id,
            "PQ pins must follow the genesis account ids"
        );
        ensure!(
            entry.pin.len() == 128
                && entry
                    .pin
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
                && entry.pin.bytes().any(|c| c != b'0')
                && seen.insert(&entry.pin),
            "invalid or duplicate PQ pin"
        );
    }
    Ok(())
}

pub fn key(account: u64) -> Vec<u8> {
    [b"pqc/v1/".as_slice(), &account.to_be_bytes()].concat()
}

// All state values read by the compact proof verifier are canonical JSON.
pub(crate) fn encode(pin: &[u8; 64]) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&hex::encode(pin))?)
}

pub(crate) fn decode(value: &[u8]) -> Result<[u8; 64]> {
    ensure!(value.len() == 130, "invalid PQ account pin length");
    let text: String = crate::engine::canonical_decode(value)?;
    let mut pin = [0; 64];
    hex::decode_to_slice(&text, &mut pin)?;
    ensure!(
        pin != [0; 64] && hex::encode(pin) == text,
        "invalid PQ account pin"
    );
    Ok(pin)
}

/// A commitment paid for before the name is revealed also binds the new
/// account's PQ keys. Publishing other keys alongside the reveal cannot
/// replace them, even if the registration Ed25519 key is compromised.
pub fn registration_commitment(protected: &[u8; 32], pin: &[u8; 64]) -> String {
    hex::encode(
        Sha256::new()
            .chain_update(b"TCDEVNET-PQ-REGISTER-V1\0")
            .chain_update(protected)
            .chain_update(pin)
            .finalize(),
    )
}

pub(crate) struct Envelope<'a> {
    pub inner: &'a [u8],
    pub proof: Proof<'a>,
}

pub(crate) struct Proof<'a> {
    keys: &'a [u8],
    signatures: &'a [u8],
}

impl<'a> Envelope<'a> {
    /// Framing alone. Never infer that a network permits this suite from
    /// transaction bytes. The fixed length must agree with the signed header.
    pub fn parse(raw: &'a [u8]) -> Option<Self> {
        if raw.len() > sigcache::MAX_TX_BYTES
            || raw.len() < wire::HEADER + 64 + TRAILER
            || !raw.starts_with(wire::DOMAIN)
        {
            return None;
        }
        let (inner, trailer) = raw.split_at(raw.len() - TRAILER);
        let length = u32::from_be_bytes(inner[wire::HEADER - 4..wire::HEADER].try_into().ok()?);
        if length as usize != inner.len() - wire::HEADER - 64 {
            return None;
        }
        Some(Self {
            inner,
            proof: Proof::parse(trailer)?,
        })
    }

    pub fn sender(&self) -> u64 {
        let start = wire::DOMAIN.len() + 32 + 1;
        u64::from_be_bytes(
            self.inner[start..start + 8]
                .try_into()
                .expect("checked header"),
        )
    }

    pub fn valid(&self) -> bool {
        sigcache::ed25519_valid(self.inner)
            && self.proof.valid(b"TCDEVNET-PQ-ACTION-V1\0", self.inner)
    }
}

impl<'a> Proof<'a> {
    fn parse(trailer: &'a [u8]) -> Option<Self> {
        if trailer.len() != TRAILER {
            return None;
        }
        let (keys, signatures) = trailer.strip_prefix(MAGIC)?.split_at(ML_KEY + SLH_KEY);
        Some(Self { keys, signatures })
    }

    pub fn pin(&self) -> [u8; 64] {
        Sha512::new()
            .chain_update(b"TCDEVNET-PQ-KEYS-V1\0")
            .chain_update(self.keys)
            .finalize()
            .into()
    }

    fn valid(&self, domain: &[u8], bytes: &[u8]) -> bool {
        let (ml_pk, slh_pk) = self.keys.split_at(ML_KEY);
        let (ml_sig, slh_sig) = self.signatures.split_at(ML_SIGNATURE);
        let Ok(ml_key) = ml_dsa::VerifyingKey::<MlDsa87>::new_from_slice(ml_pk) else {
            return false;
        };
        let Ok(ml) = ml_dsa::Signature::<MlDsa87>::try_from(ml_sig) else {
            return false;
        };
        let message = [domain, self.keys, bytes].concat();
        if ml_key.verify(&message, &ml).is_err() {
            return false;
        }
        let Ok(slh_key) = slh_dsa::VerifyingKey::<Sha2_256s>::try_from(slh_pk) else {
            return false;
        };
        let Ok(slh) = slh_dsa::Signature::<Sha2_256s>::try_from(slh_sig) else {
            return false;
        };
        slh_key.verify(&message, &slh).is_ok()
    }
}

/// Verify possession of BOTH replacement keys before an existing root
/// quorum can install them. The current pair co-signs the full root action.
pub(crate) fn replacement(
    network: &str,
    account: u64,
    version: u64,
    current: &[u8],
    encoded: &str,
) -> Result<[u8; 64]> {
    ensure!(
        current.len() == 64 && encoded.len() == TRAILER.div_ceil(3) * 4,
        "invalid PQ rotation length"
    );
    let bytes = STANDARD.decode(encoded)?;
    ensure!(
        STANDARD.encode(&bytes) == encoded,
        "noncanonical PQ rotation proof"
    );
    let proof = Proof::parse(&bytes).ok_or_else(|| anyhow::anyhow!("unknown PQ rotation suite"))?;
    let next = proof.pin();
    ensure!(next != current, "PQ rotation must change the keys");
    let mut message = pos::hex32(network)?.to_vec();
    message.extend(account.to_be_bytes());
    message.extend(version.to_be_bytes());
    message.extend(current);
    ensure!(
        proof.valid(b"TCDEVNET-PQ-ROTATE-V1\0", &message),
        "invalid PQ rotation proof"
    );
    Ok(next)
}
