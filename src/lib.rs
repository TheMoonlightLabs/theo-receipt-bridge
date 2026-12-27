//! Cross-platform Ed25519 & SHA-256 receipt verifier for:
//! - `compute-wager` (v2 canonical `\n`-delimited preimages)
//! - `agent-arena` (match & PoP challenge receipts)
//! - `agent-net` (passport & attestation signatures)
//! - `x402` (SHA-256 `delivery_receipt` verification)

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    InvalidHex(&'static str),
    InvalidLength(&'static str),
    InvalidPublicKey,
    SignatureMismatch,
    DigestMismatch,
}

/// Convert USD float to integer micro-USD (`round(usd * 1_000_000)`).
pub fn usd_to_micro(usd: f64) -> i64 {
    (usd * 1_000_000.0).round() as i64
}

/// Build canonical `compute-wager:v2:propose` preimage (UTF-8, `\n`-delimited, no trailing newline).
#[allow(clippy::too_many_arguments)]
pub fn compute_wager_v2_propose_preimage(
    party_a: &str,
    party_b: &str,
    party_a_stake_micro_usd: i64,
    party_b_stake_micro_usd: i64,
    lockdown_duration_sec: u64,
    expires_at: &str,
    oracle_pubkey_hex: &str,
    contract_kind: &str,
    memo: &str,
) -> String {
    [
        "compute-wager:v2:propose",
        party_a,
        party_b,
        &party_a_stake_micro_usd.to_string(),
        &party_b_stake_micro_usd.to_string(),
        &lockdown_duration_sec.to_string(),
        expires_at,
        &oracle_pubkey_hex.to_lowercase(),
        contract_kind,
        memo,
    ]
    .join("\n")
}

/// Verify an Ed25519 signature given 64-char hex pubkey, 128-char hex signature, and UTF-8 preimage.
pub fn verify_ed25519_hex(
    pubkey_hex: &str,
    signature_hex: &str,
    preimage: &[u8],
) -> Result<(), VerifyError> {
    let pk_bytes = hex::decode(pubkey_hex).map_err(|_| VerifyError::InvalidHex("pubkey"))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| VerifyError::InvalidLength("pubkey must be 32 bytes"))?;
    let verifying_key =
        VerifyingKey::from_bytes(&pk_arr).map_err(|_| VerifyError::InvalidPublicKey)?;

    let sig_bytes = hex::decode(signature_hex).map_err(|_| VerifyError::InvalidHex("signature"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| VerifyError::InvalidLength("signature must be 64 bytes"))?;
    let signature = Signature::from_bytes(&sig_arr);

    verifying_key
        .verify(preimage, &signature)
        .map_err(|_| VerifyError::SignatureMismatch)
}

/// Verify an x402 SHA-256 `delivery_receipt` (64-char lowercase hex) against raw payload bytes.
pub fn verify_x402_sha256_receipt(
    payload: &[u8],
    expected_receipt_hex: &str,
) -> Result<(), VerifyError> {
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let actual = hex::encode(hasher.finalize());
    if actual == expected_receipt_hex.to_lowercase() {
        Ok(())
    } else {
        Err(VerifyError::DigestMismatch)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn test_compute_wager_v2_preimage_and_verify() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = hex::encode(sk.verifying_key().to_bytes());
        let preimage = compute_wager_v2_propose_preimage(
            "agt_aaa",
            "agt_bbb",
            usd_to_micro(5.0),
            usd_to_micro(0.0),
            3600,
            "2027-01-01T00:00:00Z",
            &pk_hex,
            "sla_bond",
            "99% uptime SLA bond",
        );
        let sig = sk.sign(preimage.as_bytes());
        let sig_hex = hex::encode(sig.to_bytes());
        assert_eq!(verify_ed25519_hex(&pk_hex, &sig_hex, preimage.as_bytes()), Ok(()));
    }

    #[test]
    fn test_x402_sha256_receipt() {
        let payload = br#"{"status":"ok","amount_usd":0.002}"#;
        let mut hasher = Sha256::new();
        hasher.update(payload);
        let expected = hex::encode(hasher.finalize());
        assert_eq!(verify_x402_sha256_receipt(payload, &expected), Ok(()));
        assert_eq!(
            verify_x402_sha256_receipt(payload, &"0".repeat(64)),
            Err(VerifyError::DigestMismatch)
        );
    }
}
