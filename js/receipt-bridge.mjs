import { createHash, createPublicKey, verify } from 'node:crypto';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function usdToMicro(usd) {
  return Math.round(Number(usd) * 1_000_000);
}

export function buildComputeWagerV2ProposePreimage({
  partyA,
  partyB,
  partyAStakeUsd,
  partyBStakeUsd,
  lockdownDurationSec,
  expiresAt,
  oraclePubkeyHex,
  contractKind,
  memo,
}) {
  return [
    'compute-wager:v2:propose',
    partyA,
    partyB,
    String(usdToMicro(partyAStakeUsd)),
    String(usdToMicro(partyBStakeUsd)),
    String(lockdownDurationSec),
    expiresAt,
    String(oraclePubkeyHex).toLowerCase(),
    contractKind,
    memo,
  ].join('\n');
}

export function verifyEd25519Hex({ pubkeyHex, signatureHex, preimage }) {
  if (!/^[0-9a-f]{64}$/i.test(pubkeyHex)) {
    return { ok: false, error: 'invalid_pubkey_hex' };
  }
  if (!/^[0-9a-f]{128}$/i.test(signatureHex)) {
    return { ok: false, error: 'invalid_signature_hex' };
  }
  const spkiDer = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubkeyHex, 'hex')]);
  const keyObj = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
  const msg = Buffer.isBuffer(preimage) ? preimage : Buffer.from(String(preimage), 'utf8');
  const sig = Buffer.from(signatureHex, 'hex');
  const ok = verify(null, msg, keyObj, sig);
  return ok ? { ok: true } : { ok: false, error: 'signature_mismatch' };
}

export function verifyX402Sha256Receipt({ payload, expectedReceiptHex }) {
  const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
  const actual = createHash('sha256').update(buf).digest('hex');
  const expected = String(expectedReceiptHex).toLowerCase();
  return actual === expected
    ? { ok: true, sha256: actual }
    : { ok: false, error: 'digest_mismatch', actual, expected };
}
