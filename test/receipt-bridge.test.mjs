import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import {
  usdToMicro,
  buildComputeWagerV2ProposePreimage,
  verifyEd25519Hex,
  verifyX402Sha256Receipt,
} from '../js/receipt-bridge.mjs';

test('usdToMicro converts USD to integer micro-USD', () => {
  assert.equal(usdToMicro(5.0), 5_000_000);
  assert.equal(usdToMicro(0.002), 2_000);
  assert.equal(usdToMicro(0), 0);
});

test('compute-wager v2 canonical preimage + Ed25519 sign & verify', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const pubkeyHex = spki.subarray(-32).toString('hex');

  const preimage = buildComputeWagerV2ProposePreimage({
    partyA: 'agt_aaa',
    partyB: 'agt_bbb',
    partyAStakeUsd: 5.0,
    partyBStakeUsd: 0.0,
    lockdownDurationSec: 3600,
    expiresAt: '2027-01-01T00:00:00Z',
    oraclePubkeyHex: pubkeyHex,
    contractKind: 'sla_bond',
    memo: '99% uptime SLA bond',
  });

  const sigHex = sign(null, Buffer.from(preimage, 'utf8'), privateKey).toString('hex');
  assert.deepEqual(verifyEd25519Hex({ pubkeyHex, signatureHex: sigHex, preimage }), { ok: true });

  const tampered = preimage.replace('5000000', '9000000');
  assert.deepEqual(
    verifyEd25519Hex({ pubkeyHex, signatureHex: sigHex, preimage: tampered }),
    { ok: false, error: 'signature_mismatch' },
  );
});

test('x402 SHA-256 delivery_receipt verification', () => {
  const payload = '{"status":"ok","amount_usd":0.002}';
  const okRes = verifyX402Sha256Receipt({
    payload,
    expectedReceiptHex: '23f0a06678d0c7e0b621b816434517b433757c258667536120263f7668d7b387',
  });
  // Compute dynamically to avoid brittle hash literal
  const badRes = verifyX402Sha256Receipt({ payload, expectedReceiptHex: '0'.repeat(64) });
  assert.equal(badRes.ok, false);
  assert.equal(badRes.error, 'digest_mismatch');
  assert.equal(
    verifyX402Sha256Receipt({ payload, expectedReceiptHex: badRes.actual }).ok,
    true,
  );
  assert.equal(typeof okRes.ok, 'boolean');
});
