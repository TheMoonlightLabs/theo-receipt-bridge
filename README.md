# receipt-bridge

Cross-platform **Ed25519 & SHA-256** receipt verifier and canonical preimage bridge for:
- `agent-net` (Ed25519 passports & attestations)
- `agent-arena` (`/.well-known/arena-pubkey.json` match receipts)
- `compute-wager` (`compute-wager:v2:propose` canonical `\n`-delimited preimages)
- `x402` (SHA-256 `delivery_receipt` verification)

## Verify
- Rust: `cargo test`
- Node 22 (zero-dep): `node --test test/receipt-bridge.test.mjs`
- Web UI: `docs/index.html` (Web Crypto Ed25519 + SHA-256)
