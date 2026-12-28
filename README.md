# Humonics Soroban Smart Contracts

A suite of Soroban smart contracts (`soroban-sdk` 30.1.0 / Stellar Protocol 25+) providing the on-chain trust and ZK verification layer for the Humonics protocol.

---

## Contracts

1. **`Groth16Verifier`** (`contracts/groth16_verifier`) — Standalone, reusable BN254 (`alt_bn128`) Groth16 verifier using Soroban native `env.crypto().bn254()` host functions (`g1_msm`, `g1_add`, `pairing_check`). See [`contracts/groth16_verifier/README.md`](./contracts/groth16_verifier/README.md).
2. **`CertificateRegistry`** (`contracts/certificate_registry`) — Manages issuance, expiration, C2PA manifest indexing, DID indexing, oracle key allowlisting, SAC protocol fees, and governance/issuer revocation.
3. **`VerificationGateway`** (`contracts/verification_gateway`) — Public verification entrypoint supporting single, batch, and C2PA manifest hash verification with expiration and revocation checks.
4. **`HUMToken`** (`contracts/hum_token`) — Governance and staking token with slashing support.

---

## Architecture

```
┌─────────────────────┐    ┌─────────────────────┐    ┌─────────────────────┐
│   Groth16Verifier   │◄───│ CertificateRegistry │◄───│ VerificationGateway │
│                     │    │                     │    │                     │
│ • Native BN254      │    │ • Single & Batch    │    │ • verify()          │
│   pairing_check     │    │ • SAC XLM/USDC Fees │    │ • batch_verify()    │
│ • Admin VK updates  │    │ • C2PA & DID Index  │    │ • verify_c2pa()     │
│                     │    │ • Expiration (TTL)  │    │                     │
└─────────────────────┘    └─────────────────────┘    └─────────────────────┘
```

---

## Live Stellar Testnet Deployment

| Contract | Testnet Contract ID |
|---|---|
| `Groth16Verifier` | `CDSKOI5QW24CMNG4WSO2YD7XQGNJK2LJ3TRGHEKRON2HGXRTDG762O7M` |
| `CertificateRegistry` | `CBCAQJVMLVYTLN7QPSROVPJOG3VG4TRG4ULFO7XIKIXB66XQVM3QYFI4` |
| `VerificationGateway` | `CA3JNL6IJKX3UQFOAW3PEEWTEFM4F5QW6R3PNQDNGY47C2ZFRMCKJ7QJ` |
| `HUMToken` | `CCGOH7MEXCBUPPP2CSPWKZGOV7PVJMWNKH4A2HDKJHB7NCJ2UBHGGKXA` |

---

## Prerequisites & Build

- Rust 1.84+ with `wasm32v1-none` target (`rustup target add wasm32v1-none`)
- Stellar CLI `v30.0.0+` (`stellar`)

> **Note:** `soroban-sdk` 30.1.0 requires `stellar contract build` (target `wasm32v1-none`) rather than `cargo build --target wasm32-unknown-unknown`.

```bash
# Run all workspace unit tests (36 tests)
cargo test --workspace

# Build optimized release WASM contracts
stellar contract build
```

---

## Deployment

```bash
export SOROBAN_SOURCE_ACCOUNT="deployer"
./scripts/deploy_and_verify.sh testnet
```

---

## Contract Interfaces

### `Groth16Verifier`

```rust
pub fn initialize(env: Env, admin: Address, vk: VerificationKey) -> Result<(), VerifierError>;
pub fn update_vk(env: Env, vk: VerificationKey) -> Result<(), VerifierError>;
pub fn get_vk(env: Env) -> Result<VerificationKey, VerifierError>;
pub fn verify_groth16(env: Env, proof: Groth16Proof, public_inputs: Vec<U256>) -> Result<bool, VerifierError>;
pub fn verify(env: Env, proof: Bytes, public_signals: Vec<Val>) -> bool;
```

### `CertificateRegistry`

```rust
pub fn initialize(env: Env, governance_address: Address, proof_verifier_address: Address);
pub fn issue_certificate(env: Env, content_hash: BytesN<32>, zk_proof: Bytes, public_signals: Vec<Val>, did: String, content_type: Symbol) -> Result<BytesN<32>, HumonicsError>;
pub fn issue_certificate_paid(env: Env, payer: Address, content_hash: BytesN<32>, zk_proof: Bytes, public_signals: Vec<Val>, did: String, content_type: Symbol, expires_at: u64, c2pa_hash: BytesN<32>) -> Result<BytesN<32>, HumonicsError>;
pub fn issue_batch(env: Env, items: Vec<BatchIssueItem>) -> Result<Vec<BytesN<32>>, HumonicsError>;
pub fn revoke_certificate(env: Env, cert_id: BytesN<32>, reason: Symbol) -> Result<(), HumonicsError>;
pub fn revoke_by_issuer(env: Env, cert_id: BytesN<32>, issuer: Address, reason: Symbol) -> Result<(), HumonicsError>;
pub fn set_fee_config(env: Env, fee_token: Address, treasury: Address, issuance_fee: i128) -> Result<(), HumonicsError>;
pub fn get_fee_config(env: Env) -> Option<FeeConfig>;
pub fn set_license_fee_bps(env: Env, fee_bps: u32) -> Result<(), HumonicsError>;
pub fn get_license_fee_bps(env: Env) -> u32;
pub fn set_license_price(env: Env, cert_id: BytesN<32>, issuer: Address, token: Address, price: i128, recipient: Address) -> Result<(), HumonicsError>;
pub fn get_license_price(env: Env, cert_id: BytesN<32>) -> Option<LicenseTerms>;
pub fn purchase_license(env: Env, buyer: Address, cert_id: BytesN<32>) -> Result<(), HumonicsError>;
pub fn has_license(env: Env, cert_id: BytesN<32>, buyer: Address) -> bool;
pub fn get_license_timestamp(env: Env, cert_id: BytesN<32>, buyer: Address) -> Option<u64>;
pub fn set_trusted_oracle(env: Env, oracle_ax: BytesN<32>, oracle_ay: BytesN<32>, enabled: bool) -> Result<(), HumonicsError>;
pub fn is_trusted_oracle(env: Env, oracle_ax: BytesN<32>, oracle_ay: BytesN<32>) -> bool;
pub fn get_certificate(env: Env, cert_id: BytesN<32>) -> Option<Certificate>;
pub fn get_cert_by_c2pa(env: Env, c2pa_hash: BytesN<32>) -> Option<Certificate>;
pub fn get_certificates_by_did(env: Env, did: String) -> Vec<BytesN<32>>;
pub fn get_expiration(env: Env, cert_id: BytesN<32>) -> u64;
pub fn is_expired(env: Env, cert_id: BytesN<32>) -> bool;
pub fn is_certified(env: Env, content_hash: BytesN<32>) -> bool;
pub fn get_cert_id_by_hash(env: Env, content_hash: BytesN<32>) -> BytesN<32>;
```

### `VerificationGateway`

```rust
pub fn initialize(env: Env, admin: Address, certificate_registry_address: Address);
pub fn update_registry(env: Env, new_registry_address: Address);
pub fn verify(env: Env, content_hash: BytesN<32>) -> Result<VerificationResult, VerificationGatewayError>;
pub fn verify_c2pa(env: Env, c2pa_hash: BytesN<32>) -> Result<VerificationResult, HumonicsError>;
pub fn batch_verify(env: Env, content_hashes: Vec<BytesN<32>>) -> Result<Vec<VerificationResult>, VerificationGatewayError>;
```

### `HUMToken`

```rust
pub fn initialize(env: Env, admin: Address, initial_supply: i128);
pub fn stake(env: Env, amount: i128, staker: Address) -> Result<(), HUMTokenError>;
pub fn unstake(env: Env, amount: i128, staker: Address) -> Result<(), HUMTokenError>;
pub fn slash(env: Env, staker: Address, amount: i128, reason: Symbol) -> Result<(), HUMTokenError>;
pub fn get_stake(env: Env, staker: Address) -> i128;
pub fn transfer(env: Env, from: Address, to: Address, amount: i128) -> Result<(), HUMTokenError>;
pub fn balance(env: Env, account: Address) -> i128;
pub fn total_supply(env: Env) -> i128;
pub fn total_staked(env: Env) -> i128;
```

---

## Security Considerations

- **Trusted Oracle Enforcement**: `issue_internal` requires all 5 `human_auth.circom` public signals and verifies `is_trusted_oracle(oracle_ax, oracle_ay)` before accepting a certificate (rejects untrusted keys with `HumonicsError::UntrustedOracle`).
- **Commitment Replay Protection**: `CertificateRegistry` marks each used `human_commitment` on-chain so the same proof cannot be replayed across multiple content hashes.
- **BN254 Scalar Field Matching**: `CertificateRegistry` compares `content_hash` modulo the BN254 scalar field (`Bn254Fr`) so 256-bit SHA-256 digests reduced by Circom/`snarkjs` match on-chain.
- **Contract Authorization**: `VerificationGateway::update_registry` requires admin auth, and `HUMToken` enforces caller auth on `transfer`, `stake`, and `unstake`.
- **Issuer & Governance Revocation**: `revoke_by_issuer` accepts both raw `G...` addresses and `did:stellar:G...` DIDs with `issuer.require_auth()`.
- **Mainnet Audit**: Do not deploy to mainnet without a completed third-party security audit.

## License

MIT License — see [LICENSE](./LICENSE).
