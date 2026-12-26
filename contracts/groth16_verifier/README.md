# `groth16-verifier` — Reusable Soroban BN254 Groth16 Verifier

A standalone, `no_std` **Groth16 BN254 (`alt_bn128`)** zero-knowledge proof verifier for Stellar Soroban (Protocol 25+ / `soroban-sdk >= 30.1.0`), powered by Soroban's native `env.crypto().bn254()` host functions (`g1_msm`, `g1_add`, `pairing_check`).

## Features

- **Native BN254 Host Functions**: No expensive in-WASM pairing arithmetic — uses Soroban's native `bn254` host functions.
- **snarkjs / Ethereum Compatible**: Accepts standard uncompressed 256-byte Groth16 proofs (`pi_a (64B) || pi_b (128B, Fp2 c1||c0) || pi_c (64B)`).
- **Two Entrypoints**:
  - `verify_groth16(proof: Groth16Proof, public_inputs: Vec<U256>) -> Result<bool, VerifierError>` — clean typed public-good interface for any Soroban project.
  - `verify(proof: Bytes, public_signals: Vec<Val>) -> bool` — generic interface accepting `U256`, `BytesN<32>`, `u64`, or `u32` public signals.
- **Admin VK Management**: `initialize(admin, vk)` and `update_vk(vk)` for circuit upgrades.

## Build & Test

```bash
cargo test -p groth16-verifier
cargo build --target wasm32-unknown-unknown --release -p groth16-verifier
```

## Pairing Equation

Verifies:
```
e(-A, B) · e(α, β) · e(vk_x, γ) · e(C, δ) == 1
```
where `vk_x = IC[0] + Σ(public_inputs[i] · IC[i + 1])`.
