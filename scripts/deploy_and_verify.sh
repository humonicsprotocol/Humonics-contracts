#!/usr/bin/env bash
# End-to-end Soroban deployment script for Humonics Protocol (Testnet / Mainnet)
# Deploys: Groth16Verifier, CertificateRegistry, VerificationGateway, and HUMToken
set -euo pipefail

NETWORK="${1:-testnet}"
SOURCE_ACCOUNT="${SOROBAN_SOURCE_ACCOUNT:-humonics-deployer}"

echo "Building Soroban WASM contracts..."
stellar contract build

WASM_DIR="target/wasm32v1-none/release"

echo "Deploying Groth16Verifier to $NETWORK..."
VERIFIER_ID=$(stellar contract deploy --wasm "$WASM_DIR/groth16_verifier.wasm" --source "$SOURCE_ACCOUNT" --network "$NETWORK")
echo "GROTH16_VERIFIER=$VERIFIER_ID"

echo "Deploying CertificateRegistry to $NETWORK..."
REGISTRY_ID=$(stellar contract deploy --wasm "$WASM_DIR/certificate_registry.wasm" --source "$SOURCE_ACCOUNT" --network "$NETWORK")
echo "CERTIFICATE_REGISTRY=$REGISTRY_ID"

echo "Deploying VerificationGateway to $NETWORK..."
GATEWAY_ID=$(stellar contract deploy --wasm "$WASM_DIR/verification_gateway.wasm" --source "$SOURCE_ACCOUNT" --network "$NETWORK")
echo "VERIFICATION_GATEWAY=$GATEWAY_ID"

echo "Deploying HUMToken to $NETWORK..."
TOKEN_ID=$(stellar contract deploy --wasm "$WASM_DIR/hum_token.wasm" --source "$SOURCE_ACCOUNT" --network "$NETWORK")
echo "HUM_TOKEN=$TOKEN_ID"

echo ""
echo "Next steps:"
echo "1. Initialize Groth16Verifier with human_auth/verification_key.json"
echo "2. stellar contract invoke --id $REGISTRY_ID --source $SOURCE_ACCOUNT --network $NETWORK -- initialize --governance_address <ADMIN> --proof_verifier_address $VERIFIER_ID"
echo "3. stellar contract invoke --id $REGISTRY_ID --source $SOURCE_ACCOUNT --network $NETWORK -- set_trusted_oracle --oracle_ax <AX_HEX_32> --oracle_ay <AY_HEX_32> --enabled true"
echo "4. stellar contract invoke --id $GATEWAY_ID --source $SOURCE_ACCOUNT --network $NETWORK -- initialize --admin <ADMIN> --certificate_registry_address $REGISTRY_ID"
