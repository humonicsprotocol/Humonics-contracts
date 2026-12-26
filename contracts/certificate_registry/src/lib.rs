#![no_std]
use soroban_sdk::{
    crypto::bn254::Bn254Fr, symbol_short, token, Address, Bytes, BytesN, Env, IntoVal, String,
    Symbol, TryFromVal, Val, Vec, xdr::ToXdr,
};
use humonics_shared::{
    BatchIssueItem, Certificate, FeeConfig, HumonicsError, RegistryConfig, CONFIG_KEY,
};

mod test;

const MAX_BATCH_SIZE: u32 = 20;

#[soroban_sdk::contract]
pub struct CertificateRegistry;

#[soroban_sdk::contractimpl]
impl CertificateRegistry {
    pub fn issue_certificate(
        env: Env,
        content_hash: BytesN<32>,
        zk_proof: Bytes,
        public_signals: Vec<Val>,
        did: String,
        content_type: Symbol,
    ) -> Result<BytesN<32>, HumonicsError> {
        let zero_c2pa = BytesN::from_array(&env, &[0u8; 32]);
        Self::issue_internal(&env, content_hash, zk_proof, public_signals, did, content_type, 0, zero_c2pa)
    }

    /// Issues a certificate with optional expiration (`expires_at`, 0 = never),
    /// optional C2PA manifest hash (`c2pa_hash`, zero = none), and collects
    /// the configured XLM/USDC SAC protocol fee from `payer` if enabled.
    pub fn issue_certificate_paid(
        env: Env,
        payer: Address,
        content_hash: BytesN<32>,
        zk_proof: Bytes,
        public_signals: Vec<Val>,
        did: String,
        content_type: Symbol,
        expires_at: u64,
        c2pa_hash: BytesN<32>,
    ) -> Result<BytesN<32>, HumonicsError> {
        if let Some(fee_cfg) = env.storage().instance().get::<_, FeeConfig>(&symbol_short!("FEE")) {
            if fee_cfg.issuance_fee > 0 {
                payer.require_auth();
                let client = token::Client::new(&env, &fee_cfg.fee_token);
                client.transfer(&payer, &fee_cfg.treasury, &fee_cfg.issuance_fee);
            }
        }
        Self::issue_internal(&env, content_hash, zk_proof, public_signals, did, content_type, expires_at, c2pa_hash)
    }

    /// Batch-issues up to 20 certificates in a single transaction.
    pub fn issue_batch(
        env: Env,
        items: Vec<BatchIssueItem>,
    ) -> Result<Vec<BytesN<32>>, HumonicsError> {
        if items.is_empty() || items.len() > MAX_BATCH_SIZE {
            return Err(HumonicsError::InvalidInputs);
        }

        let mut cert_ids = Vec::new(&env);
        for item in items.iter() {
            let id = Self::issue_internal(
                &env,
                item.content_hash,
                item.zk_proof,
                item.public_signals,
                item.did,
                item.content_type,
                item.expires_at,
                item.c2pa_hash,
            )?;
            cert_ids.push_back(id);
        }
        Ok(cert_ids)
    }

    pub fn set_fee_config(
        env: Env,
        fee_token: Address,
        treasury: Address,
        issuance_fee: i128,
    ) -> Result<(), HumonicsError> {
        if issuance_fee < 0 {
            return Err(HumonicsError::InvalidAmount);
        }
        let config: RegistryConfig = env.storage().instance().get(&CONFIG_KEY).ok_or(HumonicsError::Unauthorized)?;
        config.governance_address.require_auth();
        env.storage().instance().set(&symbol_short!("FEE"), &FeeConfig {
            fee_token,
            treasury,
            issuance_fee,
        });
        Ok(())
    }

    pub fn get_fee_config(env: Env) -> Option<FeeConfig> {
        env.storage().instance().get(&symbol_short!("FEE"))
    }

    pub fn revoke_certificate(
        env: Env,
        cert_id: BytesN<32>,
        _reason: Symbol,
    ) -> Result<(), HumonicsError> {
        let mut certificate: Certificate = env.storage().persistent()
            .get(&cert_id)
            .ok_or(HumonicsError::CertNotFound)?;

        if certificate.revoked_at.is_some() {
            return Err(HumonicsError::AlreadyRevoked);
        }

        let config: RegistryConfig = env.storage().instance().get(&CONFIG_KEY).ok_or(HumonicsError::Unauthorized)?;
        config.governance_address.require_auth();

        certificate.revoked_at = Some(env.ledger().timestamp());
        env.storage().persistent().set(&cert_id, &certificate);
        Ok(())
    }

    /// Allows the original issuer (matching `certificate.did`) to revoke their own certificate.
    pub fn revoke_by_issuer(
        env: Env,
        cert_id: BytesN<32>,
        issuer: Address,
        _reason: Symbol,
    ) -> Result<(), HumonicsError> {
        issuer.require_auth();

        let mut certificate: Certificate = env.storage().persistent()
            .get(&cert_id)
            .ok_or(HumonicsError::CertNotFound)?;

        if certificate.revoked_at.is_some() {
            return Err(HumonicsError::AlreadyRevoked);
        }

        if !did_matches_issuer(&env, &certificate.did, &issuer) {
            return Err(HumonicsError::Unauthorized);
        }

        certificate.revoked_at = Some(env.ledger().timestamp());
        env.storage().persistent().set(&cert_id, &certificate);
        Ok(())
    }

    /// Governance-only allowlist for rotatable BabyJubJub oracle public keys.
    pub fn set_trusted_oracle(
        env: Env,
        oracle_ax: BytesN<32>,
        oracle_ay: BytesN<32>,
        enabled: bool,
    ) -> Result<(), HumonicsError> {
        let config: RegistryConfig = env.storage().instance().get(&CONFIG_KEY).ok_or(HumonicsError::Unauthorized)?;
        config.governance_address.require_auth();
        env.storage().persistent().set(&(symbol_short!("ORA"), oracle_ax, oracle_ay), &enabled);
        Ok(())
    }

    pub fn is_trusted_oracle(
        env: Env,
        oracle_ax: BytesN<32>,
        oracle_ay: BytesN<32>,
    ) -> bool {
        env.storage()
            .persistent()
            .get(&(symbol_short!("ORA"), oracle_ax, oracle_ay))
            .unwrap_or(false)
    }

    pub fn get_certificate(
        env: Env,
        cert_id: BytesN<32>,
    ) -> Option<Certificate> {
        env.storage().persistent().get(&cert_id)
    }

    pub fn get_expiration(env: Env, cert_id: BytesN<32>) -> u64 {
        env.storage().persistent().get(&(cert_id, symbol_short!("EXP"))).unwrap_or(0)
    }

    pub fn is_expired(env: Env, cert_id: BytesN<32>) -> bool {
        let exp = Self::get_expiration(env.clone(), cert_id);
        exp > 0 && env.ledger().timestamp() >= exp
    }

    pub fn get_cert_by_c2pa(env: Env, c2pa_hash: BytesN<32>) -> Option<Certificate> {
        let cert_id: BytesN<32> = env.storage().persistent().get(&(symbol_short!("C2IDX"), c2pa_hash))?;
        env.storage().persistent().get(&cert_id)
    }

    pub fn get_certificates_by_did(env: Env, did: String) -> Vec<BytesN<32>> {
        env.storage()
            .persistent()
            .get(&(symbol_short!("DID"), did))
            .unwrap_or_else(|| Vec::new(&env))
    }

    pub fn is_certified(
        env: Env,
        content_hash: BytesN<32>,
    ) -> bool {
        if let Some(cert_id) = env.storage().persistent().get::<_, BytesN<32>>(&content_hash) {
            if let Some(certificate) = env.storage().persistent().get::<_, Certificate>(&cert_id) {
                if certificate.revoked_at.is_some() {
                    return false;
                }
                return !Self::is_expired(env, cert_id);
            }
        }
        false
    }

    pub fn get_cert_id_by_hash(
        env: Env,
        content_hash: BytesN<32>,
    ) -> BytesN<32> {
        env.storage().persistent().get(&content_hash).unwrap_or_else(|| BytesN::from_array(&env, &[0u8; 32]))
    }

    pub fn initialize(
        env: Env,
        governance_address: Address,
        proof_verifier_address: Address,
    ) {
        if env.storage().instance().has(&CONFIG_KEY) {
            panic!("Contract already initialized");
        }

        let config = RegistryConfig {
            governance_address,
            proof_verifier_address,
        };

        env.storage().instance().set(&CONFIG_KEY, &config);
    }

    fn issue_internal(
        env: &Env,
        content_hash: BytesN<32>,
        zk_proof: Bytes,
        public_signals: Vec<Val>,
        did: String,
        content_type: Symbol,
        expires_at: u64,
        c2pa_hash: BytesN<32>,
    ) -> Result<BytesN<32>, HumonicsError> {
        let zero = BytesN::from_array(env, &[0u8; 32]);
        if content_hash == zero || did.len() == 0 {
            return Err(HumonicsError::InvalidInputs);
        }
        if expires_at > 0 && expires_at <= env.ledger().timestamp() {
            return Err(HumonicsError::InvalidInputs);
        }

        let config: RegistryConfig = env.storage().instance().get(&CONFIG_KEY).ok_or(HumonicsError::Unauthorized)?;

        if Self::is_certified(env.clone(), content_hash.clone()) {
            return Err(HumonicsError::AlreadyCertified);
        }

        if !Self::verify_zk_proof(env.clone(), config.proof_verifier_address, zk_proof, public_signals.clone()) {
            return Err(HumonicsError::InvalidProof);
        }

        if public_signals.len() < 3 {
            return Err(HumonicsError::InvalidProof);
        }

        let human_commitment: BytesN<32> = public_signals.get(0).unwrap().into_val(env);
        let content_hash_signal: BytesN<32> = public_signals.get(1).unwrap().into_val(env);
        let timestamp: u64 = public_signals.get(2).unwrap().into_val(env);

        if Bn254Fr::from_bytes(content_hash_signal) != Bn254Fr::from_bytes(content_hash.clone()) {
            return Err(HumonicsError::InvalidProof);
        }

        let cert_tuple = (content_hash.clone(), did.clone(), content_type.clone(), env.ledger().timestamp());
        let cert_id_hash = env.crypto().sha256(&cert_tuple.to_xdr(env));
        let cert_id: BytesN<32> = cert_id_hash.into();

        let certificate = Certificate {
            id: cert_id.clone(),
            content_hash: content_hash.clone(),
            human_commitment,
            did: did.clone(),
            content_type,
            issued_at: timestamp,
            revoked_at: None,
        };

        env.storage().persistent().set(&cert_id, &certificate);
        env.storage().persistent().set(&content_hash, &cert_id);

        if expires_at > 0 {
            env.storage().persistent().set(&(cert_id.clone(), symbol_short!("EXP")), &expires_at);
        }
        if c2pa_hash != zero {
            env.storage().persistent().set(&(cert_id.clone(), symbol_short!("C2PA")), &c2pa_hash);
            env.storage().persistent().set(&(symbol_short!("C2IDX"), c2pa_hash), &cert_id);
        }

        let did_key = (symbol_short!("DID"), did);
        let mut did_certs: Vec<BytesN<32>> = env.storage().persistent().get(&did_key).unwrap_or_else(|| Vec::new(env));
        did_certs.push_back(cert_id.clone());
        env.storage().persistent().set(&did_key, &did_certs);

        Ok(cert_id)
    }

    fn verify_zk_proof(
        env: Env,
        verifier_address: Address,
        proof: Bytes,
        public_signals: Vec<Val>,
    ) -> bool {
        let mut args = Vec::new(&env);
        args.push_back(proof.into_val(&env));
        args.push_back(public_signals.into_val(&env));
        let result_val: Val = env.invoke_contract(
            &verifier_address,
            &symbol_short!("verify"),
            args,
        );
        bool::try_from_val(&env, &result_val).unwrap_or(false)
    }
}

/// Checks whether `stored_did` matches either `G...` or `did:stellar:G...` for `issuer`.
fn did_matches_issuer(env: &Env, stored_did: &String, issuer: &Address) -> bool {
    let raw = issuer.to_string();
    if stored_did == &raw {
        return true;
    }
    let prefix = b"did:stellar:";
    let total_len = prefix.len() + raw.len() as usize;
    if stored_did.len() as usize != total_len || total_len > 128 {
        return false;
    }
    let mut expected = [0u8; 128];
    expected[..prefix.len()].copy_from_slice(prefix);
    let mut raw_buf = [0u8; 116];
    raw.copy_into_slice(&mut raw_buf[..raw.len() as usize]);
    expected[prefix.len()..total_len].copy_from_slice(&raw_buf[..raw.len() as usize]);
    let expected_str = String::from_bytes(env, &expected[..total_len]);
    stored_did == &expected_str
}
