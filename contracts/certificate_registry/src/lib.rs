#![no_std]
use soroban_sdk::{
    crypto::bn254::Bn254Fr, symbol_short, token, Address, Bytes, BytesN, Env, IntoVal, String,
    Symbol, TryFromVal, Val, Vec, xdr::ToXdr,
};
use humonics_shared::{
    BatchIssueItem, Certificate, FeeConfig, HumonicsError, LicenseTerms, OracleMetadata,
    RegistryConfig, CONFIG_KEY, INSTANCE_BUMP_AMOUNT, INSTANCE_LIFETIME_THRESHOLD,
    PERSISTENT_BUMP_AMOUNT, PERSISTENT_LIFETIME_THRESHOLD,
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

    /// Governance-only protocol fee (in basis points, 0..=10000) taken from
    /// license purchases when a `FeeConfig` treasury is configured.
    pub fn set_license_fee_bps(env: Env, fee_bps: u32) -> Result<(), HumonicsError> {
        if fee_bps > 10_000 {
            return Err(HumonicsError::InvalidAmount);
        }
        let config: RegistryConfig = env.storage().instance().get(&CONFIG_KEY).ok_or(HumonicsError::Unauthorized)?;
        config.governance_address.require_auth();
        env.storage().instance().set(&symbol_short!("LICBPS"), &fee_bps);
        Ok(())
    }

    pub fn get_license_fee_bps(env: Env) -> u32 {
        env.storage().instance().get(&symbol_short!("LICBPS")).unwrap_or(0)
    }

    /// Allows the certificate issuer to set (or clear with `price == 0`) on-chain
    /// SAC/USDC licensing terms for a valid, non-revoked certificate.
    pub fn set_license_price(
        env: Env,
        cert_id: BytesN<32>,
        issuer: Address,
        token: Address,
        price: i128,
        recipient: Address,
    ) -> Result<(), HumonicsError> {
        issuer.require_auth();

        let certificate: Certificate = env.storage().persistent()
            .get(&cert_id)
            .ok_or(HumonicsError::CertNotFound)?;

        if certificate.revoked_at.is_some() {
            return Err(HumonicsError::AlreadyRevoked);
        }
        if !did_matches_issuer(&env, &certificate.did, &issuer) {
            return Err(HumonicsError::Unauthorized);
        }
        if price < 0 {
            return Err(HumonicsError::InvalidAmount);
        }

        let key = (symbol_short!("LIC"), cert_id.clone());
        if price == 0 {
            env.storage().persistent().remove(&key);
        } else {
            env.storage().persistent().set(&key, &LicenseTerms {
                token: token.clone(),
                recipient: recipient.clone(),
                price,
            });
            env.storage().persistent().extend_ttl(&key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        }
        env.events().publish(
            (symbol_short!("LIC"), symbol_short!("SET")),
            (cert_id, token, price, recipient),
        );
        Ok(())
    }

    pub fn get_license_price(env: Env, cert_id: BytesN<32>) -> Option<LicenseTerms> {
        env.storage().persistent().get(&(symbol_short!("LIC"), cert_id))
    }

    /// Purchases a license for a certified, non-revoked, non-expired item in the
    /// issuer's configured SAC token (e.g. USDC/XLM). Automatically splits the
    /// optional governance `license_fee_bps` to the configured treasury.
    pub fn purchase_license(
        env: Env,
        buyer: Address,
        cert_id: BytesN<32>,
    ) -> Result<(), HumonicsError> {
        buyer.require_auth();

        let certificate: Certificate = env.storage().persistent()
            .get(&cert_id)
            .ok_or(HumonicsError::CertNotFound)?;

        if certificate.revoked_at.is_some() || Self::is_expired(env.clone(), cert_id.clone()) {
            return Err(HumonicsError::LicenseNotAvailable);
        }

        let terms: LicenseTerms = env.storage().persistent()
            .get(&(symbol_short!("LIC"), cert_id.clone()))
            .ok_or(HumonicsError::LicenseNotAvailable)?;

        let receipt_key = (symbol_short!("LICD"), cert_id.clone(), buyer.clone());
        if env.storage().persistent().has(&receipt_key) {
            return Err(HumonicsError::AlreadyLicensed);
        }

        let token_client = token::Client::new(&env, &terms.token);
        let fee_bps = Self::get_license_fee_bps(env.clone());
        let protocol_fee = if fee_bps > 0 {
            if let Some(fee_cfg) = Self::get_fee_config(env.clone()) {
                let fee = terms.price.saturating_mul(fee_bps as i128) / 10_000;
                if fee > 0 {
                    token_client.transfer(&buyer, &fee_cfg.treasury, &fee);
                }
                fee
            } else {
                0
            }
        } else {
            0
        };

        let creator_amount = terms.price - protocol_fee;
        if creator_amount > 0 {
            token_client.transfer(&buyer, &terms.recipient, &creator_amount);
        }

        env.storage().persistent().set(&receipt_key, &env.ledger().timestamp());
        env.storage().persistent().extend_ttl(&receipt_key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        env.events().publish(
            (symbol_short!("LIC"), symbol_short!("BOUGHT")),
            (cert_id, buyer, terms.price, protocol_fee),
        );
        Ok(())
    }

    pub fn has_license(env: Env, cert_id: BytesN<32>, buyer: Address) -> bool {
        env.storage().persistent().has(&(symbol_short!("LICD"), cert_id, buyer))
    }

    pub fn get_license_timestamp(env: Env, cert_id: BytesN<32>, buyer: Address) -> Option<u64> {
        env.storage().persistent().get(&(symbol_short!("LICD"), cert_id, buyer))
    }

    pub fn revoke_certificate(
        env: Env,
        cert_id: BytesN<32>,
        reason: Symbol,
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
        env.storage().persistent().extend_ttl(&cert_id, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        env.events().publish(
            (symbol_short!("CERT"), symbol_short!("REVOKED")),
            (cert_id, reason),
        );
        Ok(())
    }

    /// Allows the original issuer (matching `certificate.did`) to revoke their own certificate.
    pub fn revoke_by_issuer(
        env: Env,
        cert_id: BytesN<32>,
        issuer: Address,
        reason: Symbol,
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
        env.storage().persistent().extend_ttl(&cert_id, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        env.events().publish(
            (symbol_short!("CERT"), symbol_short!("REVOKED")),
            (cert_id, reason),
        );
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
        let ora_key = (symbol_short!("ORA"), oracle_ax.clone(), oracle_ay.clone());
        env.storage().persistent().set(&ora_key, &enabled);
        env.storage().persistent().extend_ttl(&ora_key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        env.events().publish(
            (symbol_short!("ORACLE"), symbol_short!("UPDATED")),
            (oracle_ax, oracle_ay, enabled),
        );
        Ok(())
    }

    /// Governance-only registration of a trusted oracle / SEP-12 anchor with
    /// human-readable metadata (`domain`, `tier`) and active status.
    pub fn set_oracle_metadata(
        env: Env,
        oracle_ax: BytesN<32>,
        oracle_ay: BytesN<32>,
        domain: String,
        tier: Symbol,
        enabled: bool,
    ) -> Result<(), HumonicsError> {
        let config: RegistryConfig = env.storage().instance().get(&CONFIG_KEY).ok_or(HumonicsError::Unauthorized)?;
        config.governance_address.require_auth();
        let ora_key = (symbol_short!("ORA"), oracle_ax.clone(), oracle_ay.clone());
        env.storage().persistent().set(&ora_key, &enabled);
        env.storage().persistent().extend_ttl(&ora_key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        let meta_key = (symbol_short!("ORAMETA"), oracle_ax.clone(), oracle_ay.clone());
        let meta = OracleMetadata {
            domain: domain.clone(),
            tier: tier.clone(),
            enabled,
        };
        env.storage().persistent().set(&meta_key, &meta);
        env.storage().persistent().extend_ttl(&meta_key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        env.events().publish(
            (symbol_short!("ORACLE"), symbol_short!("UPDATED")),
            (oracle_ax, oracle_ay, domain, tier, enabled),
        );
        Ok(())
    }

    pub fn get_oracle_metadata(
        env: Env,
        oracle_ax: BytesN<32>,
        oracle_ay: BytesN<32>,
    ) -> Option<OracleMetadata> {
        env.storage()
            .persistent()
            .get(&(symbol_short!("ORAMETA"), oracle_ax, oracle_ay))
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
        env.storage().instance().extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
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
        env.storage().instance().extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);

        if Self::is_certified(env.clone(), content_hash.clone()) {
            return Err(HumonicsError::AlreadyCertified);
        }

        if !Self::verify_zk_proof(env.clone(), config.proof_verifier_address, zk_proof, public_signals.clone()) {
            return Err(HumonicsError::InvalidProof);
        }

        // Expect human_auth.circom public signals:
        // [0] humanCommitment, [1] out_contentHash, [2] out_timestamp,
        // [3] nullifier (Poseidon(nonce)), [4] oracleAx, [5] oracleAy
        if public_signals.len() < 6 {
            return Err(HumonicsError::InvalidProof);
        }

        let human_commitment = BytesN::<32>::try_from_val(env, &public_signals.get(0).unwrap())
            .map_err(|_| HumonicsError::InvalidProof)?;
        let content_hash_signal = BytesN::<32>::try_from_val(env, &public_signals.get(1).unwrap())
            .map_err(|_| HumonicsError::InvalidProof)?;
        let timestamp = u64::try_from_val(env, &public_signals.get(2).unwrap())
            .map_err(|_| HumonicsError::InvalidProof)?;
        let nullifier = BytesN::<32>::try_from_val(env, &public_signals.get(3).unwrap())
            .map_err(|_| HumonicsError::InvalidProof)?;
        let oracle_ax = BytesN::<32>::try_from_val(env, &public_signals.get(4).unwrap())
            .map_err(|_| HumonicsError::InvalidProof)?;
        let oracle_ay = BytesN::<32>::try_from_val(env, &public_signals.get(5).unwrap())
            .map_err(|_| HumonicsError::InvalidProof)?;

        if !Self::is_trusted_oracle(env.clone(), oracle_ax, oracle_ay) {
            return Err(HumonicsError::UntrustedOracle);
        }

        if Bn254Fr::from_bytes(content_hash_signal) != Bn254Fr::from_bytes(content_hash.clone()) {
            return Err(HumonicsError::InvalidProof);
        }

        let nullifier_key = (symbol_short!("NULL"), nullifier);
        if env.storage().persistent().has(&nullifier_key) {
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
        env.storage().persistent().extend_ttl(&cert_id, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        env.storage().persistent().set(&content_hash, &cert_id);
        env.storage().persistent().extend_ttl(&content_hash, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        env.storage().persistent().set(&nullifier_key, &true);
        env.storage().persistent().extend_ttl(&nullifier_key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);

        if expires_at > 0 {
            let exp_key = (cert_id.clone(), symbol_short!("EXP"));
            env.storage().persistent().set(&exp_key, &expires_at);
            env.storage().persistent().extend_ttl(&exp_key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        }
        if c2pa_hash != zero {
            let c2pa_key = (cert_id.clone(), symbol_short!("C2PA"));
            let c2idx_key = (symbol_short!("C2IDX"), c2pa_hash.clone());
            env.storage().persistent().set(&c2pa_key, &c2pa_hash);
            env.storage().persistent().extend_ttl(&c2pa_key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
            env.storage().persistent().set(&c2idx_key, &cert_id);
            env.storage().persistent().extend_ttl(&c2idx_key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);
        }

        let did_key = (symbol_short!("DID"), did.clone());
        let mut did_certs: Vec<BytesN<32>> = env.storage().persistent().get(&did_key).unwrap_or_else(|| Vec::new(env));
        did_certs.push_back(cert_id.clone());
        env.storage().persistent().set(&did_key, &did_certs);
        env.storage().persistent().extend_ttl(&did_key, PERSISTENT_LIFETIME_THRESHOLD, PERSISTENT_BUMP_AMOUNT);

        env.events().publish(
            (symbol_short!("CERT"), symbol_short!("ISSUED")),
            (cert_id.clone(), content_hash, did, timestamp),
        );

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
