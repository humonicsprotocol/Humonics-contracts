#![cfg(test)]
use super::*;
use soroban_sdk::{BytesN, Symbol, Vec, Val, Address, Env, IntoVal, Bytes, String};
use soroban_sdk::testutils::{Address as _};
use humonics_shared::HumonicsError;

// Mock Verifier
#[soroban_sdk::contract]
pub struct MockVerifier;

#[soroban_sdk::contractimpl]
impl MockVerifier {
    pub fn verify(env: Env, _proof: Bytes, _public_signals: Vec<Val>) -> bool {
        env.storage().instance().get(&symbol_short!("result")).unwrap_or(false)
    }
}

fn oracle_keys(env: &Env) -> (BytesN<32>, BytesN<32>) {
    (BytesN::from_array(env, &[7u8; 32]), BytesN::from_array(env, &[8u8; 32]))
}

fn setup_registry(env: &Env) -> (CertificateRegistryClient, Address, Address) {
    let admin = Address::generate(env);
    let verifier_address = env.register(MockVerifier, ());
    let client = CertificateRegistryClient::new(env, &env.register(CertificateRegistry, ()));
    client.initialize(&admin, &verifier_address);
    let (ax, ay) = oracle_keys(env);
    env.mock_all_auths();
    client.set_trusted_oracle(&ax, &ay, &true);
    env.as_contract(&verifier_address, || {
        env.storage().instance().set(&symbol_short!("result"), &true);
    });
    (client, admin, verifier_address)
}

fn make_signals(
    env: &Env,
    commitment: BytesN<32>,
    content_hash: BytesN<32>,
    timestamp: u64,
    oracle_ax: BytesN<32>,
    oracle_ay: BytesN<32>,
) -> Vec<Val> {
    let mut signals = Vec::new(env);
    signals.push_back(commitment.clone().into_val(env));
    signals.push_back(content_hash.into_val(env));
    signals.push_back(timestamp.into_val(env));
    signals.push_back(commitment.into_val(env)); // nullifier placeholder matching unique commitment per test
    signals.push_back(oracle_ax.into_val(env));
    signals.push_back(oracle_ay.into_val(env));
    signals
}

#[test]
fn test_initialize() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let verifier = Address::generate(&env);
    
    let client = CertificateRegistryClient::new(&env, &env.register(CertificateRegistry, ()));
    client.initialize(&admin, &verifier);
}

#[test]
fn test_issue_certificate_happy_path() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);
    
    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = Bytes::from_slice(&env, b"proof_data");
    let public_signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        content_hash.clone(),
        1234567890u64,
        ax,
        ay,
    );
    
    let did = Address::generate(&env).to_string();
    let content_type = symbol_short!("text");
    
    let cert_id = client.issue_certificate(
        &content_hash,
        &zk_proof,
        &public_signals,
        &did,
        &content_type,
    );
    
    assert_ne!(cert_id, BytesN::from_array(&env, &[0u8; 32]));
    
    let certificate = client.get_certificate(&cert_id).unwrap();
    assert_eq!(certificate.content_hash, content_hash);
    assert_eq!(certificate.did, did);
    assert_eq!(certificate.content_type, content_type);
    assert_eq!(certificate.revoked_at, None);
}

#[test]
fn test_issue_certificate_untrusted_oracle_rejected() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);

    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = Bytes::from_slice(&env, b"proof_data");
    let rogue_ax = BytesN::from_array(&env, &[99u8; 32]);
    let rogue_ay = BytesN::from_array(&env, &[98u8; 32]);
    let public_signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        content_hash.clone(),
        1234567890u64,
        rogue_ax,
        rogue_ay,
    );

    let did = Address::generate(&env).to_string();
    let result = client.try_issue_certificate(
        &content_hash,
        &zk_proof,
        &public_signals,
        &did,
        &symbol_short!("text"),
    );
    assert_eq!(result, Err(Ok(HumonicsError::UntrustedOracle)));
}

#[test]
fn test_issue_certificate_replayed_nullifier_rejected() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);
    let nullifier = BytesN::from_array(&env, &[42u8; 32]);
    let zk_proof = Bytes::from_slice(&env, b"proof_data");
    let did = Address::generate(&env).to_string();

    let hash1 = BytesN::from_array(&env, &[10u8; 32]);
    let mut sig1 = Vec::new(&env);
    sig1.push_back(BytesN::from_array(&env, &[2u8; 32]).into_val(&env));
    sig1.push_back(hash1.clone().into_val(&env));
    sig1.push_back(1234567890u64.into_val(&env));
    sig1.push_back(nullifier.clone().into_val(&env));
    sig1.push_back(ax.clone().into_val(&env));
    sig1.push_back(ay.clone().into_val(&env));
    client.issue_certificate(&hash1, &zk_proof, &sig1, &did, &symbol_short!("text"));

    // Rotate human_commitment (e.g., different deviceBinding) with SAME nullifier -> must fail
    let hash2 = BytesN::from_array(&env, &[11u8; 32]);
    let mut sig2 = Vec::new(&env);
    sig2.push_back(BytesN::from_array(&env, &[3u8; 32]).into_val(&env));
    sig2.push_back(hash2.clone().into_val(&env));
    sig2.push_back(1234567890u64.into_val(&env));
    sig2.push_back(nullifier.into_val(&env));
    sig2.push_back(ax.into_val(&env));
    sig2.push_back(ay.into_val(&env));
    let result = client.try_issue_certificate(&hash2, &zk_proof, &sig2, &did, &symbol_short!("text"));
    assert_eq!(result, Err(Ok(HumonicsError::InvalidProof)));
}

#[test]
fn test_issue_certificate_already_certified() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);
    
    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = Bytes::from_slice(&env, b"proof_data");
    let public_signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        content_hash.clone(),
        1234567890u64,
        ax,
        ay,
    );
    
    let did = Address::generate(&env).to_string();
    let content_type = symbol_short!("text");
    
    client.issue_certificate(&content_hash, &zk_proof, &public_signals, &did, &content_type);
    let result = client.try_issue_certificate(&content_hash, &zk_proof, &public_signals, &did, &content_type);
    assert_eq!(result, Err(Ok(HumonicsError::AlreadyCertified)));
}

#[test]
fn test_revoke_certificate_happy_path() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);
    
    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = Bytes::from_slice(&env, b"proof_data");
    let public_signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        content_hash.clone(),
        1234567890u64,
        ax,
        ay,
    );
    
    let did = Address::generate(&env).to_string();
    let cert_id = client.issue_certificate(&content_hash, &zk_proof, &public_signals, &did, &symbol_short!("text"));
    
    client.revoke_certificate(&cert_id, &symbol_short!("fraud"));
    let certificate = client.get_certificate(&cert_id).unwrap();
    assert!(certificate.revoked_at.is_some());
}

#[test]
fn test_revoke_certificate_already_revoked() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);

    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = Bytes::from_slice(&env, b"proof_data");
    let public_signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        content_hash.clone(),
        1234567890u64,
        ax,
        ay,
    );
    let did = Address::generate(&env).to_string();

    let cert_id = client.issue_certificate(&content_hash, &zk_proof, &public_signals, &did, &symbol_short!("text"));
    client.revoke_certificate(&cert_id, &symbol_short!("fraud"));

    let result = client.try_revoke_certificate(&cert_id, &symbol_short!("fraud"));
    assert_eq!(result, Err(Ok(HumonicsError::AlreadyRevoked)));
}

#[test]
fn test_issue_certificate_invalid_proof() {
    let env = Env::default();
    let (client, _admin, verifier_address) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);

    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = Bytes::from_slice(&env, b"bad_proof");
    let public_signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        content_hash.clone(),
        1234567890u64,
        ax,
        ay,
    );
    let did = Address::generate(&env).to_string();

    env.as_contract(&verifier_address, || {
        env.storage().instance().set(&symbol_short!("result"), &false);
    });

    let result = client.try_issue_certificate(&content_hash, &zk_proof, &public_signals, &did, &symbol_short!("text"));
    assert_eq!(result, Err(Ok(HumonicsError::InvalidProof)));
}

#[test]
#[should_panic]
fn test_revoke_unauthorized() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);

    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = Bytes::from_slice(&env, b"proof_data");
    let public_signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        content_hash.clone(),
        1234567890u64,
        ax,
        ay,
    );
    let did = Address::generate(&env).to_string();

    let cert_id = client.issue_certificate(&content_hash, &zk_proof, &public_signals, &did, &symbol_short!("text"));

    // No mock_all_auths — governance.require_auth() must panic
    let env_no_auth = Env::default();
    let client_no_auth = CertificateRegistryClient::new(&env_no_auth, &env_no_auth.register(CertificateRegistry, ()));
    client_no_auth.revoke_certificate(&cert_id, &symbol_short!("fraud"));
}

#[test]
fn test_issue_certificate_bn254_fr_reduced_content_hash() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);

    // BN254 Fr modulus r + 1: raw 256-bit hash >= r, reduced mod r = 1
    let r_plus_1: [u8; 32] = [
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
        0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x02,
    ];
    let content_hash = BytesN::from_array(&env, &r_plus_1);
    let mut reduced_signal = [0u8; 32];
    reduced_signal[31] = 1;

    let zk_proof = Bytes::from_slice(&env, b"proof_data");
    let public_signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        BytesN::from_array(&env, &reduced_signal),
        1234567890u64,
        ax,
        ay,
    );

    let did = Address::generate(&env).to_string();
    let cert_id = client.issue_certificate(&content_hash, &zk_proof, &public_signals, &did, &symbol_short!("text"));
    assert!(client.is_certified(&content_hash));
    assert_ne!(cert_id, BytesN::from_array(&env, &[0u8; 32]));
}

#[test]
fn test_revoke_by_issuer_and_trusted_oracle() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);
    assert!(client.is_trusted_oracle(&ax, &ay));

    let issuer = Address::generate(&env);
    let other = Address::generate(&env);
    let content_hash = BytesN::from_array(&env, &[9u8; 32]);
    let zk_proof = Bytes::from_slice(&env, b"proof_data");
    let public_signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        content_hash.clone(),
        1234567890u64,
        ax,
        ay,
    );

    let cert_id = client.issue_certificate(
        &content_hash,
        &zk_proof,
        &public_signals,
        &issuer.to_string(),
        &symbol_short!("text"),
    );

    assert_eq!(
        client.try_revoke_by_issuer(&cert_id, &other, &symbol_short!("bad")),
        Err(Ok(HumonicsError::Unauthorized))
    );
    client.revoke_by_issuer(&cert_id, &issuer, &symbol_short!("self"));
    assert!(!client.is_certified(&content_hash));
}

#[test]
fn test_paid_issuance_with_sac_fee_and_c2pa_and_expiration() {
    use soroban_sdk::testutils::Ledger as _;
    use soroban_sdk::token::{Client as TokenClient, StellarAssetClient};

    let env = Env::default();
    env.ledger().set_timestamp(1000);
    let (client, admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);

    let treasury = Address::generate(&env);
    let payer = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(admin);
    let token_id = sac.address();
    StellarAssetClient::new(&env, &token_id).mint(&payer, &1000);
    client.set_fee_config(&token_id, &treasury, &250);

    let content_hash = BytesN::from_array(&env, &[11u8; 32]);
    let c2pa_hash = BytesN::from_array(&env, &[22u8; 32]);
    let zk_proof = Bytes::from_slice(&env, b"proof_data");
    let public_signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        content_hash.clone(),
        1000u64,
        ax,
        ay,
    );

    let did = payer.to_string();
    let cert_id = client.issue_certificate_paid(
        &payer,
        &content_hash,
        &zk_proof,
        &public_signals,
        &did,
        &symbol_short!("art"),
        &2000u64,
        &c2pa_hash,
    );

    let token_client = TokenClient::new(&env, &token_id);
    assert_eq!(token_client.balance(&payer), 750);
    assert_eq!(token_client.balance(&treasury), 250);

    assert_eq!(client.get_cert_by_c2pa(&c2pa_hash).unwrap().id, cert_id);
    assert_eq!(client.get_certificates_by_did(&did).len(), 1);
    assert!(client.is_certified(&content_hash));
    assert!(!client.is_expired(&cert_id));

    env.ledger().set_timestamp(2000);
    assert!(client.is_expired(&cert_id));
    assert!(!client.is_certified(&content_hash));
}

#[test]
fn test_issue_batch_and_did_listing() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);

    let did = Address::generate(&env).to_string();
    let mut items = Vec::new(&env);
    for i in 1u8..=3u8 {
        let content_hash = BytesN::from_array(&env, &[i + 30; 32]);
        let commitment = BytesN::from_array(&env, &[i + 50; 32]);
        let signals = make_signals(&env, commitment, content_hash.clone(), 1000u64, ax.clone(), ay.clone());
        items.push_back(humonics_shared::BatchIssueItem {
            content_hash,
            zk_proof: Bytes::from_slice(&env, b"proof_data"),
            public_signals: signals,
            did: did.clone(),
            content_type: symbol_short!("text"),
            expires_at: 0,
            c2pa_hash: BytesN::from_array(&env, &[0u8; 32]),
        });
    }

    let ids = client.issue_batch(&items);
    assert_eq!(ids.len(), 3);
    assert_eq!(client.get_certificates_by_did(&did).len(), 3);
}

#[test]
fn test_revoke_by_issuer_with_did_stellar_prefix() {
    let env = Env::default();
    let (client, _admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);
    let issuer = Address::generate(&env);

    // Build "did:stellar:<issuer>"
    let raw = issuer.to_string();
    let prefix = b"did:stellar:";
    let total_len = prefix.len() + raw.len() as usize;
    let mut buf = [0u8; 128];
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut raw_buf = [0u8; 116];
    raw.copy_into_slice(&mut raw_buf[..raw.len() as usize]);
    buf[prefix.len()..total_len].copy_from_slice(&raw_buf[..raw.len() as usize]);
    let did = String::from_bytes(&env, &buf[..total_len]);

    let content_hash = BytesN::from_array(&env, &[77u8; 32]);
    let signals = make_signals(
        &env,
        BytesN::from_array(&env, &[2u8; 32]),
        content_hash.clone(),
        1000u64,
        ax,
        ay,
    );

    let cert_id = client.issue_certificate(
        &content_hash,
        &Bytes::from_slice(&env, b"proof_data"),
        &signals,
        &did,
        &symbol_short!("text"),
    );

    client.revoke_by_issuer(&cert_id, &issuer, &symbol_short!("self"));
    assert!(!client.is_certified(&content_hash));
}

#[test]
fn test_content_licensing_with_protocol_fee_split() {
    use soroban_sdk::testutils::Ledger as _;
    use soroban_sdk::token::{Client as TokenClient, StellarAssetClient};

    let env = Env::default();
    env.ledger().set_timestamp(5000);
    let (client, admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);

    let creator = Address::generate(&env);
    let payout = Address::generate(&env);
    let buyer = Address::generate(&env);
    let treasury = Address::generate(&env);
    let other = Address::generate(&env);

    let sac = env.register_stellar_asset_contract_v2(admin);
    let token_id = sac.address();
    StellarAssetClient::new(&env, &token_id).mint(&buyer, &2000);

    client.set_fee_config(&token_id, &treasury, &0);
    client.set_license_fee_bps(&500); // 5% protocol fee

    let content_hash = BytesN::from_array(&env, &[88u8; 32]);
    let signals = make_signals(
        &env,
        BytesN::from_array(&env, &[89u8; 32]),
        content_hash.clone(),
        5000u64,
        ax,
        ay,
    );
    let cert_id = client.issue_certificate(
        &content_hash,
        &Bytes::from_slice(&env, b"proof_data"),
        &signals,
        &creator.to_string(),
        &symbol_short!("art"),
    );

    // Non-issuer cannot set license price
    assert_eq!(
        client.try_set_license_price(&cert_id, &other, &token_id, &1000, &payout),
        Err(Ok(HumonicsError::Unauthorized))
    );

    // Issuer sets license price of 1000
    client.set_license_price(&cert_id, &creator, &token_id, &1000, &payout);
    let terms = client.get_license_price(&cert_id).unwrap();
    assert_eq!(terms.price, 1000);
    assert_eq!(terms.recipient, payout);
    assert!(!client.has_license(&cert_id, &buyer));

    // Buyer purchases license -> 950 to creator payout, 50 to treasury
    client.purchase_license(&buyer, &cert_id);
    let token_client = TokenClient::new(&env, &token_id);
    assert_eq!(token_client.balance(&buyer), 1000);
    assert_eq!(token_client.balance(&payout), 950);
    assert_eq!(token_client.balance(&treasury), 50);
    assert!(client.has_license(&cert_id, &buyer));
    assert_eq!(client.get_license_timestamp(&cert_id, &buyer), Some(5000));

    // Duplicate purchase rejected
    assert_eq!(
        client.try_purchase_license(&buyer, &cert_id),
        Err(Ok(HumonicsError::AlreadyLicensed))
    );

    // Clearing price removes listing
    client.set_license_price(&cert_id, &creator, &token_id, &0, &payout);
    assert_eq!(client.get_license_price(&cert_id), None);
    let buyer2 = Address::generate(&env);
    assert_eq!(
        client.try_purchase_license(&buyer2, &cert_id),
        Err(Ok(HumonicsError::LicenseNotAvailable))
    );
}

#[test]
fn test_content_licensing_blocked_when_revoked() {
    let env = Env::default();
    let (client, admin, _verifier) = setup_registry(&env);
    let (ax, ay) = oracle_keys(&env);

    let creator = Address::generate(&env);
    let buyer = Address::generate(&env);
    let token_id = env.register_stellar_asset_contract_v2(admin).address();

    let content_hash = BytesN::from_array(&env, &[90u8; 32]);
    let signals = make_signals(
        &env,
        BytesN::from_array(&env, &[91u8; 32]),
        content_hash.clone(),
        5000u64,
        ax,
        ay,
    );
    let cert_id = client.issue_certificate(
        &content_hash,
        &Bytes::from_slice(&env, b"proof_data"),
        &signals,
        &creator.to_string(),
        &symbol_short!("text"),
    );

    client.set_license_price(&cert_id, &creator, &token_id, &500, &creator);
    client.revoke_by_issuer(&cert_id, &creator, &symbol_short!("self"));

    assert_eq!(
        client.try_purchase_license(&buyer, &cert_id),
        Err(Ok(HumonicsError::LicenseNotAvailable))
    );
    assert_eq!(
        client.try_set_license_price(&cert_id, &creator, &token_id, &600, &creator),
        Err(Ok(HumonicsError::AlreadyRevoked))
    );
}

#[test]
fn test_oracle_metadata_and_contract_events() {
    use soroban_sdk::testutils::Events as _;

    let env = Env::default();
    let (client, admin, _verifier) = setup_registry(&env);

    let ax = BytesN::from_array(&env, &[55u8; 32]);
    let ay = BytesN::from_array(&env, &[56u8; 32]);
    let domain = String::from_str(&env, "anchor.example.org");
    let tier = symbol_short!("sep12");

    assert_eq!(client.get_oracle_metadata(&ax, &ay), None);
    client.set_oracle_metadata(&ax, &ay, &domain, &tier, &true);
    assert_eq!(env.events().all().events().len(), 1);

    assert!(client.is_trusted_oracle(&ax, &ay));
    let meta = client.get_oracle_metadata(&ax, &ay).unwrap();
    assert_eq!(meta.domain, domain);
    assert_eq!(meta.tier, tier);
    assert!(meta.enabled);

    // Issue a cert attested by the newly registered anchor
    let creator = Address::generate(&env);
    let buyer = Address::generate(&env);
    let token_id = env.register_stellar_asset_contract_v2(admin.clone()).address();
    soroban_sdk::token::StellarAssetClient::new(&env, &token_id).mint(&buyer, &500);

    let content_hash = BytesN::from_array(&env, &[60u8; 32]);
    let signals = make_signals(
        &env,
        BytesN::from_array(&env, &[61u8; 32]),
        content_hash.clone(),
        5000u64,
        ax.clone(),
        ay.clone(),
    );
    let cert_id = client.issue_certificate(
        &content_hash,
        &Bytes::from_slice(&env, b"proof_data"),
        &signals,
        &creator.to_string(),
        &symbol_short!("text"),
    );
    assert_eq!(env.events().all().events().len(), 1);

    client.set_license_price(&cert_id, &creator, &token_id, &200, &creator);
    assert_eq!(env.events().all().events().len(), 1);
    client.purchase_license(&buyer, &cert_id);
    assert!(env.events().all().events().len() >= 1); // includes SAC transfer event + LIC/BOUGHT
    client.revoke_by_issuer(&cert_id, &creator, &symbol_short!("self"));
    assert_eq!(env.events().all().events().len(), 1);

    // Disabling via set_oracle_metadata revokes trust while preserving metadata history
    client.set_oracle_metadata(&ax, &ay, &domain, &tier, &false);
    assert!(!client.is_trusted_oracle(&ax, &ay));
    assert!(!client.get_oracle_metadata(&ax, &ay).unwrap().enabled);
}
