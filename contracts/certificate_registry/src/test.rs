#![cfg(test)]
use super::*;
use soroban_sdk::{BytesN, Symbol, Vec, Val, Address, Env, IntoVal, Bytes, String};
use soroban_sdk::testutils::{Address as _};
use humonics_shared::{Certificate, RegistryConfig, HumonicsError};

// Mock Verifier
#[soroban_sdk::contract]
pub struct MockVerifier;

#[soroban_sdk::contractimpl]
impl MockVerifier {
    pub fn verify(env: Env, _proof: Bytes, _public_signals: Vec<Val>) -> bool {
        env.storage().instance().get(&symbol_short!("result")).unwrap_or(false)
    }
}

#[test]
fn test_initialize() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let verifier = Address::generate(&env);
    
    let client = CertificateRegistryClient::new(&env, &env.register_contract(None, CertificateRegistry));
    
    client.initialize(&admin, &verifier);
}

#[test]
fn test_issue_certificate_happy_path() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let verifier_address = env.register_contract(None, MockVerifier);
    
    let client = CertificateRegistryClient::new(&env, &env.register_contract(None, CertificateRegistry));
    client.initialize(&admin, &verifier_address);
    
    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = soroban_sdk::Bytes::from_slice(&env, b"proof_data");
    let mut public_signals = Vec::new(&env);
    public_signals.push_back(BytesN::from_array(&env, &[2u8; 32]).into_val(&env)); // human_commitment
    public_signals.push_back(content_hash.clone().into_val(&env)); // content_hash
    public_signals.push_back(1234567890u64.into_val(&env)); // timestamp
    
    let did = Address::generate(&env).to_string();
    let content_type = symbol_short!("text");
    
    // Setup mock verifier
    env.as_contract(&verifier_address, || {
        env.storage().instance().set(&symbol_short!("result"), &true);
    });
    
    env.mock_all_auths();
    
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
fn test_issue_certificate_already_certified() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let verifier_address = env.register_contract(None, MockVerifier);
    
    let client = CertificateRegistryClient::new(&env, &env.register_contract(None, CertificateRegistry));
    client.initialize(&admin, &verifier_address);
    
    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = soroban_sdk::Bytes::from_slice(&env, b"proof_data");
    let mut public_signals = Vec::new(&env);
    public_signals.push_back(BytesN::from_array(&env, &[2u8; 32]).into_val(&env));
    public_signals.push_back(content_hash.clone().into_val(&env));
    public_signals.push_back(1234567890u64.into_val(&env));
    
    let did = Address::generate(&env).to_string();
    let content_type = symbol_short!("text");
    
    env.as_contract(&verifier_address, || {
        env.storage().instance().set(&symbol_short!("result"), &true);
    });
    
    env.mock_all_auths();
    
    client.issue_certificate(
        &content_hash,
        &zk_proof,
        &public_signals,
        &did,
        &content_type,
    );
    
    let result = client.try_issue_certificate(
        &content_hash,
        &zk_proof,
        &public_signals,
        &did,
        &content_type,
    );
    
    assert_eq!(result, Err(Ok(HumonicsError::AlreadyCertified)));
}

#[test]
fn test_revoke_certificate_happy_path() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let verifier_address = env.register_contract(None, MockVerifier);
    
    let contract_id = env.register_contract(None, CertificateRegistry);
    let client = CertificateRegistryClient::new(&env, &contract_id);
    client.initialize(&admin, &verifier_address);
    
    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = soroban_sdk::Bytes::from_slice(&env, b"proof_data");
    let mut public_signals = Vec::new(&env);
    public_signals.push_back(BytesN::from_array(&env, &[2u8; 32]).into_val(&env));
    public_signals.push_back(content_hash.clone().into_val(&env));
    public_signals.push_back(1234567890u64.into_val(&env));
    
    let did_address = Address::generate(&env);
    let did = did_address.to_string();
    let content_type = symbol_short!("text");
    
    env.as_contract(&verifier_address, || {
        env.storage().instance().set(&symbol_short!("result"), &true);
    });
    
    env.mock_all_auths();
    
    let cert_id = client.issue_certificate(
        &content_hash,
        &zk_proof,
        &public_signals,
        &did,
        &content_type,
    );
    
    // Revoke as admin (governance)
    client.revoke_certificate(&cert_id, &symbol_short!("fraud"));
    
    let certificate = client.get_certificate(&cert_id).unwrap();
    assert!(certificate.revoked_at.is_some());
}

#[test]
fn test_revoke_certificate_already_revoked() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let verifier_address = env.register_contract(None, MockVerifier);
    let client = CertificateRegistryClient::new(&env, &env.register_contract(None, CertificateRegistry));
    client.initialize(&admin, &verifier_address);

    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = soroban_sdk::Bytes::from_slice(&env, b"proof_data");
    let mut public_signals = Vec::new(&env);
    public_signals.push_back(BytesN::from_array(&env, &[2u8; 32]).into_val(&env));
    public_signals.push_back(content_hash.clone().into_val(&env));
    public_signals.push_back(1234567890u64.into_val(&env));
    let did = Address::generate(&env).to_string();

    env.as_contract(&verifier_address, || {
        env.storage().instance().set(&symbol_short!("result"), &true);
    });
    env.mock_all_auths();

    let cert_id = client.issue_certificate(
        &content_hash, &zk_proof, &public_signals, &did, &symbol_short!("text"),
    );

    client.revoke_certificate(&cert_id, &symbol_short!("fraud"));

    // Second revoke must fail
    let result = client.try_revoke_certificate(&cert_id, &symbol_short!("fraud"));
    assert_eq!(result, Err(Ok(HumonicsError::AlreadyRevoked)));
}

#[test]
fn test_issue_certificate_invalid_proof() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let verifier_address = env.register_contract(None, MockVerifier);
    let client = CertificateRegistryClient::new(&env, &env.register_contract(None, CertificateRegistry));
    client.initialize(&admin, &verifier_address);

    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = soroban_sdk::Bytes::from_slice(&env, b"bad_proof");
    let mut public_signals = Vec::new(&env);
    public_signals.push_back(BytesN::from_array(&env, &[2u8; 32]).into_val(&env));
    public_signals.push_back(content_hash.clone().into_val(&env));
    public_signals.push_back(1234567890u64.into_val(&env));
    let did = Address::generate(&env).to_string();

    // Mock verifier returns false
    env.as_contract(&verifier_address, || {
        env.storage().instance().set(&symbol_short!("result"), &false);
    });
    env.mock_all_auths();

    let result = client.try_issue_certificate(
        &content_hash, &zk_proof, &public_signals, &did, &symbol_short!("text"),
    );
    assert_eq!(result, Err(Ok(HumonicsError::InvalidProof)));
}

#[test]
#[should_panic]
fn test_revoke_unauthorized() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let verifier_address = env.register_contract(None, MockVerifier);
    let client = CertificateRegistryClient::new(&env, &env.register_contract(None, CertificateRegistry));
    client.initialize(&admin, &verifier_address);

    let content_hash = BytesN::from_array(&env, &[1u8; 32]);
    let zk_proof = soroban_sdk::Bytes::from_slice(&env, b"proof_data");
    let mut public_signals = Vec::new(&env);
    public_signals.push_back(BytesN::from_array(&env, &[2u8; 32]).into_val(&env));
    public_signals.push_back(content_hash.clone().into_val(&env));
    public_signals.push_back(1234567890u64.into_val(&env));
    let did = Address::generate(&env).to_string();

    env.as_contract(&verifier_address, || {
        env.storage().instance().set(&symbol_short!("result"), &true);
    });
    env.mock_all_auths();

    let cert_id = client.issue_certificate(
        &content_hash, &zk_proof, &public_signals, &did, &symbol_short!("text"),
    );

    // No mock_all_auths — governance.require_auth() must panic
    let env_no_auth = Env::default();
    let client_no_auth = CertificateRegistryClient::new(&env_no_auth, &env_no_auth.register_contract(None, CertificateRegistry));
    client_no_auth.revoke_certificate(&cert_id, &symbol_short!("fraud"));
}

#[test]
fn test_issue_certificate_bn254_fr_reduced_content_hash() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let verifier_address = env.register(MockVerifier, ());
    let client = CertificateRegistryClient::new(&env, &env.register(CertificateRegistry, ()));
    client.initialize(&admin, &verifier_address);

    // BN254 Fr modulus r + 1: raw 256-bit hash >= r, reduced mod r = 1
    let mut r_plus_1: [u8; 32] = [
        0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
        0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x02,
    ];
    let content_hash = BytesN::from_array(&env, &r_plus_1);
    let mut reduced_signal = [0u8; 32];
    reduced_signal[31] = 1;

    let zk_proof = soroban_sdk::Bytes::from_slice(&env, b"proof_data");
    let mut public_signals = Vec::new(&env);
    public_signals.push_back(BytesN::from_array(&env, &[2u8; 32]).into_val(&env));
    public_signals.push_back(BytesN::from_array(&env, &reduced_signal).into_val(&env));
    public_signals.push_back(1234567890u64.into_val(&env));

    let did = Address::generate(&env).to_string();
    env.as_contract(&verifier_address, || {
        env.storage().instance().set(&symbol_short!("result"), &true);
    });
    env.mock_all_auths();

    let cert_id = client.issue_certificate(
        &content_hash,
        &zk_proof,
        &public_signals,
        &did,
        &symbol_short!("text"),
    );
    assert!(client.is_certified(&content_hash));
    assert_ne!(cert_id, BytesN::from_array(&env, &[0u8; 32]));
    let _ = &mut r_plus_1;
}

#[test]
fn test_revoke_by_issuer_and_trusted_oracle() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let verifier_address = env.register(MockVerifier, ());
    let client = CertificateRegistryClient::new(&env, &env.register(CertificateRegistry, ()));
    client.initialize(&admin, &verifier_address);

    env.mock_all_auths();

    let ax = BytesN::from_array(&env, &[7u8; 32]);
    let ay = BytesN::from_array(&env, &[8u8; 32]);
    assert!(!client.is_trusted_oracle(&ax, &ay));
    client.set_trusted_oracle(&ax, &ay, &true);
    assert!(client.is_trusted_oracle(&ax, &ay));

    let issuer = Address::generate(&env);
    let other = Address::generate(&env);
    let content_hash = BytesN::from_array(&env, &[9u8; 32]);
    let zk_proof = soroban_sdk::Bytes::from_slice(&env, b"proof_data");
    let mut public_signals = Vec::new(&env);
    public_signals.push_back(BytesN::from_array(&env, &[2u8; 32]).into_val(&env));
    public_signals.push_back(content_hash.clone().into_val(&env));
    public_signals.push_back(1234567890u64.into_val(&env));

    env.as_contract(&verifier_address, || {
        env.storage().instance().set(&symbol_short!("result"), &true);
    });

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
