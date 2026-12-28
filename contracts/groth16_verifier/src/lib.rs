#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype,
    crypto::bn254::{
        Bn254Fp, Bn254Fr, Bn254G1Affine, Bn254G2Affine, BN254_FP_SERIALIZED_SIZE,
        BN254_G1_SERIALIZED_SIZE, BN254_G2_SERIALIZED_SIZE,
    },
    symbol_short, Address, Bytes, BytesN, Env, Symbol, TryFromVal, Val, Vec, U256,
};

const VK_KEY: Symbol = symbol_short!("VK");
const ADMIN_KEY: Symbol = symbol_short!("ADMIN");
const INSTANCE_LIFETIME_THRESHOLD: u32 = 17_280;
const INSTANCE_BUMP_AMOUNT: u32 = 518_400;

/// Standard 256-byte Groth16 proof size:
/// pi_a (64 bytes) || pi_b (128 bytes) || pi_c (64 bytes).
pub const GROTH16_PROOF_SIZE: usize =
    BN254_G1_SERIALIZED_SIZE + BN254_G2_SERIALIZED_SIZE + BN254_G1_SERIALIZED_SIZE;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum VerifierError {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    InvalidVerificationKey = 3,
    InvalidProofLength = 4,
    InvalidPublicInputsLength = 5,
    InvalidPublicSignalType = 6,
}

/// Groth16 verification key for BN254 (alt_bn128) in uncompressed Ethereum/snarkjs format.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationKey {
    pub alpha_g1: BytesN<64>,
    pub beta_g2: BytesN<128>,
    pub gamma_g2: BytesN<128>,
    pub delta_g2: BytesN<128>,
    pub ic: Vec<BytesN<64>>,
}

/// Groth16 proof for BN254 (alt_bn128) in uncompressed Ethereum/snarkjs format.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Groth16Proof {
    pub pi_a: BytesN<64>,
    pub pi_b: BytesN<128>,
    pub pi_c: BytesN<64>,
}

#[contract]
pub struct Groth16Verifier;

#[contractimpl]
impl Groth16Verifier {
    /// Initializes the verifier with an admin address and a Groth16 verification key.
    /// `vk.ic` must have length `num_public_inputs + 1` (at least 1).
    pub fn initialize(
        env: Env,
        admin: Address,
        vk: VerificationKey,
    ) -> Result<(), VerifierError> {
        if env.storage().instance().has(&VK_KEY) {
            return Err(VerifierError::AlreadyInitialized);
        }
        if vk.ic.is_empty() {
            return Err(VerifierError::InvalidVerificationKey);
        }
        env.storage().instance().set(&ADMIN_KEY, &admin);
        env.storage().instance().set(&VK_KEY, &vk);
        env.storage().instance().extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    /// Updates the verification key (admin only, e.g. after a circuit upgrade).
    pub fn update_vk(env: Env, vk: VerificationKey) -> Result<(), VerifierError> {
        let admin: Address = env
            .storage()
            .instance()
            .get(&ADMIN_KEY)
            .ok_or(VerifierError::NotInitialized)?;
        admin.require_auth();

        if vk.ic.is_empty() {
            return Err(VerifierError::InvalidVerificationKey);
        }
        env.storage().instance().set(&VK_KEY, &vk);
        env.storage().instance().extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        Ok(())
    }

    /// Returns the stored verification key.
    pub fn get_vk(env: Env) -> Result<VerificationKey, VerifierError> {
        env.storage()
            .instance()
            .get(&VK_KEY)
            .ok_or(VerifierError::NotInitialized)
    }

    /// Reusable public-good Groth16 verification entrypoint using native Soroban BN254 host functions.
    ///
    /// Checks the Groth16 pairing equation:
    ///   e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
    /// where `vk_x = IC[0] + sum(public_inputs[i] * IC[i + 1])`.
    pub fn verify_groth16(
        env: Env,
        proof: Groth16Proof,
        public_inputs: Vec<U256>,
    ) -> Result<bool, VerifierError> {
        env.storage().instance().extend_ttl(INSTANCE_LIFETIME_THRESHOLD, INSTANCE_BUMP_AMOUNT);
        let vk: VerificationKey = env
            .storage()
            .instance()
            .get(&VK_KEY)
            .ok_or(VerifierError::NotInitialized)?;

        let expected_inputs = vk.ic.len().saturating_sub(1);
        if public_inputs.len() != expected_inputs {
            return Err(VerifierError::InvalidPublicInputsLength);
        }

        let mut scalars: Vec<Bn254Fr> = Vec::new(&env);
        for input in public_inputs.iter() {
            scalars.push_back(Bn254Fr::from_u256(input));
        }

        Ok(Self::verify_internal(&env, &vk, &proof, &scalars))
    }

    /// CertificateRegistry-compatible `verify(proof: Bytes, public_signals: Vec<Val>) -> bool` entrypoint.
    ///
    /// Expects `proof` to be 256 bytes: `pi_a (64) || pi_b (128) || pi_c (64)`.
    /// Each element in `public_signals` may be a `U256`, `BytesN<32>`, `u64`, or `u32`.
    pub fn verify(env: Env, proof: Bytes, public_signals: Vec<Val>) -> bool {
        let Some(vk) = env.storage().instance().get::<_, VerificationKey>(&VK_KEY) else {
            return false;
        };

        if proof.len() as usize != GROTH16_PROOF_SIZE {
            return false;
        }

        let expected_inputs = vk.ic.len().saturating_sub(1);
        if public_signals.len() != expected_inputs {
            return false;
        }

        let mut buf = [0u8; GROTH16_PROOF_SIZE];
        proof.copy_into_slice(&mut buf);

        let pi_a = BytesN::<64>::from_array(&env, &buf[0..64].try_into().unwrap());
        let pi_b = BytesN::<128>::from_array(&env, &buf[64..192].try_into().unwrap());
        let pi_c = BytesN::<64>::from_array(&env, &buf[192..256].try_into().unwrap());
        let parsed_proof = Groth16Proof { pi_a, pi_b, pi_c };

        let mut scalars: Vec<Bn254Fr> = Vec::new(&env);
        for sig in public_signals.iter() {
            let Some(scalar) = val_to_fr(&env, sig) else {
                return false;
            };
            scalars.push_back(scalar);
        }

        Self::verify_internal(&env, &vk, &parsed_proof, &scalars)
    }

    fn verify_internal(
        env: &Env,
        vk: &VerificationKey,
        proof: &Groth16Proof,
        scalars: &Vec<Bn254Fr>,
    ) -> bool {
        let bn254 = env.crypto().bn254();

        // Compute vk_x = IC[0] + sum(scalars[i] * IC[i + 1])
        let mut vk_x = Bn254G1Affine::from_bytes(vk.ic.get(0).unwrap());
        if !scalars.is_empty() {
            let mut bases: Vec<Bn254G1Affine> = Vec::new(env);
            for i in 1..vk.ic.len() {
                bases.push_back(Bn254G1Affine::from_bytes(vk.ic.get(i).unwrap()));
            }
            let linear_comb = bn254.g1_msm(bases, scalars.clone());
            vk_x = bn254.g1_add(&vk_x, &linear_comb);
        }

        let neg_a = negate_g1(env, &proof.pi_a);
        let p_a = neg_a;
        let p_alpha = Bn254G1Affine::from_bytes(vk.alpha_g1.clone());
        let p_c = Bn254G1Affine::from_bytes(proof.pi_c.clone());

        let q_b = Bn254G2Affine::from_bytes(proof.pi_b.clone());
        let q_beta = Bn254G2Affine::from_bytes(vk.beta_g2.clone());
        let q_gamma = Bn254G2Affine::from_bytes(vk.gamma_g2.clone());
        let q_delta = Bn254G2Affine::from_bytes(vk.delta_g2.clone());

        let mut vp1: Vec<Bn254G1Affine> = Vec::new(env);
        vp1.push_back(p_a);
        vp1.push_back(p_alpha);
        vp1.push_back(vk_x);
        vp1.push_back(p_c);

        let mut vp2: Vec<Bn254G2Affine> = Vec::new(env);
        vp2.push_back(q_b);
        vp2.push_back(q_beta);
        vp2.push_back(q_gamma);
        vp2.push_back(q_delta);

        bn254.pairing_check(vp1, vp2)
    }
}

/// Negates an uncompressed BN254 G1 affine point `(x, y)` -> `(x, -y mod p)`.
fn negate_g1(env: &Env, point: &BytesN<64>) -> Bn254G1Affine {
    let raw = point.to_array();
    if raw == [0u8; 64] {
        return Bn254G1Affine::from_bytes(point.clone());
    }
    let y_bytes: [u8; BN254_FP_SERIALIZED_SIZE] =
        raw[BN254_FP_SERIALIZED_SIZE..BN254_G1_SERIALIZED_SIZE]
            .try_into()
            .unwrap();
    let neg_y = -Bn254Fp::from_bytes(BytesN::from_array(env, &y_bytes));
    let mut out = [0u8; BN254_G1_SERIALIZED_SIZE];
    out[..BN254_FP_SERIALIZED_SIZE].copy_from_slice(&raw[..BN254_FP_SERIALIZED_SIZE]);
    out[BN254_FP_SERIALIZED_SIZE..].copy_from_slice(&neg_y.to_bytes().to_array());
    Bn254G1Affine::from_bytes(BytesN::from_array(env, &out))
}

/// Converts a Soroban `Val` (`U256`, `BytesN<32>`, `u64`, or `u32`) into a `Bn254Fr` scalar.
fn val_to_fr(env: &Env, val: Val) -> Option<Bn254Fr> {
    if let Ok(u) = U256::try_from_val(env, &val) {
        return Some(Bn254Fr::from_u256(u));
    }
    if let Ok(b) = BytesN::<32>::try_from_val(env, &val) {
        return Some(Bn254Fr::from_bytes(b));
    }
    if let Ok(n) = u64::try_from_val(env, &val) {
        return Some(Bn254Fr::from_u256(U256::from_u128(env, n as u128)));
    }
    if let Ok(n) = u32::try_from_val(env, &val) {
        return Some(Bn254Fr::from_u256(U256::from_u32(env, n)));
    }
    None
}

#[cfg(test)]
mod test {
    extern crate std;
    use super::*;
    use ark_bn254::{Fr as ArkFr, G1Affine, G2Affine};
    use ark_ec::{AffineRepr, CurveGroup};
    use ark_ff::{BigInteger, PrimeField};
    use soroban_sdk::{testutils::Address as _, IntoVal};

    fn g1_to_bytes(env: &Env, p: &G1Affine) -> BytesN<64> {
        let mut out = [0u8; 64];
        if !p.is_zero() {
            let x = p.x.into_bigint().to_bytes_be();
            let y = p.y.into_bigint().to_bytes_be();
            out[32 - x.len()..32].copy_from_slice(&x);
            out[64 - y.len()..64].copy_from_slice(&y);
        }
        BytesN::from_array(env, &out)
    }

    fn g2_to_bytes(env: &Env, p: &G2Affine) -> BytesN<128> {
        let mut out = [0u8; 128];
        if !p.is_zero() {
            // Ethereum/Soroban Fp2 encoding: be_bytes(c1) || be_bytes(c0)
            let x_c1 = p.x.c1.into_bigint().to_bytes_be();
            let x_c0 = p.x.c0.into_bigint().to_bytes_be();
            let y_c1 = p.y.c1.into_bigint().to_bytes_be();
            let y_c0 = p.y.c0.into_bigint().to_bytes_be();
            out[32 - x_c1.len()..32].copy_from_slice(&x_c1);
            out[64 - x_c0.len()..64].copy_from_slice(&x_c0);
            out[96 - y_c1.len()..96].copy_from_slice(&y_c1);
            out[128 - y_c0.len()..128].copy_from_slice(&y_c0);
        }
        BytesN::from_array(env, &out)
    }

    #[test]
    fn test_groth16_pairing_valid_and_invalid() {
        let env = Env::default();
        let admin = Address::generate(&env);
        let contract_id = env.register(Groth16Verifier, ());
        let client = Groth16VerifierClient::new(&env, &contract_id);

        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();

        // Construct a mathematically valid Groth16 equation:
        // Choose alpha=2, beta=3, gamma=5, delta=7, r_a=11, r_b=13, x0=17, x1=19, s0=42
        // vk_x = (x0 + s0 * x1) * G1
        // We need A*B = alpha*beta + vk_x*gamma + C*delta
        // => r_a*r_b = 2*3 + (17 + 42*19)*5 + c_scalar*7
        // Pick scalars so C is exact: let's set C = 1*G1, vk_x_scalar = 17 + 42*19 = 815
        // alpha*beta + vk_x*gamma + C*delta = 6 + 815*5 + 7 = 4088
        // Pick A = 8 * G1, B = 511 * G2 -> 8 * 511 = 4088!
        let alpha = (g1 * ArkFr::from(2u64)).into_affine();
        let beta = (g2 * ArkFr::from(3u64)).into_affine();
        let gamma = (g2 * ArkFr::from(5u64)).into_affine();
        let delta = (g2 * ArkFr::from(7u64)).into_affine();
        let ic0 = (g1 * ArkFr::from(17u64)).into_affine();
        let ic1 = (g1 * ArkFr::from(19u64)).into_affine();

        let mut ic = Vec::new(&env);
        ic.push_back(g1_to_bytes(&env, &ic0));
        ic.push_back(g1_to_bytes(&env, &ic1));

        let vk = VerificationKey {
            alpha_g1: g1_to_bytes(&env, &alpha),
            beta_g2: g2_to_bytes(&env, &beta),
            gamma_g2: g2_to_bytes(&env, &gamma),
            delta_g2: g2_to_bytes(&env, &delta),
            ic,
        };
        client.initialize(&admin, &vk);

        let pi_a = (g1 * ArkFr::from(8u64)).into_affine();
        let pi_b = (g2 * ArkFr::from(511u64)).into_affine();
        let pi_c = (g1 * ArkFr::from(1u64)).into_affine();

        let proof = Groth16Proof {
            pi_a: g1_to_bytes(&env, &pi_a),
            pi_b: g2_to_bytes(&env, &pi_b),
            pi_c: g1_to_bytes(&env, &pi_c),
        };

        let mut inputs = Vec::new(&env);
        inputs.push_back(U256::from_u32(&env, 42));

        assert!(client.verify_groth16(&proof, &inputs));

        // Tamper with public input -> pairing check must fail
        let mut bad_inputs = Vec::new(&env);
        bad_inputs.push_back(U256::from_u32(&env, 43));
        assert!(!client.verify_groth16(&proof, &bad_inputs));

        // Also test the CertificateRegistry-compatible `verify(Bytes, Vec<Val>)`
        let mut proof_bytes = [0u8; GROTH16_PROOF_SIZE];
        proof_bytes[0..64].copy_from_slice(&proof.pi_a.to_array());
        proof_bytes[64..192].copy_from_slice(&proof.pi_b.to_array());
        proof_bytes[192..256].copy_from_slice(&proof.pi_c.to_array());
        let bytes = Bytes::from_slice(&env, &proof_bytes);

        let mut signals: Vec<Val> = Vec::new(&env);
        signals.push_back(42u64.into_val(&env));
        assert!(client.verify(&bytes, &signals));

        let mut bad_signals: Vec<Val> = Vec::new(&env);
        bad_signals.push_back(43u64.into_val(&env));
        assert!(!client.verify(&bytes, &bad_signals));
    }

    fn hex_nibble(b: u8) -> u8 {
        match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => panic!("invalid hex byte"),
        }
    }

    fn decode_hex<const N: usize>(s: &str) -> [u8; N] {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len(), N * 2, "unexpected hex length");
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = (hex_nibble(bytes[2 * i]) << 4) | hex_nibble(bytes[2 * i + 1]);
        }
        out
    }

    fn json_str<'a>(json: &'a str, key: &str) -> &'a str {
        let marker = std::format!("\"{}\": \"", key);
        let start = json.find(&marker).expect("key not found") + marker.len();
        let end = json[start..].find('"').expect("closing quote not found") + start;
        &json[start..end]
    }

    fn json_str_array<'a>(json: &'a str, key: &str) -> std::vec::Vec<&'a str> {
        let marker = std::format!("\"{}\": [", key);
        let start = json.find(&marker).expect("array key not found") + marker.len();
        let end = json[start..].find(']').expect("closing bracket not found") + start;
        json[start..end]
            .split('"')
            .enumerate()
            .filter(|(i, _)| i % 2 == 1)
            .map(|(_, s)| s)
            .collect()
    }

    #[test]
    fn test_real_snarkjs_human_auth_proof_e2e() {
        let json = include_str!("fixtures/human_auth_proof.json");
        let env = Env::default();
        let admin = Address::generate(&env);
        let contract_id = env.register(Groth16Verifier, ());
        let client = Groth16VerifierClient::new(&env, &contract_id);

        let ic_strs = json_str_array(json, "ic");
        assert_eq!(ic_strs.len(), 7, "human_auth VK must have 6 public signals + 1");
        let mut ic = Vec::new(&env);
        for item in ic_strs {
            ic.push_back(BytesN::<64>::from_array(&env, &decode_hex::<64>(item)));
        }

        let vk = VerificationKey {
            alpha_g1: BytesN::<64>::from_array(&env, &decode_hex::<64>(json_str(json, "alpha_g1"))),
            beta_g2: BytesN::<128>::from_array(&env, &decode_hex::<128>(json_str(json, "beta_g2"))),
            gamma_g2: BytesN::<128>::from_array(&env, &decode_hex::<128>(json_str(json, "gamma_g2"))),
            delta_g2: BytesN::<128>::from_array(&env, &decode_hex::<128>(json_str(json, "delta_g2"))),
            ic,
        };
        client.initialize(&admin, &vk);

        let proof_bytes = decode_hex::<256>(json_str(json, "proof_bytes"));
        let proof = Bytes::from_slice(&env, &proof_bytes);

        let sig_strs = json_str_array(json, "public_signals");
        assert_eq!(sig_strs.len(), 6);
        let mut signals: Vec<Val> = Vec::new(&env);
        for s in &sig_strs {
            signals.push_back(BytesN::<32>::from_array(&env, &decode_hex::<32>(s)).into_val(&env));
        }

        // Real snarkjs Groth16 proof must verify on Soroban's native BN254 host functions
        assert!(client.verify(&proof, &signals));

        // Tampering with nullifier (index 3) must fail
        let mut bad_nullifier_arr = decode_hex::<32>(sig_strs[3]);
        bad_nullifier_arr[31] ^= 1;
        let mut bad_signals = signals.clone();
        bad_signals.set(3, BytesN::<32>::from_array(&env, &bad_nullifier_arr).into_val(&env));
        assert!(!client.verify(&proof, &bad_signals));

        // Tampering with oracleAx (index 4) must fail
        let mut bad_oracle_arr = decode_hex::<32>(sig_strs[4]);
        bad_oracle_arr[31] ^= 1;
        let mut bad_oracle_signals = signals;
        bad_oracle_signals.set(4, BytesN::<32>::from_array(&env, &bad_oracle_arr).into_val(&env));
        assert!(!client.verify(&proof, &bad_oracle_signals));
    }
}
