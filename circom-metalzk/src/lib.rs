//! Drop-in Apple Silicon Metal GPU Circom Groth16 adapter for `ethereum/csp-benchmarks`
//! (`ethproofs.org/csp-benchmarks`).
//!
//! Reuses the exact stock `circom/` circuit witness generators (`witnesscalc`) and official
//! `zkeys-v3` BN254 Groth16 proving keys, accelerating QAP NTTs and all 5 G1/G2 MSMs on
//! Apple Silicon Metal via `MetalCircomZkeyProver`, and verifying every proof with unmodified
//! `ark_groth16::Groth16::<Bn254>::verify_proof`.

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;

use ark_bn254::{Bn254, Fr as BnFr};
use ark_groth16::Proof;
use ark_serialize::CanonicalSerialize;
use ark_std::rand::{SeedableRng, rngs::StdRng};
use metalzk_adapters::circom_zkey_prover::{MetalCircomZkeyProver, parse_wtns_bytes};
use utils::harness::{AuditStatus, BenchProperties};
use utils::{generate_keccak_input, generate_poseidon_input_strings, generate_sha256_input};

witnesscalc_adapter::witness!(poseidon_2);
witnesscalc_adapter::witness!(poseidon_4);
witnesscalc_adapter::witness!(poseidon_8);
witnesscalc_adapter::witness!(poseidon_12);
witnesscalc_adapter::witness!(poseidon_16);

witnesscalc_adapter::witness!(sha256_128);
witnesscalc_adapter::witness!(sha256_256);
witnesscalc_adapter::witness!(sha256_512);
witnesscalc_adapter::witness!(sha256_1024);
witnesscalc_adapter::witness!(sha256_2048);

witnesscalc_adapter::witness!(keccak_128);
witnesscalc_adapter::witness!(keccak_256);
witnesscalc_adapter::witness!(keccak_512);
witnesscalc_adapter::witness!(keccak_1024);
witnesscalc_adapter::witness!(keccak_2048);

pub type WitGenFn = fn(&str) -> anyhow::Result<Vec<u8>>;

pub const FEATURE: &str = "metalzk";

pub const CIRCOM_METALZK_BENCH_PROPERTIES: BenchProperties = BenchProperties {
    proving_system: Cow::Borrowed("Groth16 (MetalZK GPU)"),
    field_curve: Cow::Borrowed("Bn254"),
    iop: Cow::Borrowed("Groth16"),
    pcs: None,
    arithm: Cow::Borrowed("R1CS"),
    is_zk: true,
    is_zkvm: false,
    security_bits: 100, // Standard BN254 Groth16 exTNFS estimate (matches stock circom/)
    is_pq: false,
    is_maintained: true,
    is_audited: AuditStatus::NotAudited,
    isa: None,
};

pub struct PreparedCircomMetal {
    pub witness_fn: WitGenFn,
    pub input_json: String,
    pub zkey_path: String,
    pub prover: RefCell<MetalCircomZkeyProver>,
}

fn resolve_zkey_path(rel_under_circom: &str) -> String {
    let candidates = [
        format!("circom/{rel_under_circom}"),
        format!("../circom/{rel_under_circom}"),
        format!(
            "{}/../circom/{rel_under_circom}",
            env!("CARGO_MANIFEST_DIR")
        ),
    ];
    for c in &candidates {
        if Path::new(c).is_file() {
            return c.clone();
        }
    }
    candidates[1].clone()
}

pub fn prepare_sha256(input_size: usize) -> PreparedCircomMetal {
    let witness_fn: WitGenFn = match input_size {
        128 => sha256_128_witness,
        256 => sha256_256_witness,
        512 => sha256_512_witness,
        1024 => sha256_1024_witness,
        2048 => sha256_2048_witness,
        _ => panic!("Unsupported sha256 input size: {input_size}"),
    };
    let (input, digest) = generate_sha256_input(input_size);
    let inputs = HashMap::from([
        (
            "in".to_string(),
            input.into_iter().map(|n| n.to_string()).collect::<Vec<_>>(),
        ),
        (
            "hash".to_string(),
            digest
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>(),
        ),
    ]);
    let input_json = serde_json::to_string(&inputs).unwrap();
    let zkey_path = resolve_zkey_path(&format!(
        "circuits/sha256/sha256_{input_size}/sha256_{input_size}_0001.zkey"
    ));
    let prover = MetalCircomZkeyProver::from_zkey_file(&zkey_path).expect("load sha256 zkey");
    PreparedCircomMetal {
        witness_fn,
        input_json,
        zkey_path,
        prover: RefCell::new(prover),
    }
}

pub fn prepare_keccak(input_size: usize) -> PreparedCircomMetal {
    let witness_fn: WitGenFn = match input_size {
        128 => keccak_128_witness,
        256 => keccak_256_witness,
        512 => keccak_512_witness,
        1024 => keccak_1024_witness,
        2048 => keccak_2048_witness,
        _ => panic!("Unsupported keccak input size: {input_size}"),
    };
    let (input, digest) = generate_keccak_input(input_size);
    let inputs = HashMap::from([
        (
            "in".to_string(),
            input.into_iter().map(|n| n.to_string()).collect::<Vec<_>>(),
        ),
        (
            "hash".to_string(),
            digest
                .into_iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>(),
        ),
    ]);
    let input_json = serde_json::to_string(&inputs).unwrap();
    let zkey_path = resolve_zkey_path(&format!(
        "circuits/keccak/keccak_{input_size}/keccak_{input_size}_0001.zkey"
    ));
    let prover = MetalCircomZkeyProver::from_zkey_file(&zkey_path).expect("load keccak zkey");
    PreparedCircomMetal {
        witness_fn,
        input_json,
        zkey_path,
        prover: RefCell::new(prover),
    }
}

pub fn prepare_poseidon(input_size: usize) -> PreparedCircomMetal {
    let witness_fn: WitGenFn = match input_size {
        2 => poseidon_2_witness,
        4 => poseidon_4_witness,
        8 => poseidon_8_witness,
        12 => poseidon_12_witness,
        16 => poseidon_16_witness,
        _ => panic!("Unsupported poseidon input size: {input_size}"),
    };
    let field_inputs = generate_poseidon_input_strings(input_size);
    let inputs = HashMap::from([("inputs".to_string(), field_inputs)]);
    let input_json = serde_json::to_string(&inputs).unwrap();
    let zkey_path = resolve_zkey_path(&format!(
        "circuits/poseidon/poseidon_{input_size}/poseidon_{input_size}_0001.zkey"
    ));
    let prover = MetalCircomZkeyProver::from_zkey_file(&zkey_path).expect("load poseidon zkey");
    PreparedCircomMetal {
        witness_fn,
        input_json,
        zkey_path,
        prover: RefCell::new(prover),
    }
}

pub fn num_constraints(prep: &PreparedCircomMetal) -> usize {
    prep.prover.borrow().num_constraints
}

pub fn prove(prep: &PreparedCircomMetal) -> (Proof<Bn254>, Vec<BnFr>) {
    let wtns = (prep.witness_fn)(&prep.input_json).expect("witnesscalc failed");
    let frs = parse_wtns_bytes(&wtns).expect("parse_wtns_bytes failed");
    let mut rng = StdRng::from_entropy();
    prep.prover
        .borrow_mut()
        .prove_witness(&frs, &mut rng)
        .expect("MetalZK Groth16 prove failed")
}

pub fn verify(prep: &PreparedCircomMetal, proof_and_pubs: &(Proof<Bn254>, Vec<BnFr>)) {
    let ok = prep
        .prover
        .borrow()
        .verify(&proof_and_pubs.0, &proof_and_pubs.1);
    assert!(
        ok,
        "Stock ark_groth16::verify_proof rejected MetalZK proof!"
    );
}

pub fn preprocessing_size(prep: &PreparedCircomMetal) -> usize {
    let dir = Path::new(&prep.zkey_path).parent().unwrap();
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len() as usize)
        .sum()
}

pub fn proof_size(proof_and_pubs: &(Proof<Bn254>, Vec<BnFr>)) -> usize {
    proof_and_pubs.0.compressed_size()
}
