use magnetar_fast::continuation::{
    prove_segmented_with_hints_zk, verify_segmented_zk, SegmentedZkProof,
};
use magnetar_fast::elf::load_elf64_riscv;
use magnetar_fast::precompile::PrecompileConfig;
use magnetar_fast::rng::ZkRng;
use magnetar_fast::rv64i::{preprocess_rv64i_with_precompiles, HintTape, PreprocessedRom};
use magnetar_fast::sparse_ram::SparseInitialRam;
use magnetar_guest::ec::{from_be_bytes, p256, secp256k1, to_be_bytes, U256};
use magnetar_guest::poseidon::{poseidon2_hash_fr, poseidon_hash_fr};
use magnetar_guest::precompile::sha256 as guest_sha256;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use utils::harness::{AuditStatus, BenchProperties};

const RAM_ADDR_BITS: usize = 20;

pub fn magnetar_bench_properties() -> BenchProperties {
    BenchProperties::new(
        "MagnetarVM",
        "F2^128",
        "Twist & Shout + Virtual Spartan",
        Some("MosaicPCS + Ligerito"),
        "R1CS",
        true,
        true,
        // Conservative BCIKS20 UDR soundness over GF(2^128) (~104-110 bits at log_size = 20..25
        // due to the O(N_0)/2^128 field-size term). Query + PoW soundness (rate 1/8, Q = 145,
        // pow_bits = 22) is 142.36 bits classical / 131.36 bits Grover PQ per level
        // (128.78 bits union-bounded across 6 levels).
        104,
        true,
        true,
        AuditStatus::NotAudited,
        Some("RISC-V RV64IMAC"),
    )
}

pub struct PreparedMagnetar {
    pub rom: PreprocessedRom,
    pub init_ram: SparseInitialRam,
    pub hint_words: Vec<u64>,
    pub expected_digest: [u8; 32],
    pub elf_size: usize,
    pub window_log_cycles: usize,
}

pub struct MagnetarBenchProof {
    pub proof: SegmentedZkProof,
}

fn guest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("guest")
}

fn load_or_build_guest_elf(bin_name: &str) -> Vec<u8> {
    static CACHE: OnceLock<Mutex<HashMap<String, Vec<u8>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(bytes) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(bin_name)
        .cloned()
    {
        return bytes;
    }

    let gdir = guest_dir();
    let elf_path = gdir
        .join("target")
        .join("riscv64imac-unknown-none-elf")
        .join("release")
        .join(bin_name);
    if !elf_path.exists() {
        let status = Command::new("cargo")
            .current_dir(&gdir)
            .args([
                "build",
                "--release",
                "--target",
                "riscv64imac-unknown-none-elf",
                "--bin",
                bin_name,
            ])
            .status()
            .unwrap_or_else(|e| panic!("failed to invoke cargo for guest `{bin_name}`: {e}"));
        assert!(
            status.success(),
            "cargo build failed for MagnetarVM guest `{bin_name}`"
        );
    }
    let bytes = fs::read(&elf_path)
        .unwrap_or_else(|e| panic!("failed to read `{}`: {e}", elf_path.display()));
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(bin_name.to_string(), bytes.clone());
    bytes
}

fn push_bytes_hint(tape: &mut Vec<u64>, data: &[u8]) {
    tape.push(data.len() as u64);
    for chunk in data.chunks(8) {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        tape.push(u64::from_le_bytes(buf));
    }
}

fn push_raw_32(tape: &mut Vec<u64>, bytes: &[u8]) {
    assert_eq!(bytes.len(), 32);
    for chunk in bytes.chunks_exact(8) {
        tape.push(u64::from_le_bytes(chunk.try_into().unwrap()));
    }
}

fn push_u256_le(tape: &mut Vec<u64>, v: U256) {
    tape.extend_from_slice(&v);
}

fn u256_from_le_bytes(bytes: &[u8; 32]) -> U256 {
    [
        u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
        u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
        u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
    ]
}

fn build_prepared(
    bin_name: &str,
    hint_words: Vec<u64>,
    expected_digest: [u8; 32],
    window_log_cycles: usize,
) -> PreparedMagnetar {
    let elf_bytes = load_or_build_guest_elf(bin_name);
    let elf_size = elf_bytes.len();
    let loaded = load_elf64_riscv(&elf_bytes, RAM_ADDR_BITS).expect("load_elf64_riscv failed");
    let init_ram = loaded
        .to_sparse_initial_ram()
        .expect("to_sparse_initial_ram failed");
    let p_cfg = PrecompileConfig::auto(&loaded.program);
    let mut cfg = loaded.config.clone();
    cfg.max_cycles = 1u64 << window_log_cycles;
    let rom = preprocess_rv64i_with_precompiles(&loaded.program, &cfg, RAM_ADDR_BITS, p_cfg)
        .expect("preprocess_rv64i_with_precompiles failed");
    PreparedMagnetar {
        rom,
        init_ram,
        hint_words,
        expected_digest,
        elf_size,
        window_log_cycles,
    }
}

pub fn prepare_sha256(input_size: usize) -> PreparedMagnetar {
    let (msg, digest) = utils::generate_sha256_input(input_size);
    let mut tape = Vec::new();
    push_bytes_hint(&mut tape, &msg);
    let expected: [u8; 32] = digest.try_into().expect("sha256 digest length");
    build_prepared("sha256", tape, expected, 16)
}

pub fn prepare_keccak(input_size: usize) -> PreparedMagnetar {
    let (msg, digest) = utils::generate_keccak_input(input_size);
    let mut tape = Vec::new();
    push_bytes_hint(&mut tape, &msg);
    let expected: [u8; 32] = digest.try_into().expect("keccak digest length");
    build_prepared("keccak", tape, expected, 16)
}

pub fn prepare_blake3(input_size: usize) -> PreparedMagnetar {
    let (msg, digest) = utils::generate_blake3_input(input_size);
    let mut tape = Vec::new();
    push_bytes_hint(&mut tape, &msg);
    let expected: [u8; 32] = digest.try_into().expect("blake3 digest length");
    build_prepared("blake3", tape, expected, 16)
}

pub fn prepare_ecdsa_secp256k1(_input_size: usize) -> PreparedMagnetar {
    let (digest, (pk_x, pk_y), sig) = utils::generate_ecdsa_k256_input();
    let r_b = &sig[..32];
    let s_b = &sig[32..64];
    let pk = secp256k1::AffinePoint::new(
        from_be_bytes(&pk_x.as_slice().try_into().unwrap()),
        from_be_bytes(&pk_y.as_slice().try_into().unwrap()),
    );
    let msg_arr: [u8; 32] = digest.as_slice().try_into().unwrap();
    let r_arr: [u8; 32] = r_b.try_into().unwrap();
    let s_arr: [u8; 32] = s_b.try_into().unwrap();

    let mut tape = Vec::new();
    tape.push(1); // hinted slope mode (verified inside guest)
    push_raw_32(&mut tape, &msg_arr);
    push_raw_32(&mut tape, &pk_x);
    push_raw_32(&mut tape, &pk_y);
    push_raw_32(&mut tape, &r_arr);
    push_raw_32(&mut tape, &s_arr);
    for sl in secp256k1::generate_ecdsa_slope_hints(&msg_arr, &r_arr, &s_arr, &pk) {
        push_u256_le(&mut tape, sl);
    }

    let mut pub_buf = [0u8; 96];
    pub_buf[0..32].copy_from_slice(&msg_arr);
    pub_buf[32..64].copy_from_slice(&pk_x);
    pub_buf[64..96].copy_from_slice(&pk_y);
    build_prepared("ecdsa_secp256k1", tape, guest_sha256(&pub_buf), 19)
}

pub fn prepare_ecdsa_p256(_input_size: usize) -> PreparedMagnetar {
    let (digest, (pk_x, pk_y), sig) = utils::generate_ecdsa_input();
    let r_b = &sig[..32];
    let s_b = &sig[32..64];
    let pk = p256::AffinePoint::new(
        from_be_bytes(&pk_x.as_slice().try_into().unwrap()),
        from_be_bytes(&pk_y.as_slice().try_into().unwrap()),
    );
    let msg_arr: [u8; 32] = digest.as_slice().try_into().unwrap();
    let r_arr: [u8; 32] = r_b.try_into().unwrap();
    let s_arr: [u8; 32] = s_b.try_into().unwrap();

    let mut tape = Vec::new();
    tape.push(1); // hinted slope mode (verified inside guest)
    push_raw_32(&mut tape, &msg_arr);
    push_raw_32(&mut tape, &pk_x);
    push_raw_32(&mut tape, &pk_y);
    push_raw_32(&mut tape, &r_arr);
    push_raw_32(&mut tape, &s_arr);
    for sl in p256::generate_ecdsa_slope_hints(&msg_arr, &r_arr, &s_arr, &pk) {
        push_u256_le(&mut tape, sl);
    }

    let mut pub_buf = [0u8; 96];
    pub_buf[0..32].copy_from_slice(&msg_arr);
    pub_buf[32..64].copy_from_slice(&pk_x);
    pub_buf[64..96].copy_from_slice(&pk_y);
    build_prepared("ecdsa_p256", tape, guest_sha256(&pub_buf), 20)
}

pub fn prepare_poseidon(input_size: usize) -> PreparedMagnetar {
    let raw = utils::generate_poseidon_input(input_size);
    let inputs: Vec<U256> = raw.iter().map(u256_from_le_bytes).collect();
    let mut tape = vec![input_size as u64];
    for &x in &inputs {
        push_u256_le(&mut tape, x);
    }
    let expected = to_be_bytes(poseidon_hash_fr(&inputs));
    build_prepared("poseidon", tape, expected, 20)
}

pub fn prepare_poseidon2(input_size: usize) -> PreparedMagnetar {
    let raw = utils::generate_poseidon_input(input_size);
    let inputs: Vec<U256> = raw.iter().map(u256_from_le_bytes).collect();
    let mut tape = vec![input_size as u64];
    for &x in &inputs {
        push_u256_le(&mut tape, x);
    }
    let expected = to_be_bytes(poseidon2_hash_fr(&inputs));
    build_prepared("poseidon2", tape, expected, 19)
}

pub fn prove_magnetar(prepared: &PreparedMagnetar) -> MagnetarBenchProof {
    let mut tape = HintTape::new(prepared.hint_words.clone());
    let mut rng = ZkRng::from_os();
    let (proof, _) = prove_segmented_with_hints_zk(
        &prepared.rom,
        &prepared.init_ram,
        &mut tape,
        prepared.window_log_cycles,
        1,
        &mut rng,
    )
    .expect("MagnetarVM ZK proving failed");
    MagnetarBenchProof { proof }
}

pub fn verify_magnetar(prepared: &PreparedMagnetar, wrapped: &MagnetarBenchProof) {
    assert_eq!(
        wrapped.proof.public_io_digest, prepared.expected_digest,
        "MagnetarVM public_io_digest mismatch"
    );
    verify_segmented_zk(&prepared.rom, &prepared.init_ram, &wrapped.proof)
        .expect("MagnetarVM ZK verification failed");
}

pub fn preprocessing_size(prepared: &PreparedMagnetar) -> usize {
    prepared.elf_size
}

pub fn proof_size(wrapped: &MagnetarBenchProof) -> usize {
    bincode::serialized_size(&wrapped.proof).unwrap_or(0) as usize
}

pub fn execution_cycles(prepared: &PreparedMagnetar) -> u64 {
    let mut tape = HintTape::new(prepared.hint_words.clone());
    let seg = magnetar_fast::rv64i::execute_to_halt_auto_pad(
        &prepared.rom,
        &prepared.init_ram,
        &mut tape,
        1usize << prepared.window_log_cycles,
    )
    .expect("MagnetarVM execution failed");
    seg.trace.executed_cycles as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "compiles RV64IMAC guests and runs full ZK prove/verify roundtrips"]
    fn benchmark_proof_roundtrips() {
        for (name, prepared) in [
            ("sha256", prepare_sha256(128)),
            ("keccak", prepare_keccak(128)),
            ("blake3", prepare_blake3(128)),
            ("ecdsa_secp256k1", prepare_ecdsa_secp256k1(32)),
            ("ecdsa_p256", prepare_ecdsa_p256(32)),
            ("poseidon", prepare_poseidon(2)),
            ("poseidon2", prepare_poseidon2(2)),
        ] {
            let wrapped = prove_magnetar(&prepared);
            verify_magnetar(&prepared, &wrapped);

            let mut tampered = wrapped.proof.clone();
            tampered.public_io_digest[0] ^= 1;
            assert!(
                verify_segmented_zk(&prepared.rom, &prepared.init_ram, &tampered).is_err(),
                "{name}: tampered public_io_digest must be rejected"
            );
        }
    }
}
