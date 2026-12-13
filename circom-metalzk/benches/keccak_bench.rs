use circom_metalzk::{
    CIRCOM_METALZK_BENCH_PROPERTIES, FEATURE, num_constraints, prepare_keccak, preprocessing_size,
    proof_size, prove, verify,
};
use utils::harness::ProvingSystem;

utils::define_benchmark_harness!(
    BenchTarget::Keccak,
    ProvingSystem::CircomMetalZk,
    Some(FEATURE),
    "keccak_mem_circom_metalzk",
    CIRCOM_METALZK_BENCH_PROPERTIES,
    |_| None,
    prepare_keccak,
    num_constraints,
    prove,
    verify,
    preprocessing_size,
    proof_size
);
