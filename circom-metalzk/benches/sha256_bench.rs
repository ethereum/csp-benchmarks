use circom_metalzk::{
    CIRCOM_METALZK_BENCH_PROPERTIES, FEATURE, num_constraints, prepare_sha256, preprocessing_size,
    proof_size, prove, verify,
};
use utils::harness::ProvingSystem;

utils::define_benchmark_harness!(
    BenchTarget::Sha256,
    ProvingSystem::CircomMetalZk,
    Some(FEATURE),
    "sha256_mem_circom_metalzk",
    CIRCOM_METALZK_BENCH_PROPERTIES,
    |_| None,
    prepare_sha256,
    num_constraints,
    prove,
    verify,
    preprocessing_size,
    proof_size
);
