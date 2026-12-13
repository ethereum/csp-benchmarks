use circom_metalzk::{
    CIRCOM_METALZK_BENCH_PROPERTIES, FEATURE, num_constraints, prepare_poseidon,
    preprocessing_size, proof_size, prove, verify,
};
use utils::harness::ProvingSystem;

utils::define_benchmark_harness!(
    BenchTarget::Poseidon,
    ProvingSystem::CircomMetalZk,
    Some(FEATURE),
    "poseidon_mem_circom_metalzk",
    CIRCOM_METALZK_BENCH_PROPERTIES,
    |_| None,
    prepare_poseidon,
    num_constraints,
    prove,
    verify,
    preprocessing_size,
    proof_size
);
