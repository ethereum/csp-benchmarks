use magnetar::{
    execution_cycles, magnetar_bench_properties, prepare_sha256, preprocessing_size, proof_size,
    prove_magnetar, verify_magnetar,
};
use utils::bench::Acceleration;
use utils::harness::ProvingSystem;

utils::define_benchmark_harness!(
    BenchTarget::Sha256,
    ProvingSystem::Magnetar,
    None,
    "sha256_mem_magnetar",
    magnetar_bench_properties(),
    |_| Some(Acceleration::Precompile),
    prepare_sha256,
    |_| 0,
    prove_magnetar,
    verify_magnetar,
    preprocessing_size,
    proof_size,
    execution_cycles
);
