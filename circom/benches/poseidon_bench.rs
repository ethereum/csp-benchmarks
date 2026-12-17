use circom::poseidon::prepare;
use circom::{
    CIRCOM_BENCH_PROPERTIES, Provers, proof_size, read_constraint_count, sum_file_sizes_in_the_dir,
};
use utils::harness::ProvingSystem;

utils::define_benchmark_harness!(
    BenchTarget::Poseidon,
    ProvingSystem::Circom,
    None,
    "poseidon_mem_circom",
    CIRCOM_BENCH_PROPERTIES,
    |_| None,
    { Provers::default() },
    |input_size, provers| {
        let (witness_fn, input_str, zkey_path) = prepare(input_size);
        let prover = provers.get(&zkey_path);
        (witness_fn, input_str, zkey_path, prover)
    },
    |(_, _, zkey_path, _), _| read_constraint_count(zkey_path),
    |(witness_fn, input_str, _, prover), _| {
        circom::poseidon::prove(*witness_fn, input_str.clone(), prover)
    },
    |(_, _, zkey_path, _), proof, _| { circom::poseidon::verify(proof.clone(), zkey_path.clone()) },
    |(_, _, zkey_path, _), _| {
        sum_file_sizes_in_the_dir(zkey_path).expect("Unable to compute preprocessing size")
    },
    |proof, _| proof_size(proof)
);
