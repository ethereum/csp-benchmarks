use circom::{
    CIRCOM_BENCH_PROPERTIES, Provers,
    ecdsa_p256::{prepare, prove, verify},
    proof_size, read_constraint_count, sum_file_sizes_in_the_dir,
};
use utils::harness::ProvingSystem;

utils::define_benchmark_harness!(
    BenchTarget::Ecdsa,
    ProvingSystem::Circom,
    Some("secp256r1"),
    "ecdsa_p256_mem_circom",
    CIRCOM_BENCH_PROPERTIES,
    |_| None,
    { Provers::default() },
    |input_size, provers| {
        let (witness_fn, input_str, zkey_path) = prepare(input_size);
        let prover = provers.get(&zkey_path);
        (witness_fn, input_str, zkey_path, prover)
    },
    |(_, _, zkey_path, _), _| read_constraint_count(zkey_path),
    |(witness_fn, input_str, _, prover), _| prove(*witness_fn, input_str.clone(), prover),
    |(_, _, zkey_path, _), proof, _| { verify(proof.clone(), zkey_path.clone()) },
    |(_, _, zkey_path, _), _| {
        // NOTE: We assume that the dir which includes "[circuit].zkey" also contains the files
        //       needed for witness generation("[circuit].cpp", "[circuit].dat" files).
        sum_file_sizes_in_the_dir(zkey_path).expect("Unable to compute preprocessing size")
    },
    |proof, _| proof_size(proof)
);
