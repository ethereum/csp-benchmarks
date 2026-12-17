pub mod ecdsa;
pub mod ecdsa_input;
pub mod ecdsa_p256;
pub mod ecdsa_p256_input;
pub mod keccak;
pub mod poseidon;
pub mod sha256;

use anyhow::{Context, Result, anyhow, ensure};
use ark_bn254::{Fq, Fq2, G1Affine, G2Affine};
use circom_prover::{
    CircomProver,
    prover::{
        CircomProof, ProofLib, PublicInputs,
        circom::{CURVE_BN254, G1, G2, PROTOCOL_GROTH16, Proof},
    },
    witness::WitnessFn,
};
use num_bigint::{BigInt, BigUint};
use std::borrow::Cow;
use std::cell::RefCell;
use std::ffi::{CStr, c_char, c_int, c_ulonglong, c_void};
use std::path::Path;
use std::ptr::NonNull;
use std::rc::Rc;
use std::str::FromStr;
use utils::harness::{AuditStatus, BenchProperties};
use witnesscalc_adapter::parse_witness_to_bigints;

/// Stack for the witness thread. A default thread gets 2 MiB, which the ECDSA
/// witness generator overruns: the width-12 comb table alone holds 1.88 MB of
/// locals in a single frame, and the signature checks add another 1.1 MB on top.
const WITNESS_STACK: usize = 8 * 1024 * 1024;

/// Runs `f` on a thread with `WITNESS_STACK`, as `prove` runs the witness
/// generator. Tests that call an ECDSA generator directly would otherwise run it
/// on the 2 MiB test thread and abort the whole test binary.
#[cfg(test)]
pub(crate) fn on_witness_stack<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
    std::thread::Builder::new()
        .stack_size(WITNESS_STACK)
        .spawn(f)
        .expect("Failed to spawn the witness thread")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

pub const CIRCOM_BENCH_PROPERTIES: BenchProperties = BenchProperties {
    proving_system: Cow::Borrowed("Groth16"),
    field_curve: Cow::Borrowed("Bn254"),
    iop: Cow::Borrowed("Groth16"),
    pcs: None,
    arithm: Cow::Borrowed("R1CS"),
    is_zk: true,
    is_zkvm: false,
    security_bits: 100, // BN254 pairing security is about 100 bits after exTNFS estimates, see https://eips.ethereum.org/assets/eip-3068/2017-334.pdf and https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-pairing-friendly-curves-12
    is_pq: false,
    is_maintained: true,
    is_audited: AuditStatus::PartiallyAudited, // e.g., https://veridise.com/wp-content/uploads/2023/02/VAR-circom-bigint.pdf
    isa: None,
};

pub fn sum_file_sizes_in_the_dir(file_path: &str) -> std::io::Result<usize> {
    let dir = Path::new(file_path)
        .parent()
        .expect("File should have a parent directory");

    let mut total_size: usize = 0;

    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let metadata = entry.metadata()?;

        if metadata.is_file() {
            total_size += metadata.len() as usize;
        }
    }

    Ok(total_size)
}

// rapidsnark's reusable prover (`src/prover.h` in iden3/rapidsnark). The
// rust-rapidsnark crate links the library, but its Rust binding exposes only
// the file-based call that loads the zkey per proof.
const PROVER_OK: c_int = 0;
const ERROR_MSG_SIZE: usize = 256;

unsafe extern "C" {
    fn groth16_prover_create(
        prover_object: *mut *mut c_void,
        zkey_buffer: *const c_void,
        zkey_size: c_ulonglong,
        error_msg: *mut c_char,
        error_msg_maxsize: c_ulonglong,
    ) -> c_int;

    fn groth16_prover_prove(
        prover_object: *mut c_void,
        wtns_buffer: *const c_void,
        wtns_size: c_ulonglong,
        proof_buffer: *mut c_char,
        proof_size: *mut c_ulonglong,
        public_buffer: *mut c_char,
        public_size: *mut c_ulonglong,
        error_msg: *mut c_char,
        error_msg_maxsize: c_ulonglong,
    ) -> c_int;

    fn groth16_prover_destroy(prover_object: *mut c_void);

    fn groth16_proof_size(proof_size: *mut c_ulonglong);

    fn groth16_public_size_for_zkey_buf(
        zkey_buffer: *const c_void,
        zkey_size: c_ulonglong,
        public_size: *mut c_ulonglong,
        error_msg: *mut c_char,
        error_msg_maxsize: c_ulonglong,
    ) -> c_int;
}

fn error_message(buffer: &[u8]) -> String {
    CStr::from_bytes_until_nul(buffer)
        .map(|message| message.to_string_lossy().into_owned())
        .unwrap_or_else(|_| String::from_utf8_lossy(buffer).into_owned())
}

/// A rapidsnark Groth16 prover initialized from a zkey once, before timing.
///
/// The native prover keeps pointers into the zkey bytes rather than copying
/// them, so this owns both and destroys the prover before freeing the bytes.
pub struct PreparedProver {
    prover: NonNull<c_void>,
    proof_capacity: usize,
    public_capacity: usize,
    _zkey: Box<[u8]>,
}

impl PreparedProver {
    pub fn load(zkey_path: &str) -> Result<Self> {
        let zkey = std::fs::read(zkey_path)
            .with_context(|| format!("read {zkey_path}"))?
            .into_boxed_slice();
        let mut error = [0u8; ERROR_MSG_SIZE];

        let mut public_capacity = 0;
        // SAFETY: the zkey and error buffers are valid for the lengths passed.
        let status = unsafe {
            groth16_public_size_for_zkey_buf(
                zkey.as_ptr().cast(),
                zkey.len() as c_ulonglong,
                &mut public_capacity,
                error.as_mut_ptr().cast(),
                error.len() as c_ulonglong,
            )
        };
        ensure!(
            status == PROVER_OK,
            "read the public signal count from {zkey_path}: {}",
            error_message(&error)
        );

        let mut proof_capacity = 0;
        // SAFETY: writes one integer through a valid pointer.
        unsafe { groth16_proof_size(&mut proof_capacity) };

        let mut prover = std::ptr::null_mut();
        // SAFETY: the buffers are valid for the lengths passed. The prover
        // borrows `zkey`, which `Self` keeps until after destroying it.
        let status = unsafe {
            groth16_prover_create(
                &mut prover,
                zkey.as_ptr().cast(),
                zkey.len() as c_ulonglong,
                error.as_mut_ptr().cast(),
                error.len() as c_ulonglong,
            )
        };
        ensure!(
            status == PROVER_OK,
            "create the prover for {zkey_path}: {}",
            error_message(&error)
        );

        Ok(Self {
            prover: NonNull::new(prover).context("rapidsnark returned a null prover")?,
            proof_capacity: proof_capacity.try_into()?,
            public_capacity: public_capacity.try_into()?,
            _zkey: zkey,
        })
    }

    /// Proves a witness in the `.wtns` format.
    pub fn prove(&self, wtns: &[u8]) -> Result<CircomProof> {
        let mut proof = vec![0u8; self.proof_capacity];
        let mut public = vec![0u8; self.public_capacity];
        let mut proof_len = proof.len() as c_ulonglong;
        let mut public_len = public.len() as c_ulonglong;
        let mut error = [0u8; ERROR_MSG_SIZE];

        // SAFETY: the prover is live, and every buffer is valid for the length
        // passed with it. On success the lengths exclude the NUL terminator.
        let status = unsafe {
            groth16_prover_prove(
                self.prover.as_ptr(),
                wtns.as_ptr().cast(),
                wtns.len() as c_ulonglong,
                proof.as_mut_ptr().cast(),
                &mut proof_len,
                public.as_mut_ptr().cast(),
                &mut public_len,
                error.as_mut_ptr().cast(),
                error.len() as c_ulonglong,
            )
        };
        ensure!(
            status == PROVER_OK,
            "rapidsnark proving failed with code {status}: {}",
            error_message(&error)
        );
        proof.truncate(proof_len.try_into()?);
        public.truncate(public_len.try_into()?);
        circom_proof_from_json(&proof, &public)
    }
}

impl Drop for PreparedProver {
    fn drop(&mut self) {
        // SAFETY: created by `groth16_prover_create` and destroyed only here,
        // before `_zkey` is freed.
        unsafe { groth16_prover_destroy(self.prover.as_ptr()) };
    }
}

/// Converts rapidsnark's JSON output as circom-prover does for its own
/// rapidsnark path, so verification is unchanged.
fn circom_proof_from_json(proof: &[u8], public: &[u8]) -> Result<CircomProof> {
    let proof: serde_json::Value = serde_json::from_slice(proof)?;
    let public: Vec<String> = serde_json::from_slice(public)?;
    let fq = |value: &serde_json::Value| -> Result<Fq> {
        let decimal = value.as_str().context("proof coordinate is not a string")?;
        Fq::from_str(decimal).map_err(|_| anyhow!("invalid proof coordinate {decimal}"))
    };
    let g1 = |point: &serde_json::Value| -> Result<G1> {
        Ok(G1::from_bn254(&G1Affine::new_unchecked(
            fq(&point[0])?,
            fq(&point[1])?,
        )))
    };
    let fq2 =
        |pair: &serde_json::Value| -> Result<Fq2> { Ok(Fq2::new(fq(&pair[0])?, fq(&pair[1])?)) };
    let b = G2Affine::new_unchecked(fq2(&proof["pi_b"][0])?, fq2(&proof["pi_b"][1])?);

    Ok(CircomProof {
        proof: Proof {
            a: g1(&proof["pi_a"])?,
            b: G2::from_bn254(&b),
            c: g1(&proof["pi_c"])?,
            protocol: PROTOCOL_GROTH16.to_string(),
            curve: CURVE_BN254.to_string(),
        },
        pub_inputs: PublicInputs(
            public
                .iter()
                .map(|signal| {
                    BigUint::from_str(signal).map_err(|_| anyhow!("invalid public signal {signal}"))
                })
                .collect::<Result<_>>()?,
        ),
    })
}

/// Keeps the prover for the circuit being benchmarked across iterations, as
/// the harness's shared state. Prepared contexts hold clones, so the timed
/// closure that drops one never destroys the prover. Only one circuit's zkey
/// stays loaded: moving to another size replaces it outside timing.
#[derive(Default)]
pub struct Provers {
    current: RefCell<Option<(String, Rc<PreparedProver>)>>,
}

impl Provers {
    pub fn get(&self, zkey_path: &str) -> Rc<PreparedProver> {
        let mut current = self.current.borrow_mut();
        if let Some((path, prover)) = current.as_ref()
            && path == zkey_path
        {
            return Rc::clone(prover);
        }
        // Release the previous zkey before reading the next one.
        *current = None;
        let prover = Rc::new(PreparedProver::load(zkey_path).expect("Unable to load the zkey"));
        *current = Some((zkey_path.to_string(), Rc::clone(&prover)));
        prover
    }
}

/// Proving includes witness generation and its conversion to `.wtns`. The
/// zkey is loaded and the native prover created beforehand, in `prover`.
pub fn prove(witness_fn: WitnessFn, input_str: String, prover: &PreparedProver) -> CircomProof {
    // Run the witness generator on a thread with `WITNESS_STACK` rather than
    // the caller's, which may have the default 2 MiB.
    let witnesses = std::thread::Builder::new()
        .stack_size(WITNESS_STACK)
        .spawn(move || {
            let witness = match witness_fn {
                WitnessFn::WitnessCalc(wit_fn) => wit_fn(input_str.as_str()).unwrap(),
                _ => panic!("Unsupported witness function"),
            };
            parse_witness_to_bigints(&witness)
                .unwrap()
                .into_iter()
                .map(|w| w.to_biguint().unwrap())
                .collect::<Vec<BigUint>>()
        })
        .expect("Failed to spawn the witness thread")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic));

    // The same `.wtns` encoding circom-prover's rapidsnark path uses.
    let wtns = rust_rapidsnark::parse_bigints_to_witness(
        witnesses.into_iter().map(BigInt::from).collect(),
    )
    .expect("Failed to encode the witness");

    prover.prove(&wtns).expect("Failed to generate the proof")
}

pub fn verify(proof: CircomProof, zkey_path: String) {
    // Verify proof
    let valid = CircomProver::verify(ProofLib::Rapidsnark, proof, zkey_path).unwrap();

    assert!(valid);
}

pub fn read_constraint_count(zkey_path: &str) -> usize {
    use ark_bn254::Bn254;
    use circom_prover::prover::ark_circom;
    use std::fs::File;
    use std::io::BufReader;

    let mut buffer = BufReader::new(File::open(zkey_path).expect("Unable to open zkey"));
    let (_, constraint_matrices) =
        ark_circom::read_zkey::<_, Bn254>(&mut buffer).expect("Unable to read zkey");
    constraint_matrices.num_constraints
}

pub fn proof_size(proof: &CircomProof) -> usize {
    serde_json::to_vec(proof)
        .expect("Failed to serialize proof")
        .len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the downloaded zkeys"]
    fn prepared_prover_is_reused_across_proofs() {
        let (witness_fn, input_str, zkey_path) = poseidon::prepare(2);
        let prover = PreparedProver::load(&zkey_path).unwrap();
        for _ in 0..2 {
            verify(
                prove(witness_fn, input_str.clone(), &prover),
                zkey_path.clone(),
            );
        }
    }

    #[test]
    #[ignore = "requires the downloaded zkeys"]
    fn prepared_prover_rejects_another_circuits_witness() {
        let (_, _, zkey_path) = poseidon::prepare(2);
        let prover = PreparedProver::load(&zkey_path).unwrap();
        let (witness_fn, input_str, _) = poseidon::prepare(4);
        let WitnessFn::WitnessCalc(witness_fn) = witness_fn else {
            unreachable!()
        };
        let witness = witness_fn(&input_str).unwrap();
        let error = prover.prove(&witness).unwrap_err().to_string();
        assert!(error.contains("code 3"), "{error}");
    }
}
