# MagnetarVM benchmarks

The benchmark uses [MagnetarVM](https://github.com/linqining/MagnetarVM) commit [`c53c818d5a7b5565abcf049328496cd1a165191f`](https://github.com/linqining/MagnetarVM/commit/c53c818d5a7b5565abcf049328496cd1a165191f).

## Installation

Add the RV64IMAC bare-metal target used to compile the guest ELFs:

```bash
rustup target add riscv64imac-unknown-none-elf --toolchain nightly-2026-03-14
```

(If running outside the workspace toolchain, any Rust toolchain supporting `riscv64imac-unknown-none-elf` can build `magnetar/guest`.)

## Proof mode, security, and statements

- **Proof mode**: 120-bit zero-knowledge (`ZkMode::Standard`, `LIGERITO_ZK_BLIND_ROWS = 256`) using `prove_segmented_with_hints_zk` and `verify_segmented_zk`, which cryptographically bind `proof.public_io_digest` to the guest's output registers `x36..x39`.
- **Soundness**:
  - Query + PoW soundness at rate `1/8`, `Q = 145`, `pow_bits = 22`: `142.36` bits classical / `131.36` bits Grover post-quantum per level (`128.78` bits even union-bounded across 6 levels at `log_size = 34`).
  - `security_bits` is conservatively reported as `104` to reflect the BCIKS20 unique-decoding-radius additive field-size term `O(N_0) / 2^128` over `GF(2^128)` (`~104–110` bits for `log_size = 20..25`).
- **Statements**:
  - Hash targets (`sha256`, `keccak`, `blake3`, `poseidon`, `poseidon2`): private preimage read via `HintTape`; guest commits the 32-byte digest via `io::commit_digest`, and the verifier asserts `proof.public_io_digest == expected_digest`.
  - ECDSA targets (`secp256k1`, `secp256r1`): private signature `(r, s)` and prover-supplied `s^-1` + affine slope hints read via `HintTape` and verified inside the guest (`s * w == 1 mod N`, `lambda * den == num mod p`); guest commits `SHA-256(msg_hash || pk_x || pk_y)` via `io::commit_digest`, and the verifier asserts `proof.public_io_digest == expected_digest`.
  - Note: MagnetarVM's ECDSA guest matches SEC1 / FIPS 186-4 (accepting low or high `s`); the benchmark harness inputs from `utils` are low-`s` normalized.

## Benchmarking

Guest ELFs are built on demand into `magnetar/guest/target/riscv64imac-unknown-none-elf/release/` and cached across runs.

```bash
BENCH_INPUT_PROFILE=reduced cargo bench -p magnetar
```

To run the integration roundtrip test (compiles/proves/verifies small inputs and checks digest tampering is rejected):

```bash
cargo test -p magnetar -- --ignored --test-threads=1
```
