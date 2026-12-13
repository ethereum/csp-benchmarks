# `circom-metalzk` — Apple Silicon Metal GPU Circom Groth16 Adapter for `ethereum/csp-benchmarks`

Ready-to-PR crate following the exact conventions of [ethereum/csp-benchmarks](https://github.com/ethereum/csp-benchmarks) (modeled after `plonky2-gpu/` and `circom/`).

## What It Benchmarks
- Reuses the **exact stock `circom/` circuits, `witnesscalc` C++ witness generators, and official `zkeys-v3` BN254 Groth16 proving keys** (`SHA-256` 128–2048 B, `Keccak-256` 128–2048 B, `Poseidon` 2–16 field elements).
- Offloads the 6-NTT SnarkJS half-shifted coset QAP (`BN254_FR`) and all 5 Groth16 G1/G2 MSMs (`PointsA`, `PointsB1`, `PointsB2`, `PointsC`, `PointsH`) directly onto Apple Silicon Metal GPU via `MetalCircomZkeyProver` (native Montgomery `.zkey` ingestion, zero Xcode.app requirement, zero external dynamic libraries).
- Verifies every generated proof with **100% unmodified `ark_groth16::Groth16::<Bn254>::verify_proof`**.

## Submitting a PR to `ethereum/csp-benchmarks`
1. Fork and clone `https://github.com/ethereum/csp-benchmarks`.
2. Copy this folder to `<csp-benchmarks-root>/circom-metalzk/`.
3. Add `"circom-metalzk"` to `[workspace].members` in root `Cargo.toml` and add `ProvingSystem::CircomMetalZk => "circom-metalzk"` in `utils/src/harness.rs`.
4. Download the official `zkeys-v3` keys in `circom/` per `circom/README.md`, then run:
   ```bash
   cd circom-metalzk
   BENCH_INPUT_PROFILE=reduced cargo bench --bench poseidon_bench
   BENCH_INPUT_PROFILE=reduced cargo bench --bench sha256_bench
   BENCH_INPUT_PROFILE=reduced cargo bench --bench keccak_bench
   ```
5. Validate with `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --all-features`.
