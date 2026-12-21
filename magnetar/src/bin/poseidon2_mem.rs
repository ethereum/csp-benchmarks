use clap::Parser;
use magnetar::{prepare_poseidon2, prove_magnetar};

#[derive(Parser, Debug)]
struct Args {
    /// Number of BN254 Fr input elements for Poseidon2
    #[arg(long = "input-size")]
    input_size: usize,
}

fn main() {
    let args = Args::parse();
    let prepared = prepare_poseidon2(args.input_size);
    let _ = prove_magnetar(&prepared);
}
