use clap::Parser;
use magnetar::{prepare_keccak, prove_magnetar};

#[derive(Parser, Debug)]
struct Args {
    /// Input size in bytes for the Keccak-256 benchmark
    #[arg(long = "input-size")]
    input_size: usize,
}

fn main() {
    let args = Args::parse();
    let prepared = prepare_keccak(args.input_size);
    let _ = prove_magnetar(&prepared);
}
