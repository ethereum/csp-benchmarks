use clap::Parser;
use magnetar::{prepare_sha256, prove_magnetar};

#[derive(Parser, Debug)]
struct Args {
    /// Input size in bytes for the SHA-256 benchmark
    #[arg(long = "input-size")]
    input_size: usize,
}

fn main() {
    let args = Args::parse();
    let prepared = prepare_sha256(args.input_size);
    let _ = prove_magnetar(&prepared);
}
