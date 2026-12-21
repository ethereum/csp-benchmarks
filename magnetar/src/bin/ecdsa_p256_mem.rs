use clap::Parser;
use magnetar::{prepare_ecdsa_p256, prove_magnetar};

#[derive(Parser, Debug)]
struct Args {
    /// Input size (fixed at 32 bytes for ECDSA)
    #[arg(long = "input-size")]
    input_size: usize,
}

fn main() {
    let args = Args::parse();
    let prepared = prepare_ecdsa_p256(args.input_size);
    let _ = prove_magnetar(&prepared);
}
