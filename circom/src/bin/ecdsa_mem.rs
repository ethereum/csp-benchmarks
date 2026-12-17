use circom::{
    PreparedProver,
    ecdsa::{prepare, prove},
};
use clap::Parser;

#[derive(Parser, Debug)]
struct Args {
    /// Input size parameter
    #[arg(long)]
    input_size: usize,
}

fn main() {
    let args = Args::parse();

    ecdsa_mem(args.input_size);
}

fn ecdsa_mem(input_size: usize) {
    let (witness_fn, input_str, zkey_path) = prepare(input_size);
    let prover = PreparedProver::load(&zkey_path).expect("Unable to load the zkey");
    let _ = prove(witness_fn, input_str, &prover);
}
