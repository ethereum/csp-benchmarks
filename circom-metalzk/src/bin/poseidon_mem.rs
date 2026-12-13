use circom_metalzk::{prepare_poseidon, prove};
use clap::Parser;

#[derive(Parser, Debug)]
struct Args {
    #[arg(long)]
    input_size: usize,
}

fn main() {
    let args = Args::parse();
    let prep = prepare_poseidon(args.input_size);
    let _ = prove(&prep);
}
