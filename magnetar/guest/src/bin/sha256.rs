#![no_std]
#![no_main]

extern crate alloc;

use magnetar_guest::{entrypoint, io, precompile};

entrypoint!(main);

fn main() {
    let preimage = io::read_bytes();
    let digest = precompile::sha256(&preimage);
    io::commit_digest(&digest);
}
