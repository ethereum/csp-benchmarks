#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use magnetar_guest::ec::{to_be_bytes, U256};
use magnetar_guest::{entrypoint, io, poseidon};

entrypoint!(main);

fn main() {
    let n = io::read_u64() as usize;
    let mut inputs: Vec<U256> = Vec::with_capacity(n);
    for _ in 0..n {
        inputs.push([io::read_u64(), io::read_u64(), io::read_u64(), io::read_u64()]);
    }
    let out = poseidon::poseidon2_hash_fr(&inputs);
    io::commit_digest(&to_be_bytes(out));
}
