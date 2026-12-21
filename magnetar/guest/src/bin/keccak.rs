#![no_std]
#![no_main]

extern crate alloc;

use magnetar_guest::{entrypoint, io, precompile};

entrypoint!(main);

/// Ethereum Keccak-256 (rate = 136 bytes, pad domain `0x01`, end bit `0x80`).
fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 25];
    let mut pos = 0usize;
    let rate = 136usize;
    while pos + rate <= data.len() {
        let block = &data[pos..pos + rate];
        for i in 0..17 {
            let w = u64::from_le_bytes([
                block[i * 8],
                block[i * 8 + 1],
                block[i * 8 + 2],
                block[i * 8 + 3],
                block[i * 8 + 4],
                block[i * 8 + 5],
                block[i * 8 + 6],
                block[i * 8 + 7],
            ]);
            state[i] ^= w;
        }
        precompile::keccak_f1600(&mut state);
        pos += rate;
    }
    let mut pad = [0u8; 136];
    let rem = data.len() - pos;
    pad[..rem].copy_from_slice(&data[pos..]);
    pad[rem] ^= 0x01;
    pad[rate - 1] ^= 0x80;
    for i in 0..17 {
        let w = u64::from_le_bytes([
            pad[i * 8],
            pad[i * 8 + 1],
            pad[i * 8 + 2],
            pad[i * 8 + 3],
            pad[i * 8 + 4],
            pad[i * 8 + 5],
            pad[i * 8 + 6],
            pad[i * 8 + 7],
        ]);
        state[i] ^= w;
    }
    precompile::keccak_f1600(&mut state);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..(i + 1) * 8].copy_from_slice(&state[i].to_le_bytes());
    }
    out
}

fn main() {
    let preimage = io::read_bytes();
    let digest = keccak256(&preimage);
    io::commit_digest(&digest);
}
