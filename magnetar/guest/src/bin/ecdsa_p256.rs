#![no_std]
#![no_main]

extern crate alloc;

use magnetar_guest::ec::{from_be_bytes, p256, U256};
use magnetar_guest::{entrypoint, io, precompile};

entrypoint!(main);

fn read_32() -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        let w = io::read_u64();
        out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn read_u256_le() -> U256 {
    [io::read_u64(), io::read_u64(), io::read_u64(), io::read_u64()]
}

fn main() {
    let mode = io::read_u64();
    let msg_hash = read_32();
    let pk_x = read_32();
    let pk_y = read_32();
    let r = read_32();
    let s = read_32();
    let pubkey = p256::AffinePoint::new(from_be_bytes(&pk_x), from_be_bytes(&pk_y));

    let ok = if mode == 1 {
        p256::ecdsa_verify_prehashed_with_hints(&msg_hash, &r, &s, &pubkey, &mut read_u256_le)
    } else {
        p256::ecdsa_verify_prehashed(&msg_hash, &r, &s, &pubkey)
    };
    assert!(ok, "P-256 ECDSA verification failed");

    let mut pub_buf = [0u8; 96];
    pub_buf[0..32].copy_from_slice(&msg_hash);
    pub_buf[32..64].copy_from_slice(&pk_x);
    pub_buf[64..96].copy_from_slice(&pk_y);
    let digest = precompile::sha256(&pub_buf);
    io::commit_digest(&digest);
}
