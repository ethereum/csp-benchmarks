use std::path::Path;

fn main() {
    for sz in [2, 4, 8, 12, 16] {
        witnesscalc_adapter::build_and_link(&format!("../circom/circuits/poseidon/poseidon_{sz}"));
    }
    for sz in [128, 256, 512, 1024, 2048] {
        witnesscalc_adapter::build_and_link(&format!("../circom/circuits/sha256/sha256_{sz}"));
        witnesscalc_adapter::build_and_link(&format!("../circom/circuits/keccak/keccak_{sz}"));
    }
    if let Ok(out_dir) = std::env::var("OUT_DIR") {
        let lib_dir = Path::new(&out_dir)
            .join("witnesscalc")
            .join("package")
            .join("lib");
        if lib_dir.exists() {
            println!("cargo:rustc-link-arg=-Wl,-rpath,{}", lib_dir.display());
        }
    }
}
