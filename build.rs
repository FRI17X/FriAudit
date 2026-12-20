use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=app.rc");
    match env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => {
            println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
            println!("cargo:rustc-link-arg=/MANIFESTINPUT:app.manifest");
        }
        Ok("gnu") => {
            let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("app.o");
            let status = Command::new("windres")
                .args(["-i", "app.rc", "-O", "coff", "-o"])
                .arg(&out)
                .status()
                .expect("MinGW windres required");
            assert!(status.success(), "failed to embed Windows manifest");
            println!("cargo:rustc-link-arg={}", out.display());
        }
        _ => {}
    }
}
