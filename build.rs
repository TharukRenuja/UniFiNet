#![allow(non_snake_case)]
fn main() {
    println!("cargo:rerun-if-changed=native/linux/observe.bpf.c");
    println!("cargo:rerun-if-changed=native/linux/counters.h");
    println!("cargo:rerun-if-changed=native/linux/ipv6.h");
    if std::env::var_os("CARGO_FEATURE_TRAFFICOBSERVE").is_none()
        || std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux")
    {
        return;
    }
    let output =
        std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("observe.bpf.o");
    let target = if std::env::var("CARGO_CFG_TARGET_ENDIAN").as_deref() == Ok("little") {
        "bpfel"
    } else {
        "bpfeb"
    };
    let mut compiler = std::process::Command::new("clang");
    // Debian keeps target UAPI asm headers outside the generic include directory.
    if let Some(tuple) = multiarchTuple(&std::env::var("CARGO_CFG_TARGET_ARCH").unwrap()) {
        let include = std::path::PathBuf::from("/usr/include").join(tuple);
        if include.join("asm/types.h").is_file() {
            compiler.arg("-isystem").arg(include);
        }
    }
    let status = compiler
        .args([
            "-O2",
            "-g",
            "-target",
            target,
            "-mcpu=v3",
            "-Wall",
            "-Werror",
            "-c",
            "native/linux/observe.bpf.c",
            "-o",
        ])
        .arg(output)
        .status()
        .expect("trafficObserve requires clang with a BPF backend and libbpf headers");
    assert!(
        status.success(),
        "trafficObserve kernel asset compilation failed"
    );
}

fn multiarchTuple(architecture: &str) -> Option<&'static str> {
    match architecture {
        "x86_64" => Some("x86_64-linux-gnu"),
        "aarch64" => Some("aarch64-linux-gnu"),
        _ => None,
    }
}

#[cfg(test)]
mod checks {
    #[test]
    fn uapiHeadersFollowTargetArchitecture() {
        assert_eq!(super::multiarchTuple("x86_64"), Some("x86_64-linux-gnu"));
        assert_eq!(super::multiarchTuple("aarch64"), Some("aarch64-linux-gnu"));
        assert_eq!(super::multiarchTuple("unknown"), None);
    }
}
