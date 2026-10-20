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
    let status = std::process::Command::new("clang")
        .args([
            "-O2",
            "-g",
            "-target",
            target,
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
