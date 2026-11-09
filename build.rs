#![allow(non_snake_case)]
fn main() {
    println!("cargo:rerun-if-changed=native/macos/protocols.h");
    println!("cargo:rerun-if-changed=native/macos/protocols.m");
    if std::env::var_os("CARGO_FEATURE_MACOSXPC").is_some()
        && std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
    {
        compileXpcProtocols();
    }
    println!("cargo:rerun-if-changed=native/linux/observe.bpf.c");
    println!("cargo:rerun-if-changed=native/linux/counters.h");
    println!("cargo:rerun-if-changed=native/linux/ipv6.h");
    println!("cargo:rerun-if-changed=native/linux/executions.bpf.c");
    println!("cargo:rerun-if-changed=native/linux/executions.h");
    println!("cargo:rerun-if-changed=native/linux/bindings.bpf.c");
    println!("cargo:rerun-if-changed=native/linux/bindings.h");
    if std::env::var_os("CARGO_FEATURE_TRAFFICOBSERVE").is_none()
        || std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux")
    {
        return;
    }
    for name in ["observe", "executions"] {
        compileBpf(name);
    }
    if std::env::var_os("CARGO_FEATURE_PROCESSINFO").is_some() {
        compileBpf("bindings");
    }
}

fn compileBpf(name: &str) {
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap())
        .join(format!("{name}.bpf.o"));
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
            "-O2", "-g", "-target", target, "-mcpu=v3", "-Wall", "-Werror", "-c",
        ])
        .arg(format!("native/linux/{name}.bpf.c"))
        .arg("-o")
        .arg(output)
        .status()
        .expect("trafficObserve requires clang with a BPF backend and libbpf headers");
    assert!(
        status.success(),
        "trafficObserve {name} kernel asset compilation failed"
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

fn compileXpcProtocols() {
    let output = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let object = output.join("protocols.o");
    let archive = output.join("libunifinetXpc.a");
    let target = std::env::var("TARGET").unwrap();
    let minimum = if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64") {
        "-mmacosx-version-min=11.0"
    } else {
        "-mmacosx-version-min=10.15"
    };
    let status = std::process::Command::new("xcrun")
        .args([
            "--sdk",
            "macosx",
            "clang",
            "-target",
            &target,
            minimum,
            "-fobjc-arc",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            "native/macos/protocols.m",
            "-o",
        ])
        .arg(&object)
        .status()
        .expect("macosXpc requires the Apple SDK and xcrun clang");
    assert!(status.success(), "XPC protocol metadata compilation failed");
    let status = std::process::Command::new("xcrun")
        .args(["--sdk", "macosx", "ar", "crs"])
        .arg(&archive)
        .arg(&object)
        .status()
        .expect("macosXpc requires xcrun ar");
    assert!(status.success(), "XPC protocol metadata archiving failed");
    println!("cargo:rustc-link-search=native={}", output.display());
    println!("cargo:rustc-link-lib=static=unifinetXpc");
}
