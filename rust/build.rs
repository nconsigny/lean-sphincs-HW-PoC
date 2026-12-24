use std::{env, path::PathBuf};

const CFLAGS: &[&str] = &[
    "--sysroot=/usr/lib/arm-none-eabi",
    "-Oz",
    "-g0",
    "-fomit-frame-pointer",
    "-momit-leaf-frame-pointer",
    "-fno-common",
    "-std=gnu99",
    "-Wall",
    "-Wextra",
    "-Wvla",
    "-Wundef",
    "-Wshadow",
    "-fdata-sections",
    "-ffunction-sections",
    "-funsigned-char",
    "-fshort-enums",
    "-mno-unaligned-access",
    "-fropi",
    "-fno-jump-tables",
    "-fstack-protector-strong",
    "-msoft-float",
    "-frwpi",
    "--target=arm-none-eabi",
    "-mcpu=cortex-m35p+nodsp",
    "-mlittle-endian",
    "-mthumb",
    "-O3",
];

// The C app's command for a .S file (the same log).
const ASFLAGS: &[&str] = &[
    "--target=arm-none-eabi",
    "-fstack-protector-strong",
    "-Wno-unused-command-line-argument",
    "-mcpu=cortex-m35p+nodsp",
    "-mlittle-endian",
    "-mthumb",
];

fn main() {
    println!("cargo:rerun-if-changed=../build.rs");
    println!("cargo:rerun-if-changed=../engine");
    println!("cargo:rerun-if-changed=Cargo.toml");
    println!("cargo:rustc-check-cfg=cfg(scheme_144)");
    let target = env::var("CARGO_CFG_LEDGER_DEVICE")
        .or_else(|_| env::var("CARGO_CFG_TARGET_OS"))
        .expect("Ledger target");
    let headers = match target.as_str() {
        "nanosplus" => "nanos2",
        "nanox" | "stax" | "flex" => &target,
        _ => panic!("unsupported target {target}"),
    };
    let cpu = if target == "nanox" {
        "-mcpu=cortex-m3"
    } else {
        "-mcpu=cortex-m35p+nodsp"
    };
    // Two packages share this script: the app, and app-144, the same app over the earlier 144-bit scheme, which is
    // built for the emulator only.
    let scheme_144 = env::var("CARGO_PKG_NAME").as_deref() == Ok("leansphincs-144");
    let (prefix, scheme) = if scheme_144 {
        ("19539'/60'/345915949'", "../engine/scheme-144")
    } else {
        ("44'/1272979177'", "../engine/scheme")
    };
    let manifest = std::fs::read_to_string("Cargo.toml").expect("manifest");
    assert!(manifest
        .lines()
        .any(|l| l == format!("path = [\"{prefix}\"]")));
    let defines = [
        ("LSF_TEST_MODE", "0"),
        ("LSF_SEED_STORED", "0"),
        ("LSF_SLIP10", "1"),
        ("LSF_FAULT_HOOK", "0"),
        ("KECCAK_PERM", "2"),
    ];
    if scheme_144 {
        println!("cargo:rustc-cfg=scheme_144");
    }
    let mut c = cc::Build::new();
    c.compiler("clang")
        .no_default_flags(true)
        .warnings(true)
        .cargo_metadata(true);
    for f in CFLAGS {
        c.flag(if f.starts_with("-mcpu=") { cpu } else { f });
    }
    for &(k, v) in &defines {
        c.define(k, Some(v));
    }
    c.flag("-Werror");
    c.flag("-fstack-usage"); // a .su file per object (frame sizes), no effect on the code
    c.include("../engine")
        .include(scheme)
        .file("../engine/keccak.c")
        .file(format!("{scheme}/lsf.c"))
        .file("../engine/lsf_dev.c");
    c.compile("lsfengine");

    let mut a = cc::Build::new();
    a.compiler("clang").no_default_flags(true).warnings(true);
    for f in ASFLAGS {
        a.flag(if f.starts_with("-mcpu=") { cpu } else { f });
    }
    a.flag("-Werror");
    a.file("../engine/keccak_v2_thumb2.S")
        .file("../engine/keccak_rc.S");
    a.compile("lsfkeccak");

    // The platform shim: compiled with the C SDK's headers (the checkout LEDGER_SDK_PATH names, as the sys crate
    // takes it), the same flag list as the SDK's own C files, and the HAVE_* words of the SDK's Makefile.conf.cx.
    println!("cargo:rerun-if-changed=../shim");
    println!("cargo:rerun-if-env-changed=LEDGER_SDK_PATH");
    println!("cargo:rerun-if-env-changed=NANOSP_SDK");
    let sdk = PathBuf::from(
        env::var("LEDGER_SDK_PATH")
            .or_else(|_| env::var("NANOSP_SDK"))
            .expect("LEDGER_SDK_PATH or NANOSP_SDK must name a C SDK checkout"),
    );
    let mut s = cc::Build::new();
    s.compiler("clang").no_default_flags(true).warnings(true);
    for f in CFLAGS {
        if *f != "-O3" {
            s.flag(if f.starts_with("-mcpu=") { cpu } else { f });
        }
    }
    for &(k, v) in &defines {
        s.define(k, Some(v));
    }
    let cx = std::fs::read_to_string(sdk.join("Makefile.conf.cx")).expect("Makefile.conf.cx");
    for w in cx
        .lines()
        .filter(|l| !l.starts_with('#'))
        .flat_map(|l| l.split_whitespace())
    {
        if w.starts_with("HAVE") {
            s.define(w, None);
        }
    }
    s.include(sdk.join("include"))
        .include(sdk.join("lib_cxng/include"))
        .include(sdk.join("target").join(headers).join("include"))
        .include("../engine")
        .include(scheme);
    s.flag("-Werror").flag("-fstack-usage");
    s.file("../shim/lsf_platform.c");
    s.compile("lsfshim");

    // The interface, as the engine's own headers define it.
    let mut b = bindgen::builder()
        .header("../shim/ffi.h")
        .clang_arg("-I../engine")
        .clang_arg(format!("-I{scheme}"))
        .use_core()
        .prepend_enum_name(false)
        .generate_comments(false)
        .derive_default(false)
        .layout_tests(true)
        .allowlist_function("lsf_dev_.*")
        .allowlist_function("lsf_frame")
        .allowlist_function("keccak_setup")
        .allowlist_function("keccak_permute")
        .allowlist_type("lsf_dev_t")
        .allowlist_var("LSF_.*")
        .allowlist_var("g_lsf_perms")
        .clang_arg("--target=arm-none-eabi")
        .clang_arg(cpu)
        .clang_arg("-mthumb")
        .clang_arg("-fshort-enums")
        .clang_arg("-funsigned-char")
        .clang_arg("--sysroot=/usr/lib/arm-none-eabi");
    for &(k, v) in &defines {
        b = b.clang_arg(format!("-D{k}={v}"));
    }
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    b.generate()
        .expect("bindgen on ../shim/ffi.h")
        .write_to_file(out.join("lsf_bindings.rs"))
        .expect("write bindings");
}
