use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("Cargo supplies CARGO_MANIFEST_DIR"),
    );
    let mut include = vec![manifest.join("core"), manifest.join("ml")];
    if let Some(extra) = std::env::var_os("DEP_PLANTBENCH_INCLUDE") {
        include.push(PathBuf::from(extra));
    }
    let mut ml = cc::Build::new();
    ml.cpp(true)
        .file("ml/cyclejitter_ml.cpp")
        .warnings(true)
        .extra_warnings(true)
        .std("c++17");
    for dir in &include {
        ml.include(dir);
    }
    ml.compile("cyclejitter_ml");
    let mut core = cc::Build::new();
    core.files(["core/cyclejitter_core.c", "core/cyclejitter_dissect.c"])
        .warnings(true)
        .extra_warnings(true)
        .flag_if_supported("-std=c99");
    for dir in &include {
        core.include(dir);
    }
    core.compile("cyclejitter_core");
    for file in [
        "core/cyclejitter_core.c",
        "core/cyclejitter_core.h",
        "core/cyclejitter_dissect.c",
        "core/cyclejitter_dissect.h",
        "ml/cyclejitter_ml.cpp",
        "ml/cyclejitter_ml.h",
    ] {
        println!("cargo:rerun-if-changed={file}");
    }
}
