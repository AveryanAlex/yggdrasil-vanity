use std::env;

fn main() {
    println!("cargo:rerun-if-changed=metal/backend.m");
    if env::var("TARGET").as_deref() != Ok("aarch64-apple-darwin") {
        return;
    }
    cc::Build::new()
        .file("metal/backend.m")
        .flag("-fobjc-arc")
        .compile("ygg_metal");
    println!("cargo:rustc-link-lib=framework=Metal");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=objc");
}
