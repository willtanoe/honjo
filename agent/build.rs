fn main() {
    println!("cargo:rerun-if-env-changed=HONJO_JOB_PUBKEY");
    println!("cargo:rerun-if-env-changed=HONJO_RELEASE_PUBKEY");
    println!("cargo::rustc-check-cfg=cfg(honjo_missing_job_pubkey)");
    println!("cargo::rustc-check-cfg=cfg(honjo_missing_release_pubkey)");

    if std::env::var("PROFILE").as_deref() == Ok("release") {
        if std::env::var_os("HONJO_JOB_PUBKEY").is_none() {
            println!("cargo:rustc-cfg=honjo_missing_job_pubkey");
        }
        if std::env::var_os("HONJO_RELEASE_PUBKEY").is_none() {
            println!("cargo:rustc-cfg=honjo_missing_release_pubkey");
        }
    }
}
