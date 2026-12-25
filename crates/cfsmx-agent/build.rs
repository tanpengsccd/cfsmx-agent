//! Build-time metadata capture for `cfsmx-agent version`.

use std::process::Command;

fn main() {
    let sha = std::env::var("CFSMX_GIT_SHA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short=12", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        })
        .unwrap_or_else(|| "unknown".to_owned());

    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown".to_owned());
    println!("cargo:rustc-env=CFSMX_GIT_SHA={sha}");
    println!("cargo:rustc-env=CFSMX_BUILD_TARGET={target}");
    println!("cargo:rerun-if-env-changed=CFSMX_GIT_SHA");
}
