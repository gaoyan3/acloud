use std::{env, path::PathBuf, process::Command};
fn main() {
    if env::var_os("CARGO_FEATURE_CONTROL").is_none() { return; }
    println!("cargo:rerun-if-changed=native/binlog.c");
    println!("cargo:rerun-if-env-changed=POLICY_MARIADB_INCLUDE");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=AR");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let object = out.join("policy_binlog.o");
    let mut cc = Command::new(env::var_os("CC").unwrap_or_else(|| "cc".into()));
    if let Some(dir) = env::var_os("POLICY_MARIADB_INCLUDE") {
        cc.arg("-I").arg(dir);
    } else {
        let r = Command::new("pkg-config").args(["--cflags", "libmariadb"]).output()
            .expect("pkg-config is required; install MariaDB Connector/C development headers");
        assert!(r.status.success(), "MariaDB Connector/C headers missing; install libmariadb-dev or set POLICY_MARIADB_INCLUDE");
        cc.args(String::from_utf8(r.stdout).unwrap().split_ascii_whitespace());
    }
    assert!(cc.args(["-std=c11", "-fPIC", "-Wall", "-Wextra", "-c", "native/binlog.c", "-o"])
        .arg(&object).status().unwrap().success());
    assert!(Command::new(env::var_os("AR").unwrap_or_else(|| "ar".into()))
        .arg("crs").arg(out.join("libpolicy_binlog.a")).arg(object).status().unwrap().success());
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=policy_binlog");
}
