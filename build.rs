use std::{env, fs, path::PathBuf, process::Command};

fn find_rc() -> PathBuf {
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    if let Ok(entries) = fs::read_dir(&kits) {
        let mut versions: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path().join("x64").join("rc.exe"))
            .filter(|p| p.is_file())
            .collect();
        versions.sort();
        if let Some(newest) = versions.pop() {
            return newest;
        }
    }
    PathBuf::from("rc.exe")
}

fn main() {
    println!("cargo:rerun-if-changed=assets/serra.ico");
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    let dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let icon = fs::canonicalize("assets/serra.ico").unwrap();
    let rc = dir.join("app.rc");
    fs::write(
        &rc,
        format!(
            "1 ICON \"{}\"\n",
            icon.display()
                .to_string()
                .trim_start_matches(r"\\?\")
                .replace('\\', "/")
        ),
    )
    .unwrap();
    let res = dir.join("app.res");
    let rc_exe = find_rc();
    assert!(Command::new(&rc_exe)
        .arg("/nologo")
        .arg(format!("/fo{}", res.display()))
        .arg(rc)
        .status()
        .expect("Windows SDK rc.exe")
        .success());
    println!("cargo:rustc-link-arg={}", res.display());
}
