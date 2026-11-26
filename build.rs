use std::{env, fs, path::PathBuf};

// std-only icon drawing shared with the app (src/icon.rs)
#[allow(dead_code)]
mod icon {
    include!("src/icon.rs");
}

const MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity type="win32" name="EasyDpi" version="1.0.0.0"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">
    <security>
      <requestedPrivileges>
        <!-- WinDivert loads a kernel driver, so the app needs admin rights -->
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"
        processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
</assembly>
"#;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/icon.rs");
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=assets/WinDivert64.sys");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    // Use assets/app.ico if you provide one, otherwise the generated placeholder.
    let custom = manifest_dir.join("assets/app.ico");
    let ico_path = if custom.exists() {
        custom
    } else {
        let p = out_dir.join("app.ico");
        fs::write(&p, icon::ico(&[16, 20, 24, 32, 40, 48, 64, 256], true)).expect("write placeholder icon");
        p
    };

    let mut res = winresource::WindowsResource::new();
    res.set_icon(ico_path.to_str().unwrap())
        .set_manifest(MANIFEST)
        .set("ProductName", "easy-dpi")
        .set("FileDescription", "Targeted DPI bypass")
        .set("LegalCopyright", "LGPL-3.0-or-later; includes WinDivert (LGPL-3.0)");
    // Only the GUI binary gets the admin manifest, so `cargo test` still runs unelevated.
    res.compile_for("easy-dpi").expect("resource compile (needs the Windows SDK rc.exe)");
}
