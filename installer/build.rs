use flate2::write::GzEncoder;
use flate2::Compression;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const PAYLOAD: [&str; 4] = ["dwarpal.exe", "dwarpal-ui.exe", "dwarpal-amsi.dll", "dwarpal-amsi32.dll"];

fn rc_path(p: &Path) -> String {
    p.display().to_string().replace('\\', "\\\\")
}

fn pack(source: Option<PathBuf>, out: &Path) {
    for name in PAYLOAD {
        let dest = out.join(format!("{name}.gz"));
        let Some(dir) = &source else {
            fs::write(&dest, []).unwrap();
            continue;
        };
        let file = dir.join(name);
        println!("cargo:rerun-if-changed={}", file.display());
        let data = fs::read(&file).unwrap_or_else(|e| panic!("reading payload {}: {e}", file.display()));
        let mut encoder = GzEncoder::new(Vec::with_capacity(data.len() / 2), Compression::best());
        encoder.write_all(&data).unwrap();
        fs::write(&dest, encoder.finish().unwrap()).unwrap();
    }
}

fn resources(out: &Path) {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let icon = manifest_dir.join("..").join("ui").join("assets").join("dwarpal.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    let version = env::var("CARGO_PKG_VERSION").unwrap();
    let v: Vec<&str> = version.split('.').collect();
    let numeric = format!("{},{},{},0", v[0], v[1], v[2].split('-').next().unwrap_or("0"));
    let manifest = out.join("dwarpal-setup.manifest");
    fs::write(
        &manifest,
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity type="win32" name="Dwarpal.Setup" version="1.0.0.0"/>
  <dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></requestedPrivileges></security></trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application><supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/></application></compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
    <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
    <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
  </windowsSettings></application>
</assembly>"#,
    )
    .unwrap();
    let rc = format!(
        r#"1 ICON "{icon}"
1 24 "{manifest}"
1 VERSIONINFO
FILEVERSION {numeric}
PRODUCTVERSION {numeric}
FILEOS 0x40004L
FILETYPE 0x1L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Dwarpal"
      VALUE "FileDescription", "Dwarpal Setup"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "dwarpal-setup"
      VALUE "OriginalFilename", "dwarpal-setup.exe"
      VALUE "ProductName", "Dwarpal"
      VALUE "ProductVersion", "{version}"
      VALUE "LegalCopyright", "MIT License"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        icon = rc_path(&icon),
        manifest = rc_path(&manifest),
    );
    let rc_file = out.join("dwarpal-setup.rc");
    fs::write(&rc_file, rc).unwrap();
    embed_resource::compile_for(&rc_file, ["dwarpal-setup"], embed_resource::NONE).manifest_required().unwrap();
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=DWARPAL_PAYLOAD_DIR");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let source = env::var_os("DWARPAL_PAYLOAD_DIR").filter(|v| !v.is_empty()).map(PathBuf::from);
    pack(source, &out);
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        resources(&out);
    }
}
