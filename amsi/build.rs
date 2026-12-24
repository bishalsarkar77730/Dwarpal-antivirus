use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    println!("cargo:rustc-cdylib-link-arg=/EXPORT:DllGetClassObject,PRIVATE");
    println!("cargo:rustc-cdylib-link-arg=/EXPORT:DllCanUnloadNow,PRIVATE");
    let version = env::var("CARGO_PKG_VERSION").unwrap();
    let v: Vec<&str> = version.split('.').collect();
    let numeric = format!("{},{},{},0", v[0], v[1], v[2].split('-').next().unwrap_or("0"));
    let rc = format!(
        r#"1 VERSIONINFO
FILEVERSION {numeric}
PRODUCTVERSION {numeric}
FILEOS 0x40004L
FILETYPE 0x2L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "Dwarpal"
      VALUE "FileDescription", "Dwarpal script scanner"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "dwarpal-amsi"
      VALUE "OriginalFilename", "dwarpal-amsi.dll"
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
"#
    );
    let file = PathBuf::from(env::var("OUT_DIR").unwrap()).join("dwarpal-amsi.rc");
    fs::write(&file, rc).unwrap();
    embed_resource::compile_for_cdylib(&file, embed_resource::NONE).manifest_optional().unwrap();
}
