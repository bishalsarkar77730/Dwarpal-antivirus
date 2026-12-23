use crate::plan::{docs_choice, find_on_path, measure, DOCS_BUDGET, DOCS_LIMIT};
use std::path::PathBuf;

pub fn git() -> Option<PathBuf> {
    let path = std::env::var("PATH").unwrap_or_default();
    find_on_path("git.exe", &path).or_else(|| {
        ["ProgramW6432", "ProgramFiles", "LOCALAPPDATA"]
            .iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .flat_map(|root| {
                [
                    root.join("Git").join("cmd").join("git.exe"),
                    root.join("Programs").join("Git").join("cmd").join("git.exe"),
                ]
            })
            .find(|p| p.is_file())
    })
}

pub fn documents() -> Option<PathBuf> {
    dirs::document_dir()
        .or_else(|| std::env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("Documents")))
        .filter(|p| p.is_dir())
}

pub fn documents_choice() -> (bool, String) {
    docs_choice(documents().map(|d| measure(&d, DOCS_LIMIT, DOCS_BUDGET)), DOCS_LIMIT)
}
