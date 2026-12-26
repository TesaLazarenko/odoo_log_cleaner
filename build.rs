//! Builds the tables of translations from `locales/*.po`.

#[path = "build/po.rs"]
mod po;

use std::error::Error;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=locales");
    let files = fs::read_dir("locales")?.map(|entry| entry.map(|entry| entry.path()));
    let mut files: Vec<PathBuf> = files.collect::<Result<_, _>>()?;
    files.retain(|path| path.extension().is_some_and(|extension| extension == "po"));
    files.sort();
    let mut code = String::from("static CATALOGUES: &[Catalogue] = &[\n");
    for path in &files {
        let wrong = |error: String| format!("{}: {error}", path.display());
        let text = fs::read_to_string(path).map_err(|error| wrong(error.to_string()))?;
        let texts = po::parse(&text).map_err(wrong)?;
        let title = texts
            .get("English")
            .ok_or_else(|| wrong("translate \"English\" as the name of the language".to_owned()))?;
        let name = path.file_stem().unwrap_or_default().display().to_string();
        let texts: Vec<_> = texts.iter().collect();
        writeln!(
            code,
            "Catalogue {{ code: {name:?}, title: {title:?}, texts: &{texts:?} }},"
        )?;
    }
    code.push_str("];\n");
    let folder = env::var_os("OUT_DIR").ok_or("no OUT_DIR")?;
    Ok(fs::write(Path::new(&folder).join("catalogues.rs"), code)?)
}
