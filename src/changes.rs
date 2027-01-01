//! Compare only complete scans. Keep Rust baselines separate from installed monitors.
use crate::{Report, inspect};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io;
use crate::store;
use std::path::Path;

type Files = BTreeMap<String, String>;
type Indicators = BTreeSet<(String, String, String)>;

fn locations(indicators: &Indicators) -> BTreeMap<(&str, &str), BTreeSet<&str>> {
    let mut groups = BTreeMap::new();
    for (label, words, location) in indicators {
        groups.entry((label.as_str(), words.as_str()))
            .or_insert_with(BTreeSet::new).insert(location.as_str());
    }
    groups
}

fn describe(previous: &(Files, Indicators), current: &Report) -> Vec<String> {
    let mut messages = Vec::new();
    let (files, indicators) = previous;
    for (file, hash) in &current.files {
        match files.get(file) {
            None => messages.push(format!("Added file: {file:?}")),
            Some(old) if old != hash => messages.push(format!("Changed file: {file:?}")),
            _ => (),
        }
    }
    for file in files.keys().filter(|file| !current.files.contains_key(*file)) {
        messages.push(format!("Removed file: {file:?}"));
    }
    let old = locations(indicators);
    let new = locations(&current.findings);
    for (&(label, words), paths) in &new {
        let label_text = label.escape_default();
        match old.get(&(label, words)) {
            None => messages.push(format!("Added indicator: {label_text} {words:?} in {paths:?}")),
            Some(before) if before != paths => {
                messages.push(format!("Indicator location changed: {label_text} {words:?} from {before:?} to {paths:?}"));
            }
            _ => (),
        }
    }
    for (&(label, words), paths) in &old {
        if !new.contains_key(&(label, words)) {
            messages.push(format!("Removed indicator: {} {words:?} in {paths:?}", label.escape_default()));
        }
    }
    messages
}

pub fn compare(path: &Path, automatic: bool) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::other("expected absolute executable path"));
    }
    let dir = store::dir()?;
    if !automatic { crate::retention::maintain(&dir)?; }
    // Serialize the scan as well as the write so an older scan cannot overwrite a new one.
    let lock = File::open(&dir)?;
    lock.lock()?;
    if automatic && !store::selected(&dir)?.contains(path) {
        return Ok(());
    }
    let key: String = Sha256::digest(path.as_os_str().as_encoded_bytes())
        .iter().map(|b| format!("{b:02x}")).collect();
    let baseline = dir.join(format!("{key}.json"));
    let previous: Option<(Files, Indicators)> = match crate::packages::open_regular(&baseline) {
        Ok((file, _)) => Some(serde_json::from_reader(file)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let report = inspect(path)?;
    if !automatic {
        super::display(path, &report);
    }
    if !report.gaps.is_empty() {
        return Err(io::Error::other(format!("Baseline unchanged. Incomplete: {:?}", report.gaps.first())));
    }
    let messages = match previous {
        Some(old) => describe(&old, &report),
        None => {
            let mut rows = vec!["Baseline recorded".to_string()];
            for (name, words, location) in &report.findings {
                rows.push(format!("Found {name}: {words} in {location:?}"));
            }
            rows
        }
    };
    if messages.is_empty() {
        if !automatic { println!("No changes since the last complete scan."); }
        return Ok(());
    }
    for message in messages {
        store::event(&dir, path, "SCAN", &message)?;
    }
    store::write(&dir, &baseline, &serde_json::to_vec(&(&report.files, &report.findings))?)
}
