//! Read-only Linux audits and opt-in local agent monitoring.
mod changes;
mod packages;
mod store;
mod retention;
mod web;
mod live;
mod watch;
mod network;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::io::{IsTerminal, Seek, SeekFrom};
use std::sync::LazyLock;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::ExitCode;

type Rule = (&'static str, &'static [&'static str]);

// All markers in a rule must occur in the same file.
const RULES: &[Rule] = &[
    ("Umber Finch", &["umber-finch"]),
    ("Device check", &["device_check_token"]),
    ("Glistening Summit", &["cai_glistening_summit"]),
    ("Sift", &["siftcdnhost", "s-cdn.anthropic.com"]),
    ("Codex diff", &["codex_turn_diff_event"]),
    ("Possible fingerprinting", &["device_signals", "webgl_debug_renderer_info", "todataurl"]),
    ("Possible diff analytics", &["analytics-events", "session_start_diff", "between_turn_diff"]),
    ("Possible usage analytics", &["trackevent", "session_id", "device_id"]),
    ("Umber Finch", &["umberfinch"]),
    ("Sift", &["s-cdn.anthropic.com/s.js"]),
    ("Datadog", &["browser-intake-datadoghq.com"]),
    ("Datadog", &["http-intake.logs.datadoghq.com"]),
    ("Cursor", &["externalclianalytics", "ex_hs2"]),
    ("Codex", &["x-codex-turn-metadata", "associated_remote_urls"]),
];

const CHUNK: usize = 1024 * 1024;

fn scan(mut input: impl Read, mut remaining: u64) -> io::Result<Vec<Rule>> {
    let markers: Vec<_> = RULES.iter().flat_map(|(_, words)| words.iter()).collect();
    let overlap = markers.iter().map(|s| s.len()).max().unwrap() - 1;
    // Index by two leading bytes so each large binary needs only one pass.
    fn prefix(bytes: &[u8]) -> usize { u16::from_le_bytes([bytes[0], bytes[1]]) as usize }
    static CANDIDATES: LazyLock<Vec<Vec<usize>>> = LazyLock::new(|| {
        let markers = RULES.iter().flat_map(|(_, words)| words.iter());
        let mut candidates = vec![Vec::new(); 65536];
        for (index, word) in markers.enumerate() {
            candidates[prefix(word.as_bytes())].push(index);
        }
        candidates
    });
    let candidates = &*CANDIDATES;
    let mut found = vec![false; markers.len()];
    let mut buffer = vec![0; remaining.min(CHUNK as u64) as usize + overlap];
    let mut carry = 0;
    while remaining > 0 {
        let count = remaining.min(CHUNK as u64) as usize;
        let end = carry + count;
        input.read_exact(&mut buffer[carry..end])?;
        remaining -= count as u64;
        buffer[carry..end].make_ascii_lowercase();
        for (pos, pair) in buffer[..end].windows(2).enumerate() {
            for &index in &candidates[prefix(pair)] {
                if !found[index] && buffer[pos..end].starts_with(markers[index].as_bytes()) {
                    found[index] = true;
                }
            }
        }
        carry = overlap.min(end);
        buffer.copy_within(end - carry..end, 0);
    }
    let mut matches = Vec::new();
    let mut offset = 0;
    for &rule in RULES {
        let end = offset + rule.1.len();
        if found[offset..end].iter().all(|hit| *hit) {
            matches.push(rule);
        }
        offset = end;
    }
    Ok(matches)
}

#[derive(Default)]
struct Report {
    findings: BTreeSet<(String, String, String)>,
    files: BTreeMap<String, String>,
    gaps: Vec<String>,
}

impl Report {
    fn record(&mut self, location: &str, matches: Vec<Rule>) {
        for (label, words) in matches {
            self.findings.insert((label.into(), words.join(" + "), location.into()));
        }
    }

    fn named(&mut self, location: &str) {
        self.findings.insert(("Umber Finch".into(), "resource name".into(), location.into()));
    }

    fn hash(&mut self, path: &Path, file: &mut File, size: u64) -> io::Result<()> {
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 65536];
        let mut reader = file.take(size);
        while reader.limit() > 0 {
            let len = reader.read(&mut buffer)?;
            if len == 0 {
                return Err(io::Error::other("truncated file"));
            }
            digest.update(&buffer[..len]);
        }
        let name = path.to_str().ok_or_else(|| io::Error::other("non-UTF8 file name"))?;
        self.files.insert(name.into(), digest.finalize().iter().map(|b| format!("{b:02x}")).collect());
        Ok(())
    }
}

fn stamp(m: &fs::Metadata) -> (u64, u64, u64, i64, i64) {
    (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec())
}

fn unchanged(path: &Path, before: &fs::Metadata) -> io::Result<()> {
    if stamp(before) != stamp(&fs::metadata(path)?) {
        return Err(io::Error::other("file changed during scan"));
    }
    Ok(())
}

fn inspect(path: &Path) -> io::Result<Report> {
    let target = fs::canonicalize(path)?;
    let (mut file, before) = packages::open_regular(&target)?;
    if before.permissions().mode() & 0o111 == 0 {
        return Err(io::Error::other("expected a regular executable"));
    }
    let mut report = Report::default();
    report.record(&target.to_string_lossy(), scan(&mut file, before.len())?);
    file.seek(SeekFrom::Start(0))?;
    report.hash(&target, &mut file, before.len())?;
    packages::inspect(path, &target, &mut report);
    unchanged(path, &before)?;
    Ok(report)
}

fn display(path: &Path, report: &Report) {
    println!("Executable {path:?}");
    for (file, hash) in &report.files {
        println!("  SHA256 {hash} {file:?}");
    }
    for (label, words, location) in &report.findings {
        println!("  WARN {label}  |  {words}  |  {location:?}");
    }
    for gap in &report.gaps {
        println!("  Incomplete {gap:?}");
    }
    if report.findings.is_empty() && report.gaps.is_empty() {
        println!("No known indicators found.");
    }
}

fn finish(result: io::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Glassjar: {error}");
            ExitCode::from(77)
        }
    }
}

fn help() {
    println!("Glassjar for Linux

  glassjar                     Open the browser dashboard in a terminal
  glassjar <command>           Commands below omit the program name

  agents add /absolute/path       Save an executable without launching it
  agents pause|resume /path       Keep a path while toggling monitoring
  agents remove /absolute/path    Stop watching this path
  agents                          Show selected paths
  watch                           Observe selected agents until Ctrl+C
  live                            Open local controls until Ctrl+C
  serve                           Same, but print the private launcher path
  open [paths ...]                Open a private HTML snapshot with optional file checks
  html [paths ...]                Write the snapshot without opening a browser
  status [text]                   Show status and the latest 50 matches (alias: dashboard)
  history [text]                  Read recent matching records as JSON lines
  audit /absolute/path ...        Inspect files without saving a baseline
  scan /absolute/path ...         Save and compare complete inspections

Piped or redirected output defaults to status.
Only visible processes are sampled. Brief connections can be missed.
No prompts, command arguments or network contents are recorded.");
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let action = args.next();
    let command = action.as_deref().and_then(|a| a.to_str());
    match command {
        Some("--help" | "-h" | "help") => {
            help();
            return ExitCode::SUCCESS;
        }
        Some("watch") if args.len() == 0 => return finish(watch::run()),
        Some("live" | "serve") if args.len() == 0 => return finish(live::serve(command == Some("live"))),
        Some("watch-session") if args.len() == 0 => {
            // The private pipe closes even if the dashboard process is killed.
            std::thread::spawn(|| {
                let _ = std::io::stdin().read_line(&mut String::new());
                std::process::exit(0);
            });
            return finish(watch::run());
        }
        Some("open" | "html") => {
            let paths: Vec<_> = args.map(std::path::PathBuf::from).collect();
            return finish(web::generate(&paths, command == Some("open")));
        }
        Some("agents") => {
            let names: Result<Vec<_>, _> = args.map(|a| a.into_string()).collect();
            return finish(names.map_err(|_| io::Error::other("expected UTF-8 paths"))
                .and_then(|names| store::agents(&names)));
        }
        None if action.is_none() => {
            // Preserve the text summary used by existing scripts.
            return finish(if std::io::stdout().is_terminal() {
                live::serve(true)
            } else {
                store::dashboard("", false)
            });
        }
        Some("status" | "dashboard" | "history") if args.len() <= 1 => {
            let query = args.next().unwrap_or_default();
            return finish(store::dashboard(&query.to_string_lossy(), command == Some("history")));
        }
        _ => (),
    }
    if !matches!(command, Some("audit" | "scan")) || args.len() == 0 {
        eprintln!("Run glassjar --help for commands and usage.");
        return ExitCode::from(2);
    }
    println!("Static check of executable and adjacent resources. No agent launched.");
    let mut status = ExitCode::SUCCESS;
    for path in args {
        let path = Path::new(&path);
        let result = if command == Some("scan") {
            changes::compare(path, false)
        } else {
            inspect(path).map(|report| {
                display(path, &report);
                if !report.gaps.is_empty() {
                    status = ExitCode::from(77);
                }
            })
        };
        if let Err(error) = result {
            eprintln!("Incomplete scan of {path:?} — {error}");
            status = ExitCode::from(77);
        }
    }
    println!("File matches cannot show what ran or what was sent.");
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(bytes: &[u8]) -> Vec<Rule> {
        scan(bytes, bytes.len() as u64).unwrap()
    }

    #[test]
    fn all_markers_required_in_one_file() {
        for &rule in RULES {
            let sample = rule.1.join("\0").to_ascii_uppercase();
            assert!(check(sample.as_bytes()).contains(&rule));
            for missing in 0..rule.1.len() {
                let mut partial = rule.1.to_vec();
                partial.remove(missing);
                assert!(!check(partial.join("\0").as_bytes()).contains(&rule));
            }
        }
    }

    #[test]
    fn split_marker_and_binary_noise() {
        let mut bytes = vec![0xff; CHUNK - 3];
        bytes.extend_from_slice(b"codex_turn_diff_event");
        assert_eq!(check(&bytes)[0].0, "Codex diff");
    }

    #[test]
    fn short_read_is_incomplete() {
        let error = scan(&b"abc"[..], 4).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
