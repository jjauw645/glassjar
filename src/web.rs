//! Render a private, offline explorer without a server or a browser-to-shell bridge.
use crate::{inspect, packages, store};
use serde_json::json;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const TEMPLATE: &str = include_str!("dashboard.html");
const LIMIT: u64 = 4 * 1024 * 1024;

pub fn log_tail(dir: &Path) -> io::Result<(String, bool)> {
    let (mut log, _) = match packages::open_regular(&dir.join("events.log")) {
        Ok(pair) => pair,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((String::new(), false)),
        Err(e) => return Err(e),
    };
    log.lock_shared()?;
    let len = log.metadata()?.len();
    let offset = len.saturating_sub(LIMIT);
    log.seek(SeekFrom::Start(offset.saturating_sub(1)))?;
    let mut data = Vec::new();
    log.take(LIMIT + 1).read_to_end(&mut data)?;
    let start = if offset == 0 { 0 } else {
        data.iter().position(|b| *b == b'\n').map_or(data.len(), |i| i + 1)
    };
    Ok((String::from_utf8_lossy(&data[start..]).into_owned(), offset > 0))
}

fn audit(path: &Path) -> serde_json::Value {
    match inspect(path) {
        Ok(result) => json!({
            "agent": path.to_string_lossy(), "findings":result.findings,
            "files":result.files, "gaps":result.gaps
        }),
        Err(e) => json!({"agent":path.to_string_lossy(), "findings":[], "files":{},
                         "gaps":[e.to_string()]}),
    }
}

fn render(data: &serde_json::Value) -> String {
    // JSON inside a script element must never contain a literal closing tag.
    let safe = data.to_string().replace('<', "\\u003c");
    TEMPLATE.replacen("/*GLASSJAR_DATA*/", &safe, 1)
}

pub fn generate(paths: &[PathBuf], open: bool) -> io::Result<()> {
    let dir = store::dir()?;
    let audits: Vec<_> = paths.iter().map(|path| audit(path)).collect();
    let (log, truncated) = log_tail(&dir)?;
    let output = dir.join("dashboard.html");
    let data = json!({
        "time":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        "running":store::active(&dir)?, "selected":store::selected(&dir)?,
        "log":log, "truncated":truncated, "audits":audits,
        "binary":std::env::current_exe()?.to_string_lossy()
    });
    store::write(&dir, &output, render(&data).as_bytes())?;
    println!("Private dashboard snapshot: {}", output.display());
    if open {
        let status = std::process::Command::new("/usr/bin/xdg-open").arg(&output).status()?;
        if !status.success() {
            return Err(io::Error::other("could not open the snapshot. Open the printed file locally"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_data_cannot_end_the_script() {
        let payload = "</script><img src=x onerror=alert(1)>";
        let page = render(&json!({"log":payload}));
        assert!(!page.contains(payload));
        assert!(page.contains("\\u003c/script>"));
        assert!(page.contains("default-src 'none'"));
        assert!(!page.contains("/*GLASSJAR_DATA*/"));
    }

    #[test]
    fn tail_discards_partial_first_record() {
        let tmp = std::env::temp_dir().join(format!("lw-tail-{}", std::process::id()));
        std::fs::create_dir(&tmp).unwrap();
        let file = tmp.join("events.log");
        std::fs::write(&file, format!("{}\nlast\n", "x".repeat(LIMIT as usize))).unwrap();
        assert_eq!(log_tail(&tmp).unwrap(), ("last\n".into(), true));
        std::fs::remove_file(file).unwrap();
        std::fs::remove_dir(tmp).unwrap();
    }
}
