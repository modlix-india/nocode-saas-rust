//! Files in nginx's configuration folder, changed only in ways nginx accepts.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tokio::process::Command;

const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// The files of one host (or of the address list), each with its new content or `None` to delete it.
#[derive(Clone)]
pub struct Change {
    pub name: String,
    pub files: Vec<(String, Option<String>)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Done {
    Written,
    Removed,
    Unchanged,
}

pub type Outcomes = BTreeMap<String, Result<Done, String>>;

pub struct Nginx {
    dir: PathBuf,
    test: Vec<String>,
    reload: Vec<String>,
}

/// What a file held before a change.
type Before = Vec<(String, Option<Vec<u8>>)>;

impl Nginx {
    pub fn new(dir: &Path, test: &[String], reload: &[String]) -> Self {
        Self { dir: dir.to_path_buf(), test: test.to_vec(), reload: reload.to_vec() }
    }

    pub fn read(&self, file: &str) -> Option<String> {
        fs::read_to_string(self.dir.join(file)).ok()
    }

    /// The `<host>.conf` files in the folder, by host.
    pub fn hosts(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        for e in fs::read_dir(&self.dir).with_context(|| format!("reading {}", self.dir.display()))? {
            if let Some(host) = e?.file_name().to_str().and_then(|n| n.strip_suffix(".conf")) {
                out.push(host.to_string());
            }
        }
        Ok(out)
    }

    /// Makes the changes and reloads nginx once. A change nginx refuses is taken back and
    /// reported for its own name; the others still go through.
    pub async fn apply(&self, changes: Vec<Change>) -> Outcomes {
        let mut out = Outcomes::new();
        let mut todo = Vec::new();
        for c in changes {
            if self.differs(&c) {
                todo.push(c);
            } else {
                out.insert(c.name, Ok(Done::Unchanged));
            }
        }
        if todo.is_empty() {
            return out;
        }

        // Halves until the refused ones are alone: one bad host among hundreds costs a few tests.
        let mut kept: Before = Vec::new();
        let mut parts = vec![todo];
        let mut sound: Option<Result<(), String>> = None;
        while let Some(mut part) = parts.pop() {
            match self.try_part(&part).await {
                Ok(before) => {
                    kept.extend(before);
                    for c in part {
                        let done = if c.files.iter().all(|(_, v)| v.is_none()) { Done::Removed } else { Done::Written };
                        out.insert(c.name, Ok(done));
                    }
                }
                Err(e) => {
                    // Refused for a reason that was there before: trying further cannot help.
                    if sound.is_none() {
                        sound = Some(self.run(&self.test).await.map_err(|e| format!("nginx refuses its configuration even without this change: {e:#}")));
                    }
                    if let Some(Err(already)) = &sound {
                        for c in part.into_iter().chain(parts.drain(..).flatten()) {
                            out.insert(c.name, Err(already.clone()));
                        }
                    } else if part.len() == 1 {
                        out.insert(part.remove(0).name, Err(format!("{e:#}")));
                    } else {
                        let rest = part.split_off(part.len() / 2);
                        parts.push(rest);
                        parts.push(part);
                    }
                }
            }
        }

        if !kept.is_empty() {
            if let Err(e) = self.run(&self.reload).await {
                let mut message = format!("nginx was not reloaded: {e:#}");
                if let Err(e) = self.restore(&kept) {
                    message = format!("{message}; and the old files could not be put back: {e:#}");
                }
                for v in out.values_mut().filter(|v| matches!(v, Ok(Done::Written | Done::Removed))) {
                    *v = Err(message.clone());
                }
            }
        }
        out
    }

    fn differs(&self, c: &Change) -> bool {
        c.files.iter().any(|(f, want)| fs::read(self.dir.join(f)).ok().as_deref() != want.as_deref().map(str::as_bytes))
    }

    /// Writes the changes and asks nginx. Refused: the files are as they were again.
    async fn try_part(&self, part: &[Change]) -> Result<Before> {
        let mut before: Before = Vec::new();
        let written = (|| {
            for (file, content) in part.iter().flat_map(|c| &c.files) {
                let path = self.dir.join(file);
                let old = match fs::read(&path) {
                    Ok(b) => Some(b),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    // Not known, so it could not be put back: stop before touching it.
                    Err(e) => return Err(e).with_context(|| format!("reading {file}")),
                };
                before.push((file.clone(), old));
                self.put(file, content.as_deref().map(str::as_bytes))?;
            }
            Ok(())
        })();
        let checked = match written {
            Ok(()) => self.run(&self.test).await,
            Err(e) => Err(e),
        };
        match checked {
            Ok(()) => Ok(before),
            Err(e) => {
                self.restore(&before).context("putting the old files back")?;
                Err(e)
            }
        }
    }

    fn restore(&self, before: &Before) -> Result<()> {
        let mut failed = Ok(());
        // Latest first, in case one file was changed twice; and all of them, whatever fails.
        for (file, old) in before.iter().rev() {
            if let Err(e) = self.put(file, old.as_deref()) {
                failed = Err(e);
            }
        }
        failed
    }

    /// Replaces the file in one step, or deletes it. Keys are readable by root only.
    fn put(&self, file: &str, content: Option<&[u8]>) -> Result<()> {
        let path = self.dir.join(file);
        let Some(content) = content else {
            return match fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("deleting {file}")),
                _ => Ok(()),
            };
        };
        // Not `.conf` at the end, so nginx never reads a half-written one.
        let part = self.dir.join(format!(".{file}.part"));
        let write = || -> std::io::Result<()> {
            let _ = fs::remove_file(&part);
            let mut open = fs::OpenOptions::new();
            open.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open.mode(if file.ends_with(".key") { 0o600 } else { 0o644 });
            }
            let mut f = open.open(&part)?;
            f.write_all(content)?;
            f.sync_all()?;
            fs::rename(&part, &path)
        };
        write().with_context(|| format!("writing {file}"))
    }

    /// nginx's own check of the files as they are now.
    pub async fn check(&self) -> Result<()> {
        self.run(&self.test).await
    }

    async fn run(&self, command: &[String]) -> Result<()> {
        let Some((program, args)) = command.split_first() else { bail!("no command") };
        let run = Command::new(program).args(args).kill_on_drop(true).output();
        let out = tokio::time::timeout(COMMAND_TIMEOUT, run)
            .await
            .with_context(|| format!("{program} did not finish"))?
            .with_context(|| format!("running {program}"))?;
        if out.status.success() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&out.stderr);
        // The reason is the [emerg] line; warnings can come before it.
        let line = text.lines().find(|l| l.contains("[emerg]")).or_else(|| text.lines().rfind(|l| !l.trim().is_empty())).unwrap_or("no reason given");
        bail!("{program}: {}", line.trim().chars().take(400).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder with stand-ins: "nginx -t" refuses any file holding BAD, "reload" counts.
    struct Fake {
        dir: PathBuf,
    }

    impl Fake {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("proxy-config-nginx-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self { dir }
        }
        fn sh(script: String) -> Vec<String> {
            vec!["sh".into(), "-c".into(), script]
        }
        fn nginx(&self) -> Nginx {
            self.with_reload("true")
        }
        fn with_reload(&self, extra: &str) -> Nginx {
            let d = self.dir.display();
            let test = format!("echo t >> {d}/tests.log; if grep -l BAD {d}/*.conf >/dev/null 2>&1; then echo 'nginx: [warn] w' >&2; echo 'nginx: [emerg] unknown BAD' >&2; exit 1; fi");
            Nginx::new(&self.dir, &Self::sh(test), &Self::sh(format!("echo r >> {d}/reloads.log; {extra}")))
        }
        fn count(&self, log: &str) -> usize {
            fs::read_to_string(self.dir.join(log)).map(|t| t.lines().count()).unwrap_or(0)
        }
    }

    impl Drop for Fake {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn write(host: &str, conf: &str) -> Change {
        Change { name: host.into(), files: vec![(format!("{host}.key"), Some("k".into())), (format!("{host}.conf"), Some(conf.into()))] }
    }

    fn remove(host: &str) -> Change {
        Change { name: host.into(), files: vec![(format!("{host}.key"), None), (format!("{host}.conf"), None)] }
    }

    #[tokio::test]
    async fn written_unchanged_and_removed() {
        let f = Fake::new("plain");
        let n = f.nginx();
        let out = n.apply(vec![write("a.com", "one"), remove("never.com")]).await;
        assert_eq!((out["a.com"].clone(), out["never.com"].clone()), (Ok(Done::Written), Ok(Done::Unchanged)));
        assert_eq!(n.apply(vec![write("a.com", "one")]).await["a.com"], Ok(Done::Unchanged));
        assert_eq!(f.count("reloads.log"), 1, "nothing changed, nothing reloaded");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(f.dir.join("a.com.key")).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(n.hosts().unwrap(), ["a.com"]);
        assert_eq!(n.apply(vec![remove("a.com")]).await["a.com"], Ok(Done::Removed));
        assert!(n.hosts().unwrap().is_empty() && n.read("a.com.key").is_none());
    }

    #[tokio::test]
    async fn one_refused_host_does_not_stop_the_others() {
        let f = Fake::new("refused");
        let n = f.nginx();
        n.apply(vec![write("h7.com", "old")]).await;
        let many: Vec<Change> = (0..40).map(|i| write(&format!("h{i}.com"), if i == 7 || i == 8 { "BAD" } else { "new" })).collect();
        let before = f.count("tests.log");
        let out = n.apply(many).await;
        let refused: Vec<&String> = out.iter().filter(|(_, r)| r.is_err()).map(|(h, _)| h).collect();
        assert_eq!(refused, ["h7.com", "h8.com"]);
        assert!(out["h7.com"].clone().unwrap_err().contains("[emerg] unknown BAD"), "the reason, not the warning");
        assert_eq!(n.read("h7.com.conf").as_deref(), Some("old"), "what was there is there again");
        assert!(n.read("h8.com.conf").is_none() && n.read("h8.com.key").is_none());
        assert_eq!(n.read("h39.com.conf").as_deref(), Some("new"));
        assert_eq!(f.count("reloads.log"), 2, "one reload for all of them");
        assert!(f.count("tests.log") - before < 25, "{}", f.count("tests.log") - before);
    }

    #[tokio::test]
    async fn a_configuration_that_was_already_broken_is_said_once() {
        let f = Fake::new("broken");
        let n = f.nginx();
        fs::write(f.dir.join("own.conf"), "BAD").unwrap();
        let out = n.apply((0..20).map(|i| write(&format!("h{i}.com"), "new")).collect()).await;
        assert!(out.len() == 20 && out.values().all(|r| r.clone().is_err_and(|e| e.contains("even without this change"))));
        assert_eq!((f.count("tests.log"), f.count("reloads.log")), (2, 0));
        assert_eq!(n.hosts().unwrap(), ["own"], "nothing of ours left behind");
        // The change that repairs it goes through.
        let fix = Change { name: "own".into(), files: vec![("own.conf".into(), Some("good".into()))] };
        assert_eq!(n.apply(vec![fix]).await["own"], Ok(Done::Written));
    }

    #[tokio::test]
    async fn a_reload_that_fails_takes_the_change_back() {
        let f = Fake::new("reload");
        f.nginx().apply(vec![write("a.com", "old")]).await;
        let out = f.with_reload("echo gone >&2; exit 1").apply(vec![write("a.com", "new"), write("b.com", "new")]).await;
        assert!(out.values().all(|r| r.clone().is_err_and(|e| e.contains("not reloaded") && e.contains("gone"))));
        assert_eq!(f.nginx().read("a.com.conf").as_deref(), Some("old"), "so the next try sees a difference and tries again");
        assert!(f.nginx().read("b.com.conf").is_none());
    }
}
