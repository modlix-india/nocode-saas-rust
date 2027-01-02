//! `/files`: a person's own folder in the bucket, one per company, person and app.
//!
//! ```text
//! <company>/users/<user>/<app>/sessions/<chat>/   files of one chat        /files/session
//! <company>/users/<user>/<app>/user/              the person's own         /files/user
//! <company>/team/<app>/                           shared, read only        /files/team
//! ```
//!
//! The sandbox machine has no way into the bucket: the container's runner asks for files and sends
//! back changed ones like any other request, and every key is made here from who the person is.

use std::time::Duration;

use anyhow::Result;
use aws_sdk_s3::config::timeout::TimeoutConfig;
use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region, RequestChecksumCalculation, ResponseChecksumValidation};
use aws_sdk_s3::error::DisplayErrorContext;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::Client;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::protocol::AnswerError;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FilesSection {
    /// The S3 address of the object store. Blank: agents have no files.
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    #[serde(skip_serializing)]
    pub access_key_id: String,
    #[serde(skip_serializing)]
    pub secret_access_key: String,
    pub max_file_mb: u64,
    /// For one person in one app.
    pub max_person_mb: u64,
}

impl Default for FilesSection {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            region: "us-ashburn-1".into(),
            bucket: String::new(),
            access_key_id: String::new(),
            secret_access_key: String::new(),
            max_file_mb: 20,
            max_person_mb: 1024,
        }
    }
}

/// Which folders are somebody's.
#[derive(Debug, Clone, PartialEq)]
pub struct Folder {
    pub client: String,
    pub user: u64,
    pub app: String,
    pub session: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Stored {
    /// `user/report.xlsx`: as under `/files`.
    pub path: String,
    pub size: u64,
    /// Changes when the file does.
    pub tag: String,
    /// Epoch seconds.
    pub at: i64,
}

fn bad(message: &str) -> AnswerError {
    AnswerError::status(message, 400)
}

fn plain(part: &str) -> bool {
    !part.is_empty() && part.len() <= 128 && part.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

impl Folder {
    fn roots(&self) -> Result<[(&'static str, String); 3], AnswerError> {
        // These come from the sign-in and our own ids; a strange one must not become a path.
        if !plain(&self.client) || !plain(&self.app) || !plain(&self.session) || self.user == 0 {
            return Err(bad("No folder for this chat"));
        }
        let mine = format!("{}/users/{}/{}", self.client, self.user, self.app);
        Ok([
            ("session", format!("{mine}/sessions/{}/", self.session)),
            ("user", format!("{mine}/user/")),
            ("team", format!("{}/team/{}/", self.client, self.app)),
        ])
    }

    /// The object a path under `/files` names.
    pub fn key(&self, path: &str) -> Result<String, AnswerError> {
        let parts: Vec<&str> = path.split('/').collect();
        let named = |p: &&str| !p.is_empty() && *p != "." && *p != ".." && p.len() <= 200 && !p.contains(|c: char| c.is_control() || c == '\\');
        if parts.len() < 2 || parts.len() > 10 || !parts.iter().all(named) {
            return Err(bad("Files are at /files/session/..., /files/user/... or /files/team/..."));
        }
        let root = self.roots()?.into_iter().find(|(n, _)| *n == parts[0]).ok_or_else(|| bad("Files are in session, user or team"))?;
        Ok(format!("{}{}", root.1, parts[1..].join("/")))
    }
}

#[derive(Clone)]
pub struct Files {
    s3: Client,
    bucket: String,
    max_file: u64,
    max_person: u64,
}

fn failed<E: std::error::Error>(what: &str, e: E) -> AnswerError {
    #[cfg(test)]
    eprintln!("files bucket, {what}: {}", DisplayErrorContext(&e));
    tracing::error!(error = %DisplayErrorContext(&e), what, "files bucket");
    AnswerError::status("The files could not be reached. Try again in a moment.", 502)
}

impl Files {
    pub fn new(cfg: &FilesSection) -> Option<Self> {
        if cfg.endpoint.is_empty() || cfg.bucket.is_empty() || cfg.access_key_id.is_empty() {
            return None;
        }
        let conf = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .endpoint_url(&cfg.endpoint)
            .region(Region::new(cfg.region.clone()))
            .credentials_provider(Credentials::new(&cfg.access_key_id, &cfg.secret_access_key, None, None, "agents-config"))
            .force_path_style(true)
            .timeout_config(
                TimeoutConfig::builder().connect_timeout(Duration::from_secs(5)).operation_attempt_timeout(Duration::from_secs(40)).operation_timeout(Duration::from_secs(90)).build(),
            )
            // Object stores other than Amazon's refuse the newer checksums.
            .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
            .response_checksum_validation(ResponseChecksumValidation::WhenRequired)
            .build();
        Some(Self { s3: Client::from_conf(conf), bucket: cfg.bucket.clone(), max_file: cfg.max_file_mb << 20, max_person: cfg.max_person_mb << 20 })
    }

    pub fn max_file(&self) -> usize {
        self.max_file as usize
    }

    async fn under(&self, root: &str, prefix: &str) -> Result<Vec<Stored>, AnswerError> {
        let mut out = vec![];
        let mut pages = self.s3.list_objects_v2().bucket(&self.bucket).prefix(prefix).into_paginator().send();
        while let Some(page) = pages.next().await {
            for o in page.map_err(|e| failed("list", e))?.contents() {
                let Some(rest) = o.key().and_then(|k| k.strip_prefix(prefix)).filter(|r| !r.is_empty() && !r.ends_with('/')) else { continue };
                out.push(Stored {
                    path: format!("{root}/{rest}"),
                    size: o.size().unwrap_or(0).max(0) as u64,
                    tag: o.e_tag().unwrap_or("").trim_matches('"').to_string(),
                    at: o.last_modified().map_or(0, |t| t.secs()),
                });
            }
            if out.len() >= 5000 {
                break;
            }
        }
        Ok(out)
    }

    /// Every file of this chat, this person and the team.
    pub async fn list(&self, folder: &Folder) -> Result<Vec<Stored>, AnswerError> {
        let [a, b, c] = folder.roots()?;
        let (a, b, c) = tokio::try_join!(self.under(a.0, &a.1), self.under(b.0, &b.1), self.under(c.0, &c.1))?;
        Ok([a, b, c].concat())
    }

    /// The file's bytes and its tag.
    pub async fn get(&self, folder: &Folder, path: &str) -> Result<(Bytes, String), AnswerError> {
        let found = self.s3.get_object().bucket(&self.bucket).key(folder.key(path)?).send().await;
        let o = found.map_err(|e| match e.as_service_error() {
            Some(s) if s.is_no_such_key() => AnswerError::status(format!("There is no file {path}"), 404),
            _ => failed("get", e),
        })?;
        if o.content_length().unwrap_or(0) as u64 > self.max_file {
            return Err(AnswerError::status(format!("{path} is larger than {} MB", self.max_file >> 20), 413));
        }
        let tag = o.e_tag().unwrap_or("").trim_matches('"').to_string();
        let body = o.body.collect().await.map_err(|e| failed("read", e))?;
        Ok((body.into_bytes(), tag))
    }

    fn fits(&self, path: &str, size: usize) -> Result<(), AnswerError> {
        if size as u64 > self.max_file {
            return Err(AnswerError::status(format!("{path} is larger than {} MB, so it was not kept.", self.max_file >> 20), 413));
        }
        Ok(())
    }

    /// Keeps a file of the chat or the person. Gives back its new tag.
    pub async fn put(&self, folder: &Folder, path: &str, body: Bytes) -> Result<String, AnswerError> {
        if path.starts_with("team/") {
            return Err(AnswerError::status("Team files are shared with modlix.share(...), not written.", 403));
        }
        let key = folder.key(path)?;
        self.fits(path, body.len())?;
        let mine = format!("{}/users/{}/{}/", folder.client, folder.user, folder.app);
        let held: u64 = self.under("", &mine).await?.iter().map(|f| f.size).sum();
        if held + body.len() as u64 > self.max_person {
            return Err(AnswerError::status(format!("Your files are at their limit of {} MB. Delete some first.", self.max_person >> 20), 413));
        }
        let done = self.s3.put_object().bucket(&self.bucket).key(key).body(ByteStream::from(body)).send().await.map_err(|e| failed("put", e))?;
        Ok(done.e_tag().unwrap_or("").trim_matches('"').to_string())
    }

    pub async fn delete(&self, folder: &Folder, path: &str) -> Result<(), AnswerError> {
        if path.starts_with("team/") {
            return Err(AnswerError::status("Team files are removed with modlix.unshare(...).", 403));
        }
        self.remove(&folder.key(path)?).await
    }

    async fn remove(&self, key: &str) -> Result<(), AnswerError> {
        self.s3.delete_object().bucket(&self.bucket).key(key).send().await.map(|_| ()).map_err(|e| failed("delete", e))
    }

    /// Everything of one chat, when the chat is deleted.
    pub async fn forget_session(&self, folder: &Folder) -> Result<(), AnswerError> {
        let [(name, prefix), ..] = folder.roots()?;
        for f in self.under(name, &prefix).await? {
            self.remove(&folder.key(&f.path)?).await?;
        }
        Ok(())
    }

    /// Who shared a team file; `None` when there is no such file.
    async fn shared_by(&self, key: &str) -> Result<Option<String>, AnswerError> {
        match self.s3.head_object().bucket(&self.bucket).key(key).send().await {
            Ok(h) => Ok(Some(h.metadata().and_then(|m| m.get("by")).cloned().unwrap_or_default())),
            Err(e) if e.as_service_error().is_some_and(|s| s.is_not_found()) => Ok(None),
            Err(e) => Err(failed("head", e)),
        }
    }

    /// Whether this person may put or take away `team/<name>`: nobody replaces another's file.
    pub async fn may_share(&self, folder: &Folder, name: &str, must_exist: bool) -> Result<String, AnswerError> {
        let key = folder.key(&format!("team/{name}"))?;
        match self.shared_by(&key).await? {
            Some(by) if by != folder.user.to_string() => Err(AnswerError::status(format!("Somebody else shared {name}. Pick another name."), 403)),
            None if must_exist => Err(AnswerError::status(format!("The team has no file {name}"), 404)),
            _ => Ok(key),
        }
    }

    pub async fn share(&self, folder: &Folder, path: &str, key: &str) -> Result<(), AnswerError> {
        let (body, _) = self.get(folder, path).await?;
        let put = self.s3.put_object().bucket(&self.bucket).key(key).metadata("by", folder.user.to_string()).body(ByteStream::from(body));
        put.send().await.map(|_| ()).map_err(|e| failed("share", e))
    }

    pub async fn unshare(&self, key: &str) -> Result<(), AnswerError> {
        self.remove(key).await
    }
}

/// Where an agent's notes about a person are.
pub fn memory_path(agent: &str) -> String {
    format!("user/memory/{agent}.md")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(client: &str, user: u64) -> Folder {
        Folder { client: client.into(), user, app: "crm".into(), session: "s1".into() }
    }

    #[test]
    fn a_path_stays_in_its_own_folder() {
        let f = folder("FIN", 7);
        assert_eq!(f.key("session/a b.csv").unwrap(), "FIN/users/7/crm/sessions/s1/a b.csv");
        assert_eq!(f.key("user/x/y.txt").unwrap(), "FIN/users/7/crm/user/x/y.txt");
        assert_eq!(f.key("team/a").unwrap(), "FIN/team/crm/a");
        for bad in ["", "user", "user/", "/user/a", "user/../../8/crm/user/a", "user//a", "other/a", "user/./a", "user/a\\b", "user/a\n", "..", "team/../users/8/a"] {
            assert!(f.key(bad).is_err(), "{bad:?}");
        }
        assert!(folder("../X", 7).key("user/a").is_err());
        assert!(folder("FIN", 0).key("user/a").is_err());
        assert!(Folder { session: "a/../../b".into(), ..folder("FIN", 7) }.key("session/a").is_err());
    }

    /// The real thing against an S3 store: `AGENTS_TEST_S3=http://localhost:9100,<key>,<secret>,<bucket>`.
    #[tokio::test]
    #[ignore = "needs an S3 store"]
    async fn two_people_two_companies_and_the_team() {
        let at = std::env::var("AGENTS_TEST_S3").expect("AGENTS_TEST_S3");
        let p: Vec<&str> = at.split(',').collect();
        let store = Files::new(&FilesSection {
            endpoint: p[0].into(), access_key_id: p[1].into(), secret_access_key: p[2].into(), bucket: p[3].into(), max_file_mb: 1, max_person_mb: 2, ..Default::default()
        })
        .unwrap();
        let run = format!("T{}", rand::random::<u32>());
        let (a, b, c) = (folder(&run, 7), folder(&run, 8), folder(&format!("{run}x"), 7));
        let tag = store.put(&a, "user/a.txt", Bytes::from_static(b"mine")).await.unwrap();
        store.put(&a, "session/s.txt", Bytes::from_static(b"chat")).await.unwrap();
        let mine = store.list(&a).await.unwrap();
        assert_eq!(mine.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["session/s.txt", "user/a.txt"]);
        assert_eq!(mine[1].tag, tag);
        for other in [&b, &c] {
            assert!(store.list(other).await.unwrap().is_empty());
            assert_eq!(store.get(other, "user/a.txt").await.unwrap_err().status, Some(404));
        }
        // The team.
        let key = store.may_share(&a, "plan.txt", false).await.unwrap();
        store.share(&a, "user/a.txt", &key).await.unwrap();
        assert_eq!(store.get(&b, "team/plan.txt").await.unwrap().0, "mine");
        assert!(store.get(&c, "team/plan.txt").await.is_err(), "another company");
        assert!(store.may_share(&b, "plan.txt", false).await.is_err(), "not theirs to replace");
        assert!(store.put(&b, "team/plan.txt", Bytes::new()).await.is_err());
        assert!(store.delete(&b, "team/plan.txt").await.is_err());
        store.unshare(&store.may_share(&a, "plan.txt", true).await.unwrap()).await.unwrap();
        // Limits.
        assert_eq!(store.put(&a, "user/big", Bytes::from(vec![0; 2 << 20])).await.unwrap_err().status, Some(413));
        store.put(&a, "user/1", Bytes::from(vec![0; 1 << 20])).await.unwrap();
        assert_eq!(store.put(&a, "user/2", Bytes::from(vec![0; 1 << 20])).await.unwrap_err().status, Some(413));
        // The chat goes, the person's own stays.
        store.forget_session(&a).await.unwrap();
        assert_eq!(store.list(&a).await.unwrap().iter().map(|f| f.path.as_str()).collect::<Vec<_>>(), ["user/1", "user/a.txt"]);
        for p in ["user/1", "user/a.txt"] {
            store.delete(&a, p).await.unwrap();
        }
        assert!(store.list(&a).await.unwrap().is_empty());
    }
}
