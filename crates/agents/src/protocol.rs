//! What goes over the connection between agents-exec and agents-box, one JSON object a line.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The header agents-exec presents its secret to agents-box in. Not the platform's service token:
/// the sandbox machine must never hold that one.
pub const BOX_TOKEN_HEADER: &str = "x-agents-box-token";

/// From the container's runner (`image/runner.py`), passed on by agents-box.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum FromScript {
    /// agents-box: the script is starting. `fresh`: in a new container, so `/work` is empty.
    Start { fresh: bool },
    /// Something the script printed.
    Out { text: String },
    /// A request the script waits on.
    Ask { id: String, op: String, #[serde(default)] body: Value },
    /// The script ended. Always the last line.
    End { ok: bool, #[serde(default)] error: Option<String>, #[serde(default)] ms: u64 },
}

/// The answer to an `Ask`, as the runner reads it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    pub id: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub value: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<AnswerError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AnswerError {
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

impl AnswerError {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), status: None }
    }

    pub fn status(message: impl Into<String>, status: u16) -> Self {
        Self { message: message.into(), status: Some(status) }
    }
}

impl Answer {
    pub fn from_result(id: String, result: Result<Value, AnswerError>) -> Self {
        match result {
            Ok(value) => Self { id, ok: true, value, error: None },
            Err(error) => Self { id, ok: false, value: Value::Null, error: Some(error) },
        }
    }
}

/// `POST /box/sessions/{key}/run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRequest {
    pub script: String,
    #[serde(default)]
    pub setup: Setup,
}

/// What the container's runner prepares before the script. It opens nothing by itself: the same
/// requests made without it get the same answers from the gatekeeper.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Setup {
    /// Bring `/files` up to date first, and send back what the script changed there.
    pub files: bool,
    /// Give `requests` and the command line programs a way out, through the gatekeeper.
    pub net: bool,
    pub env: std::collections::BTreeMap<String, String>,
}

/// `POST /box/fetch`: one web request, made from the sandbox machine, which reaches the internet
/// but none of our own network. A redirect is not followed: its target is a new request.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Fetch {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Base64.
    #[serde(default)]
    pub body: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Fetched {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// Base64.
    pub body: String,
}
