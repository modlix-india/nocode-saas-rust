//! JSON lines: out as a response body, in from a byte stream.

use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::{Bytes, BytesMut};
use serde::Serialize;
use tokio::sync::mpsc;

/// The longest line taken from the other side.
pub const MAX_LINE: usize = 32 * 1024 * 1024;

pub fn line<T: Serialize>(message: &T) -> Bytes {
    let mut out = serde_json::to_vec(message).unwrap_or_else(|_| b"{}".to_vec());
    out.push(b'\n');
    Bytes::from(out)
}

/// A response that sends each line as it comes and ends when every sender is gone.
pub fn response(rx: mpsc::Receiver<Bytes>) -> Response {
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|b| (Ok::<_, std::convert::Infallible>(b), rx))
    });
    let mut resp = (StatusCode::OK, Body::from_stream(stream)).into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-ndjson"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp
}

/// Cuts a byte stream into lines.
#[derive(Default)]
pub struct Splitter {
    held: BytesMut,
    /// How much of it is known to hold no line end: a long line is not searched again with each chunk.
    searched: usize,
}

impl Splitter {
    pub fn push(&mut self, chunk: &[u8]) {
        self.held.extend_from_slice(chunk);
    }

    /// The next whole line, without its end.
    pub fn next_line(&mut self) -> Option<Bytes> {
        let Some(at) = self.held[self.searched..].iter().position(|b| *b == b'\n').map(|i| i + self.searched) else {
            self.searched = self.held.len();
            return None;
        };
        self.searched = 0;
        let line = self.held.split_to(at + 1).freeze();
        Some(line.slice(..at))
    }

    pub fn too_long(&self) -> bool {
        self.held.len() > MAX_LINE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_across_chunks() {
        let mut s = Splitter::default();
        s.push(b"{\"a\"");
        assert!(s.next_line().is_none());
        s.push(b":1}\n{\"b\":2}\n{");
        assert_eq!(s.next_line().unwrap(), &b"{\"a\":1}"[..]);
        assert_eq!(s.next_line().unwrap(), &b"{\"b\":2}"[..]);
        assert!(s.next_line().is_none());
    }
}
