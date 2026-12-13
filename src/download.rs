//! HTTPS downloads from openwrt.org, behind a trait so that tests need no network.
use crate::error::{Error, Result};
use serde_json::Value;
use std::io::Read;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub url: String,
    /// Sent as JSON with POST. `None`: GET.
    pub body: Option<Value>,
    /// A longer answer is an error.
    pub limit: usize,
}

impl Request {
    pub fn get(url: impl Into<String>, limit: usize) -> Self {
        Request {
            url: url.into(),
            body: None,
            limit,
        }
    }
    pub fn post(url: impl Into<String>, body: Value, limit: usize) -> Self {
        Request {
            url: url.into(),
            body: Some(body),
            limit,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(&self, url: &str) -> Result<Value> {
        serde_json::from_slice(&self.body)
            .map_err(|e| Error::failed(format!("{url} did not answer with JSON: {e}")))
    }
}

pub trait Fetch {
    /// `Err` only when there was no complete answer; any HTTP status is a `Response`.
    fn send(&self, request: &Request) -> Result<Response>;

    /// The body of a successful GET.
    fn get(&self, url: &str, limit: usize) -> Result<Vec<u8>> {
        let r = self.send(&Request::get(url, limit))?;
        match r.status {
            200 => Ok(r.body),
            404 => Err(Error::failed(format!("{url} does not exist"))),
            s => Err(Error::failed(format!(
                "{url} answered with HTTP status {s}"
            ))),
        }
    }
    fn json(&self, url: &str) -> Result<Value> {
        let body = self.get(url, JSON_LIMIT)?;
        Response { status: 200, body }.json(url)
    }
}

/// `profiles.json` of the largest targets is below 1 MiB.
pub const JSON_LIMIT: usize = 16 << 20;

pub struct Https;

impl Fetch for Https {
    fn send(&self, request: &Request) -> Result<Response> {
        let url = &request.url;
        // Also refuses a redirect to plain HTTP.
        crate::router::tls::install_provider();
        let client = reqwest::blocking::Client::builder()
            .https_only(true)
            .user_agent(concat!("openwrtctl/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(900))
            .build()
            .map_err(|e| failed(url, &e))?;
        let builder = match &request.body {
            None => client.get(url),
            Some(json) => client
                .post(url)
                .header("Content-Type", "application/json")
                .body(json.to_string()),
        };
        let answer = builder.send().map_err(|e| failed(url, &e))?;
        let status = answer.status().as_u16();
        let expected = answer.content_length();
        let mut body = Vec::new();
        answer
            .take(request.limit as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|e| Error::failed(format!("the download of {url} broke off: {e}")))?;
        if body.len() > request.limit {
            return Err(Error::failed(format!(
                "{url} is larger than {} bytes",
                request.limit
            )));
        }
        if expected.is_some_and(|n| n != body.len() as u64) {
            return Err(Error::failed(format!("the download of {url} broke off")));
        }
        Ok(Response { status, body })
    }
}

/// reqwest's own message hides the reason in its sources.
fn failed(url: &str, e: &reqwest::Error) -> Error {
    let mut text = String::new();
    let mut source = std::error::Error::source(e);
    while let Some(s) = source {
        text = s.to_string();
        source = s.source();
    }
    if text.is_empty() {
        text = e.to_string();
    }
    Error::failed(format!("cannot load {url}: {text}"))
}

/// Answers from a list and records what was asked.
#[cfg(test)]
#[derive(Clone, Default)]
pub struct FakeFetch {
    inner: std::sync::Arc<std::sync::Mutex<FakeState>>,
}

#[cfg(test)]
#[derive(Default)]
struct FakeState {
    /// (URL, status, body); an answer is used up unless it is the last one for its URL.
    answers: Vec<(String, u16, Vec<u8>)>,
    sent: Vec<Request>,
}

#[cfg(test)]
impl FakeFetch {
    pub fn on(self, url: &str, status: u16, body: impl Into<Vec<u8>>) -> Self {
        let answer = (url.to_string(), status, body.into());
        self.inner.lock().unwrap().answers.push(answer);
        self
    }
    pub fn sent(&self) -> Vec<Request> {
        self.inner.lock().unwrap().sent.clone()
    }
}

#[cfg(test)]
impl Fetch for FakeFetch {
    fn send(&self, request: &Request) -> Result<Response> {
        let mut s = self.inner.lock().unwrap();
        s.sent.push(request.clone());
        let places: Vec<usize> = (0..s.answers.len())
            .filter(|i| s.answers[*i].0 == request.url)
            .collect();
        let (_, status, body) = match places[..] {
            [] => return Err(Error::failed(format!("no network for {}", request.url))),
            [only] => s.answers[only].clone(),
            [first, ..] => s.answers.remove(first),
        };
        Ok(Response { status, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_is_refused() {
        let e = Https
            .send(&Request::get("http://127.0.0.1:9/x", 10))
            .unwrap_err();
        assert!(e.to_string().contains("cannot load"), "{e}");
    }
}
