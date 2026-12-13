//! Delivery to the webhook. Its address and header can contain a token: neither is ever shown.
use crate::error::{Error, Result};
use reqwest::Url;
use reqwest::blocking::Client;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    url: String,
    #[serde(default)]
    header: Option<Header>,
}

/// `"Authorization: Bearer ..."` or `{"Authorization": "Bearer ..."}`
#[derive(Deserialize)]
#[serde(untagged)]
enum Header {
    Line(String),
    Map(BTreeMap<String, String>),
}

pub struct Webhook {
    url: Url,
    headers: HeaderMap,
    loopback: bool,
}

impl Webhook {
    pub fn load(path: &str) -> Result<Webhook> {
        if path.is_empty() {
            return Err(Error::Usage(
                "--push needs `alert.webhook_file` in the configuration".into(),
            ));
        }
        let text = std::fs::read_to_string(Path::new(path))
            .map_err(|e| Error::Usage(format!("cannot read alert.webhook_file: {e}")))?;
        Self::parse(&text)
    }
    fn parse(text: &str) -> Result<Webhook> {
        // The reasons of the parsers would quote the secret.
        let wrong = |what: &str| Error::Usage(format!("alert.webhook_file: {what}"));
        let file: File = serde_json::from_str(text).map_err(|_| {
            wrong("it has to be {\"url\": \"https://...\", \"header\": \"Name: value\"}")
        })?;
        let url = Url::parse(file.url.trim()).map_err(|_| wrong("`url` is not an address"))?;
        // The parser has already written every form of an IPv4 address in the usual way.
        let host = url.host_str().unwrap_or_default();
        let address = host.trim_start_matches('[').trim_end_matches(']');
        let loopback = host == "localhost"
            || address
                .parse::<std::net::IpAddr>()
                .is_ok_and(|a| a.is_loopback());
        if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
            return Err(wrong("`url` has to start with https://"));
        }
        let pairs: Vec<(String, String)> = match file.header {
            None => vec![],
            Some(Header::Map(m)) => m.into_iter().collect(),
            Some(Header::Line(l)) if l.trim().is_empty() => vec![],
            Some(Header::Line(l)) => {
                let (name, value) = l
                    .split_once(':')
                    .ok_or_else(|| wrong("`header` has to be \"Name: value\""))?;
                vec![(name.to_string(), value.to_string())]
            }
        };
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            let name = HeaderName::try_from(name.trim())
                .map_err(|_| wrong("`header` has no valid name"))?;
            let mut value = HeaderValue::try_from(value.trim())
                .map_err(|_| wrong("`header` has no valid value"))?;
            value.set_sensitive(true);
            headers.insert(name, value);
        }
        Ok(Webhook {
            url,
            headers,
            loopback,
        })
    }
    pub fn send(&self, body: &Value) -> Result<()> {
        let failed = |e: reqwest::Error| Error::failed(e.without_url().to_string());
        crate::router::tls::install_provider();
        let mut client = Client::builder()
            .user_agent(concat!("openwrtctl/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(20))
            // Following one would send the header to another place.
            .redirect(reqwest::redirect::Policy::none());
        if self.loopback {
            client = client.no_proxy();
        }
        let answer = client
            .build()
            .map_err(failed)?
            .post(self.url.clone())
            .headers(self.headers.clone())
            .header(CONTENT_TYPE, "application/json")
            .body(body.to_string())
            .send()
            .map_err(failed)?;
        match answer.status() {
            s if s.is_success() => Ok(()),
            s => Err(Error::failed(format!(
                "the webhook answered with status {}",
                s.as_u16()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn only_https_or_loopback_and_no_secret_in_errors() {
        let file =
            |url: &str| json!({"url": url, "header": "Authorization: Bearer SECRET"}).to_string();
        for good in [
            "https://example.org/hook",
            "http://127.0.0.1:8080/",
            "http://localhost/x",
            "http://[::1]/",
        ] {
            assert!(Webhook::parse(&file(good)).is_ok(), "{good}");
        }
        for bad in [
            "http://example.org/SECRET",
            "http://127.0.0.1.example.org/SECRET",
            "http://localhost.example.org/SECRET",
            "ftp://example.org/SECRET",
            "SECRET",
            "http://192.0.2.1/SECRET",
        ] {
            let e = Webhook::parse(&file(bad)).err().unwrap();
            assert!(
                e.exit_code() == 2 && !e.to_string().contains("SECRET"),
                "{bad}: {e}"
            );
        }
        for header in [
            json!("SECRET"),
            json!("A: SEC\nRET"),
            json!({"a b": "SECRET"}),
            json!(["SECRET"]),
        ] {
            let text = json!({"url": "https://example.org", "header": header}).to_string();
            let e = Webhook::parse(&text).err().unwrap().to_string();
            assert!(!e.contains("SEC"), "{e}");
        }
        assert!(Webhook::load("").is_err());
    }

    fn serve(answer: &'static str) -> (Webhook, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut got = String::new();
            let mut buffer = [0; 4096];
            while !got.contains("}") {
                let n = c.read(&mut buffer).unwrap();
                got += std::str::from_utf8(&buffer[..n]).unwrap();
            }
            c.write_all(answer.as_bytes()).unwrap();
            got
        });
        let text = json!({"url": format!("http://127.0.0.1:{port}/SECRET"),
            "header": {"X-Token": "SECRET"}});
        (Webhook::parse(&text.to_string()).unwrap(), server)
    }

    #[test]
    fn posts_json_with_the_header() {
        let (hook, server) = serve("HTTP/1.1 204 No Content\r\n\r\n");
        hook.send(&json!({"a": 1})).unwrap();
        let got = server.join().unwrap().to_lowercase();
        assert!(
            got.starts_with("post /secret ") && got.ends_with("{\"a\":1}"),
            "{got}"
        );
        assert!(got.contains("x-token: secret") && got.contains("content-type: application/json"));
    }

    #[test]
    fn everything_but_success_is_a_failure() {
        for answer in [
            "HTTP/1.1 500 No\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 0\r\n\r\n",
            "nonsense\r\n\r\n",
        ] {
            let (hook, server) = serve(answer);
            let e = hook.send(&json!({"a": 1})).unwrap_err().to_string();
            assert!(!e.contains("SECRET"), "{e}");
            server.join().unwrap();
        }
    }
}
