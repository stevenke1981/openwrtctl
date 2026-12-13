use serde_json::{Value, json};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// Something did not work; the message says what.
    #[error("{0}")]
    Failed(String),
    /// ubus answered with a status code.
    #[error("{object} {method}: {} (ubus status {code})", describe(*.code))]
    Ubus {
        object: String,
        method: String,
        code: i64,
    },
    #[error("{0}")]
    Usage(String),
    /// A value or a confirmation is missing and nobody can be asked.
    #[error("{message}")]
    NeedInput {
        message: String,
        missing: Vec<String>,
    },
    #[error("not confirmed; nothing was changed")]
    Declined,
    #[error("the router rejected the sign-in: {0}")]
    SignIn(String),
    #[error("{0}")]
    Unreachable(String),
    /// The router could not be reached, and nothing at all reached it: no program started, no
    /// byte of a command or its input. Unlike `Unreachable`, a write may safely count as not done.
    #[error("{0}")]
    NotSent(String),
    /// The SSH host key or the TLS certificate is not the one that was trusted before.
    #[error("the identity of {host} changed: {detail}")]
    IdentityChanged { host: String, detail: String },
    /// The new settings were undone because the router could not be reached with them.
    #[error("the change was undone: {0}")]
    RolledBack(String),
    /// A write reached a connection that only allows reads.
    #[error("{0} changes the router and is not allowed here")]
    ReadOnly(String),
}

impl Error {
    pub fn failed(message: impl Into<String>) -> Self {
        Error::Failed(message.into())
    }
    pub fn need(message: impl Into<String>, missing: &[&str]) -> Self {
        Error::NeedInput {
            message: message.into(),
            missing: missing.iter().map(|s| s.to_string()).collect(),
        }
    }
    /// Whether the ubus object, method or record does not exist, which is normal for packages that
    /// are not installed.
    pub fn is_missing(&self) -> bool {
        matches!(self, Error::Ubus { code: 3 | 4, .. })
    }
    pub fn exit_code(&self) -> u8 {
        match self {
            Error::Failed(_) | Error::Declined | Error::ReadOnly(_) => 1,
            Error::Usage(_) => 2,
            Error::NeedInput { .. } => 3,
            Error::SignIn(_) => 4,
            Error::Ubus { code: 6, .. } => 5,
            Error::Ubus { .. } => 1,
            Error::Unreachable(_) | Error::NotSent(_) => 6,
            Error::IdentityChanged { .. } => 7,
            Error::RolledBack(_) => 8,
        }
    }
    pub fn kind(&self) -> &'static str {
        match self {
            Error::Failed(_) => "failed",
            Error::Ubus { code: 6, .. } => "permission",
            Error::Ubus { .. } => "ubus",
            Error::Usage(_) => "usage",
            Error::NeedInput { .. } => "need_input",
            Error::Declined => "declined",
            Error::SignIn(_) => "sign_in",
            Error::Unreachable(_) | Error::NotSent(_) => "unreachable",
            Error::IdentityChanged { .. } => "identity_changed",
            Error::RolledBack(_) => "rolled_back",
            Error::ReadOnly(_) => "read_only",
        }
    }
    pub fn to_json(&self) -> Value {
        let mut error = json!({
            "kind": self.kind(),
            "message": self.to_string(),
            "exit_code": self.exit_code(),
        });
        match self {
            Error::Ubus { code, .. } => error["code"] = json!(code),
            Error::NeedInput { missing, .. } => error["missing"] = json!(missing),
            _ => {}
        }
        json!({ "error": error })
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Failed(e.to_string())
    }
}

fn describe(code: i64) -> &'static str {
    match code {
        1 => "invalid command",
        2 => "invalid argument",
        3 => "no such method",
        4 => "not found",
        5 => "no data",
        6 => "permission denied",
        7 => "timed out",
        8 => "not supported",
        10 => "connection failed",
        _ => "unknown error",
    }
}
