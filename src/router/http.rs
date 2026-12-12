//! Owned by the access work package.
use super::{Call, Exec, ExecOutput, Router, SessionInfo};
use crate::config::Config;
use crate::error::{Error, Result};
use serde_json::Value;

pub struct HttpRouter {}

impl HttpRouter {
    /// Does not connect yet.
    pub fn new(_config: &Config, _no_input: bool) -> Result<Self> {
        Ok(HttpRouter {})
    }
}

impl Router for HttpRouter {
    fn call(&self, _: &Call) -> Result<Value> {
        Err(Error::failed("not implemented yet"))
    }
    fn exec(&self, _: &Exec) -> Result<ExecOutput> {
        Err(Error::failed("not implemented yet"))
    }
    fn session(&self) -> Result<SessionInfo> {
        Err(Error::failed("not implemented yet"))
    }
    fn reconnect(&self) -> Result<()> {
        Err(Error::failed("not implemented yet"))
    }
}
