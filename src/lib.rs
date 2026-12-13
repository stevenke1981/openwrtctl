//! Inspect, configure and secure an OpenWrt router over SSH or the ubus HTTP API.
//!
//! Commands are plain functions from a [`context::Ctx`] and their arguments to an
//! [`outcome::Outcome`]; only `cli` prints and only `router::{ssh, http}` talk to the network.

pub mod apply;
pub mod cli;
pub mod commands;
pub mod config;
pub mod context;
pub mod credentials;
pub mod download;
pub mod error;
pub mod firmware;
pub mod model;
pub mod outcome;
pub mod packages;
pub mod router;
pub mod secret;
#[cfg(test)]
pub mod testing;
