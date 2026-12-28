//! FoxEdge core: schema, policy guards, timezone allowlist, environment sanitiser, pin verifier and Chrome/Edge policy generator.
//! Pure functions, no I/O except reading the files a caller names. No `unsafe`.
#![forbid(unsafe_code)]

pub mod chromium;
pub mod data;
pub mod env;
pub mod pin;
pub mod plan;
pub mod policy;
pub mod profile;
pub mod tz;
