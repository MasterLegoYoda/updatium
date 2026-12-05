//! Updatium library: providers, engine, installers, storage.
//! The `updatium` binary is a thin dispatcher over this library.

pub mod build_info;
pub mod cli;
pub mod cleanup;
pub mod config;
pub mod desktop;
pub mod engine;
pub mod exec;
pub mod hash;
mod health;
pub mod installer;
pub mod lock;
pub mod net;
mod onboarding;
pub mod onboarding_validation;
pub mod recipes;
pub mod provider;
pub mod policy;
mod retention;
pub mod self_update;
pub mod store;
pub mod tui;
pub mod version;
