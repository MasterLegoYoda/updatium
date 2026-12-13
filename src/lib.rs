//! Updatium library: providers, engine, installers, storage.
//! The `updatium` binary is a thin dispatcher over this library.

pub mod asset_selector;
pub mod build_info;
pub mod cleanup;
pub mod cli;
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
pub mod policy;
pub mod provider;
pub mod recipes;
pub mod removal;
mod retention;
pub mod self_update;
pub mod signature;
pub mod store;
pub mod tui;
pub mod version;
