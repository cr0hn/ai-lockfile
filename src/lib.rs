//! `ai-lockfile` scans Python and TypeScript projects for everything related to AI and
//! agents (frameworks, provider SDKs, models, guardrails, settings, tools, MCP servers,
//! prompts, skills) and records it in `ai.lock`, a lockfile that a build can verify.
//!
//! Pipeline: [`rules`] (embedded regex rules) -> [`scan`] (reads files, never runs them)
//! -> [`lock`] (canonical TOML) -> [`diff`] / [`audit`] / [`policy`] / [`cyclonedx`].

pub mod audit;
mod config;
pub mod cyclonedx;
pub mod diff;
pub mod error;
pub mod hash;
pub mod lexer;
pub mod lock;
pub mod packages;
pub mod policy;
pub mod rules;
pub mod scan;

pub use error::{Error, Result};
pub use lock::Lock;
pub use rules::RuleSet;
