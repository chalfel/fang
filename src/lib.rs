//! fang: a PostgreSQL driver for Rattle.

mod client;
mod pool;
pub mod crypto;
pub mod protocol;
pub mod scram;
mod sys;
#[cfg(test)]
mod tests;

pub use client::{Client, Config, Error, Statement};
pub use pool::{Lease, Pool};
pub use protocol::{Column, Rows, ServerError};
