//! fang: a PostgreSQL driver for Rattle.

mod client;
mod pool;
pub mod crypto;
pub mod protocol;
pub mod scram;
mod sys;
#[cfg(test)]
mod tests;

pub use client::{Canceller, Client, Config, Error, SslMode, Statement, Transaction};
pub use pool::{Lease, Pool};
pub use protocol::{Column, Notification, Rows, ServerError};
