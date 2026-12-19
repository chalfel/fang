//! A pool of connections for the tasks of one thread. It opens them as they
//! are needed, up to its size, and then has callers wait their turn.

use std::cell::RefCell;
use std::ops::{Deref, DerefMut};
use std::rc::Rc;

use coil::{Handle, Permit, Semaphore};

use crate::client::{Client, Config, Error};
use crate::protocol::Rows;

struct Inner {
    handle: Handle,
    config: Config,
    idle: RefCell<Vec<Client>>,
    permits: Semaphore,
}

/// Cloning it gives another handle to the same connections.
#[derive(Clone)]
pub struct Pool {
    inner: Rc<Inner>,
}

/// A connection out of the pool, which it goes back to when this is dropped.
/// One that failed, or was left inside a transaction, is closed instead.
pub struct Lease {
    client: Option<Client>,
    inner: Rc<Inner>,
    /// Whether the connection was opened for this lease.
    is_fresh: bool,
    _permit: Permit,
}

impl Deref for Lease {
    type Target = Client;

    fn deref(&self) -> &Client {
        match &self.client {
            Some(client) => client,
            None => panic!("a lease always has its connection"),
        }
    }
}

impl DerefMut for Lease {
    fn deref_mut(&mut self) -> &mut Client {
        match &mut self.client {
            Some(client) => client,
            None => panic!("a lease always has its connection"),
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(client) = self.client.take() {
            if client.is_idle() {
                self.inner.idle.borrow_mut().push(client);
            }
        }
    }
}

impl Pool {
    /// A pool of at most `size` connections on `handle`'s runtime. None is
    /// opened until it is asked for.
    pub fn new(handle: &Handle, config: Config, size: usize) -> Pool {
        let size = if size == 0 { 1 } else { size };
        Pool {
            inner: Rc::new(Inner {
                handle: handle.clone(),
                config,
                idle: RefCell::new(Vec::new()),
                permits: handle.semaphore(size),
            }),
        }
    }

    /// A connection, waiting for one if all are in use.
    pub async fn get(&self) -> Result<Lease, Error> {
        let permit = self.inner.permits.acquire().await;
        let idle = self.inner.idle.borrow_mut().pop();
        self.lease(permit, idle).await
    }

    async fn lease(&self, permit: Permit, idle: Option<Client>) -> Result<Lease, Error> {
        let (client, is_fresh) = match idle {
            Some(client) => (client, false),
            None => (Client::connect(&self.inner.handle, &self.inner.config).await?, true),
        };
        Ok(Lease { client: Some(client), inner: self.inner.clone(), is_fresh, _permit: permit })
    }

    /// Runs SQL with no parameters on any connection.
    ///
    /// If a connection that sat in the pool turns out to be dead, as after
    /// the server restarts, the call is made once more on a new one.
    pub async fn query(&self, sql: &str) -> Result<Rows, Error> {
        let mut lease = self.get().await?;
        match lease.query(sql).await {
            Err(_) if !lease.is_fresh && lease.is_broken() => {}
            result => return result,
        }
        let mut lease = self.fresh(lease).await?;
        lease.query(sql).await
    }

    /// Runs one statement with parameters on any connection. See `query`
    /// for what happens when the connection is dead.
    pub async fn execute(&self, sql: &str, parameters: &[Option<&[u8]>]) -> Result<Rows, Error> {
        let mut lease = self.get().await?;
        match lease.execute(sql, parameters).await {
            Err(_) if !lease.is_fresh && lease.is_broken() => {}
            result => return result,
        }
        let mut lease = self.fresh(lease).await?;
        lease.execute(sql, parameters).await
    }

    /// Trades a lease whose connection died for one with a new connection.
    /// The others that sat idle are likely dead too, so they are dropped.
    async fn fresh(&self, mut dead: Lease) -> Result<Lease, Error> {
        dead.client = None;
        let stale = std::mem::take(&mut *self.inner.idle.borrow_mut());
        drop(stale);
        let client = Client::connect(&self.inner.handle, &self.inner.config).await?;
        dead.client = Some(client);
        dead.is_fresh = true;
        Ok(dead)
    }

    /// How many open connections are waiting to be used.
    pub fn idle(&self) -> usize {
        self.inner.idle.borrow().len()
    }
}
