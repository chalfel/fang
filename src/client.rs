//! A connection, over the coil runtime. Each call writes its messages into one
//! buffer, sends that once, and reads the answers, waiting without blocking
//! its thread.

use std::ops::{Deref, DerefMut};
use std::time::{Duration, Instant};

use coil::{Deadline, Handle, TIMED_OUT, TcpStream, TlsStream};

use crate::crypto::base64_encode;
use crate::protocol::{self, Frame, Notification, Reader, Rows, ServerError};
use crate::scram::Scram;
use crate::sys;

const INITIAL_BUFFER: usize = 16 * 1024;
/// The largest backend message that is accepted.
const MAX_MESSAGE: usize = 256 * 1024 * 1024;
/// How long the server has to stop a query that was cancelled for taking too long.
const CANCEL_GRACE_SECONDS: u64 = 5;
/// How much of the data of a `COPY` goes in one message.
const COPY_CHUNK: usize = 64 * 1024;

/// Whether a connection is encrypted.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SslMode {
    /// Never.
    Disable,
    /// If the server can. This is the default.
    Prefer,
    /// Always: a server that can't is an error.
    Require,
}

/// A connection's socket, bare or under TLS.
enum Stream {
    Plain(TcpStream),
    Tls(TlsStream),
}

impl Stream {
    async fn read(&mut self, buffer: &mut [u8], deadline: Option<&Deadline>) -> Result<usize, isize> {
        match self {
            Stream::Plain(stream) => match deadline {
                Some(deadline) => stream.read_by(buffer, deadline).await,
                None => stream.read(buffer).await,
            },
            Stream::Tls(stream) => match deadline {
                Some(deadline) => stream.read_by(buffer, deadline).await,
                None => stream.read(buffer).await,
            },
        }
    }

    async fn write_all(&mut self, bytes: &[u8]) -> Result<(), isize> {
        match self {
            Stream::Plain(stream) => stream.write_all(bytes).await,
            Stream::Tls(stream) => stream.write_all(bytes).await,
        }
    }
}

/// Connects, and puts the socket under TLS if `mode` and the server say so.
async fn open(handle: &Handle, address: [u8; 4], port: u16, mode: SslMode, name: &Option<String>) -> Result<Stream, Error> {
    let mut can_fall_back = mode == SslMode::Prefer;
    loop {
        let stream = match handle.connect(address, port).await {
            Ok(stream) => stream,
            Err(error) => return Err(Error::Io(error)),
        };
        if mode == SslMode::Disable || (mode == SslMode::Prefer && !can_fall_back) {
            return Ok(Stream::Plain(stream));
        }
        let mut request = Vec::with_capacity(8);
        protocol::ssl_request(&mut request);
        if let Err(error) = stream.write_all(&request).await {
            return Err(Error::Io(error));
        }
        // One byte, and not one more: what follows it belongs to TLS.
        let mut answer = [0u8; 1];
        match stream.read(&mut answer).await {
            Ok(1) => {}
            Ok(_) => return Err(Error::Closed),
            Err(error) => return Err(Error::Io(error)),
        }
        if answer[0] == b'N' {
            if mode == SslMode::Require {
                return Err(Error::Tls("the server doesn't speak TLS"));
            }
            return Ok(Stream::Plain(stream));
        }
        if answer[0] != b'S' {
            return Err(Error::Protocol("a bad answer to the request for TLS"));
        }
        let name = match name {
            Some(name) => Some(name.as_str()),
            None => None,
        };
        match TlsStream::connect_unverified(stream, name).await {
            Ok(stream) => return Ok(Stream::Tls(stream)),
            // With `Prefer`, a server whose TLS this client can't speak is
            // tried again without it.
            Err(_) if can_fall_back => can_fall_back = false,
            Err(_) => return Err(Error::Tls("the TLS handshake failed")),
        }
    }
}

pub enum Error {
    /// A system call failed, with this negated error number.
    Io(isize),
    /// The server closed the connection.
    Closed,
    /// The server didn't answer the connection in time.
    Timeout,
    /// A statement ran past `Config::query_timeout` and was cancelled. The
    /// connection is still usable, unless the server didn't stop in time.
    QueryTimeout,
    /// A `commit` found that the transaction had failed, so the server rolled it back.
    RolledBack,
    /// The server sent something that isn't the protocol.
    Protocol(&'static str),
    /// The connection couldn't be encrypted as `SslMode::Require` asks.
    Tls(&'static str),
    /// Authentication couldn't be done, or the server failed to prove itself.
    Auth(&'static str),
    /// The server refused a statement. The connection is still usable.
    Server(ServerError),
}

impl Error {
    /// A short description, for logs.
    pub fn text(&self) -> Vec<u8> {
        match self {
            Error::Io(number) => {
                let mut text = b"system call failed with error ".to_vec();
                let mut value = if *number < 0 { -*number } else { *number } as usize;
                let mut digits = [0u8; 20];
                let mut at = 20;
                loop {
                    at -= 1;
                    digits[at] = b'0' + (value % 10) as u8;
                    value /= 10;
                    if value == 0 {
                        break;
                    }
                }
                text.extend_from_slice(&digits[at..20]);
                text
            }
            Error::Closed => b"the server closed the connection".to_vec(),
            Error::Timeout => b"the server took too long to connect".to_vec(),
            Error::QueryTimeout => b"the statement took too long and was cancelled".to_vec(),
            Error::RolledBack => b"the transaction had failed, so it was rolled back".to_vec(),
            Error::Protocol(what) => what.as_bytes().to_vec(),
            Error::Auth(what) => what.as_bytes().to_vec(),
            Error::Tls(what) => what.as_bytes().to_vec(),
            Error::Server(error) => {
                let mut text = error.code.clone();
                text.extend_from_slice(b": ");
                text.extend_from_slice(&error.message);
                text
            }
        }
    }
}

pub struct Config {
    address: [u8; 4],
    port: u16,
    user: Vec<u8>,
    password: Vec<u8>,
    database: Vec<u8>,
    connect_timeout: Duration,
    query_timeout: Option<Duration>,
    statement_cache: usize,
    ssl_mode: SslMode,
    server_name: Option<String>,
}

impl Clone for Config {
    fn clone(&self) -> Config {
        Config {
            address: self.address,
            port: self.port,
            user: self.user.clone(),
            password: self.password.clone(),
            database: self.database.clone(),
            connect_timeout: self.connect_timeout,
            query_timeout: self.query_timeout,
            statement_cache: self.statement_cache,
            ssl_mode: self.ssl_mode,
            server_name: self.server_name.clone(),
        }
    }
}

impl Config {
    /// For a server on this machine's port 5432, with `user` as the database too.
    pub fn new(user: &str) -> Config {
        Config {
            address: [127, 0, 0, 1],
            port: 5432,
            user: user.as_bytes().to_vec(),
            password: Vec::new(),
            database: user.as_bytes().to_vec(),
            connect_timeout: Duration::from_secs(5),
            query_timeout: None,
            statement_cache: 64,
            ssl_mode: SslMode::Prefer,
            server_name: None,
        }
    }

    /// The server's IPv4 address. Names aren't resolved yet.
    pub fn address(mut self, a: u8, b: u8, c: u8, d: u8) -> Config {
        self.address = [a, b, c, d];
        self
    }

    pub fn port(mut self, port: u16) -> Config {
        self.port = port;
        self
    }

    pub fn password(mut self, password: &str) -> Config {
        self.password = password.as_bytes().to_vec();
        self
    }

    pub fn database(mut self, database: &str) -> Config {
        self.database = database.as_bytes().to_vec();
        self
    }

    /// How long connecting and authenticating may take. The default is 5 seconds.
    pub fn connect_timeout(mut self, duration: Duration) -> Config {
        self.connect_timeout = duration;
        self
    }
}

impl Config {
    /// How long one statement may run. Past it, the server is asked to cancel
    /// the statement, and the call gives `Error::QueryTimeout`. The default is no limit.
    pub fn query_timeout(mut self, duration: Duration) -> Config {
        self.query_timeout = Some(duration);
        self
    }

    /// Whether to encrypt the connection with TLS 1.3. The default is
    /// `SslMode::Prefer`: encrypted when the server can.
    ///
    /// The server's certificate isn't checked, as with libpq's
    /// `sslmode=require`: nobody who listens can read the connection, but
    /// somebody who stands between the two ends can pose as the server.
    pub fn ssl_mode(mut self, mode: SslMode) -> Config {
        self.ssl_mode = mode;
        self
    }

    /// The server's host name, which hosted services need in the TLS
    /// handshake to tell which database is meant.
    pub fn server_name(mut self, name: &str) -> Config {
        self.server_name = Some(String::from(name));
        self
    }

    /// How many of the statements that `execute` runs stay prepared on a
    /// connection, so that running one again skips its parsing and planning.
    /// The default is 64, and 0 keeps none.
    pub fn statement_cache(mut self, size: usize) -> Config {
        self.statement_cache = size;
        self
    }
}

/// What it takes to stop the statement that a connection is running, from
/// another task: `Client::canceller` gives one.
pub struct Canceller {
    handle: Handle,
    address: [u8; 4],
    port: u16,
    pid: u32,
    key: u32,
    ssl_mode: SslMode,
    server_name: Option<String>,
}

impl Canceller {
    /// Asks the server to cancel what the connection is running. The
    /// statement then fails with code `57014`. If it has already finished,
    /// nothing happens.
    pub async fn cancel(&self) -> Result<(), Error> {
        // Encrypted if the connection is, so that it takes the same road to the server.
        let mut stream = open(&self.handle, self.address, self.port, self.ssl_mode, &self.server_name).await?;
        let mut message = Vec::with_capacity(16);
        protocol::cancel_request(&mut message, self.pid, self.key);
        match stream.write_all(&message).await {
            Ok(()) => Ok(()),
            Err(error) => Err(Error::Io(error)),
        }
    }
}

/// A statement that the server has parsed, for this connection only.
pub struct Statement {
    name: Vec<u8>,
}

pub struct Client {
    stream: Stream,
    input: Vec<u8>,
    /// `input[start..filled]` is what has been received and not yet used.
    start: usize,
    filled: usize,
    output: Vec<u8>,
    /// How many `Sync`s are queued in `output`, so how many results are owed.
    queued: usize,
    statements: u32,
    /// How many `ReadyForQuery`s the server still owes for what was sent.
    owed: usize,
    /// Set by a failure after which the connection can't be used.
    is_broken: bool,
    /// `I` when idle, `T` in a transaction, and `E` in a failed one.
    pub status: u8,
    handle: Handle,
    address: [u8; 4],
    port: u16,
    /// The server's process for this connection, and the key to cancel it with.
    pid: u32,
    key: u32,
    query_timeout: Option<Duration>,
    /// `Require` if the connection is encrypted, and `Disable` if it isn't.
    ssl_mode: SslMode,
    server_name: Option<String>,
    deadline: Deadline,
    /// Whether reads give up at the deadline.
    is_timed: bool,
    notifications: Vec<Notification>,
    /// Set when a `Transaction` is dropped unfinished: the next call rolls back first.
    owes_rollback: bool,
    /// The statements that `execute` keeps prepared: their SQL and their
    /// names, the most recently used first.
    cache: Vec<(Vec<u8>, Vec<u8>)>,
    cache_size: usize,
    /// Names of statements pushed out of the cache, to free with the next call.
    evicted: Vec<Vec<u8>>,
    /// Whether the server has parsed a statement since the last send.
    has_parsed: bool,
    opened: Instant,
    used: Instant,
}

impl Client {
    /// Connects on `handle`'s runtime, and authenticates.
    pub async fn connect(handle: &Handle, config: &Config) -> Result<Client, Error> {
        match handle.timeout(config.connect_timeout, Client::start(handle, config)).await {
            Some(result) => result,
            None => Err(Error::Timeout),
        }
    }

    async fn start(handle: &Handle, config: &Config) -> Result<Client, Error> {
        let stream = open(handle, config.address, config.port, config.ssl_mode, &config.server_name).await?;
        let ssl_mode = if matches!(stream, Stream::Tls(_)) { SslMode::Require } else { SslMode::Disable };
        let mut input = Vec::new();
        input.resize(INITIAL_BUFFER, 0);
        let mut client = Client {
            stream,
            input,
            start: 0,
            filled: 0,
            output: Vec::with_capacity(1024),
            queued: 0,
            statements: 0,
            owed: 0,
            is_broken: false,
            status: b'I',
            handle: handle.clone(),
            address: config.address,
            port: config.port,
            pid: 0,
            key: 0,
            query_timeout: config.query_timeout,
            ssl_mode,
            server_name: config.server_name.clone(),
            deadline: handle.deadline(config.connect_timeout),
            is_timed: false,
            notifications: Vec::new(),
            owes_rollback: false,
            cache: Vec::new(),
            cache_size: config.statement_cache,
            evicted: Vec::new(),
            has_parsed: false,
            opened: Instant::now(),
            used: Instant::now(),
        };
        protocol::startup(&mut client.output, &config.user, &config.database);
        client.send().await?;
        client.authenticate(config).await?;
        Ok(client)
    }

    /// Whether a failure has left the connection unusable.
    pub fn is_broken(&self) -> bool {
        self.is_broken
    }

    /// Whether the connection can take another call: it hasn't failed, the
    /// server owes it nothing, and no transaction is open.
    pub fn is_idle(&self) -> bool {
        !self.is_broken && self.owed == 0 && self.queued == 0 && self.status == b'I' && !self.owes_rollback
    }

    /// How long ago the connection was opened.
    pub fn age(&self) -> Duration {
        self.opened.elapsed()
    }

    /// How long ago the connection last finished a call.
    pub fn idle_for(&self) -> Duration {
        self.used.elapsed()
    }

    /// The server's process for this connection, as `pg_backend_pid()` gives it.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// What another task needs to cancel a statement that this connection runs.
    pub fn canceller(&self) -> Canceller {
        Canceller {
            handle: self.handle.clone(),
            address: self.address,
            port: self.port,
            pid: self.pid,
            key: self.key,
            ssl_mode: self.ssl_mode,
            server_name: self.server_name.clone(),
        }
    }

    /// Whether the connection is under TLS.
    pub fn is_encrypted(&self) -> bool {
        self.ssl_mode == SslMode::Require
    }

    /// Changes the limit that `Config::query_timeout` set, for the calls that follow.
    pub fn set_query_timeout(&mut self, limit: Option<Duration>) {
        self.query_timeout = limit;
    }

    async fn authenticate(&mut self, config: &Config) -> Result<(), Error> {
        let mut scram: Option<Scram> = None;
        let mut is_proved = false;
        loop {
            let (tag, from, to) = self.next().await?;
            if tag == b'E' {
                return Err(Error::Server(protocol::server_error(&self.input[from..to])));
            }
            if tag == b'Z' {
                // A server that asked for SCRAM has to finish it.
                if scram.is_some() && !is_proved {
                    return Err(Error::Auth("the server skipped its proof"));
                }
                self.status = if to > from { self.input[from] } else { b'I' };
                return Ok(());
            }
            if tag == b'K' {
                let mut reader = Reader::new(&self.input[from..to]);
                self.pid = reader.u32();
                self.key = reader.u32();
                continue;
            }
            if tag != b'R' {
                continue;
            }
            let mut reader = Reader::new(&self.input[from..to]);
            let kind = reader.u32();
            if reader.failed {
                return Err(Error::Protocol("a short authentication message"));
            }
            if kind == 0 {
                continue;
            } else if kind == 3 {
                protocol::password(&mut self.output, &config.password);
            } else if kind == 10 {
                let mut is_offered = false;
                loop {
                    let mechanism = reader.text();
                    if reader.failed || mechanism.is_empty() {
                        break;
                    }
                    if mechanism == b"SCRAM-SHA-256" {
                        is_offered = true;
                    }
                }
                if !is_offered {
                    return Err(Error::Auth("the server offers no SCRAM-SHA-256"));
                }
                let mut raw = [0u8; 18];
                if !sys::random(&mut raw) {
                    return Err(Error::Auth("no random bytes for a nonce"));
                }
                let mut nonce = Vec::with_capacity(24);
                base64_encode(&raw, &mut nonce);
                let exchange = Scram::new(b"", &config.password, &nonce);
                protocol::sasl_initial(&mut self.output, b"SCRAM-SHA-256", &exchange.client_first());
                scram = Some(exchange);
            } else if kind == 11 {
                let answer = match &mut scram {
                    Some(exchange) => exchange.client_final(reader.rest()),
                    None => None,
                };
                match answer {
                    Some(answer) => protocol::sasl_response(&mut self.output, &answer),
                    None => return Err(Error::Auth("a bad SCRAM challenge")),
                }
            } else if kind == 12 {
                is_proved = match &scram {
                    Some(exchange) => exchange.verify(reader.rest()),
                    None => false,
                };
                if !is_proved {
                    return Err(Error::Auth("the server doesn't know the password"));
                }
                continue;
            } else {
                return Err(Error::Auth("an authentication method that isn't supported"));
            }
            self.send().await?;
        }
    }

    /// Sends all of the output buffer.
    async fn send(&mut self) -> Result<(), Error> {
        let sent = self.stream.write_all(&self.output).await;
        self.output.clear();
        match sent {
            Ok(()) => Ok(()),
            Err(error) => {
                self.is_broken = true;
                Err(Error::Io(error))
            }
        }
    }

    /// The next message: its tag, and where its body is in `input`.
    async fn next(&mut self) -> Result<(u8, usize, usize), Error> {
        loop {
            match protocol::frame(&self.input[self.start..self.filled], MAX_MESSAGE) {
                Frame::Message(tag, end) => {
                    let from = self.start + 5;
                    let to = self.start + end;
                    self.start = to;
                    return Ok((tag, from, to));
                }
                Frame::Bad => {
                    self.is_broken = true;
                    return Err(Error::Protocol("a message with an impossible length"));
                }
                Frame::Partial => {}
            }
            if self.start > 0 {
                self.input.copy_within(self.start..self.filled, 0);
                self.filled -= self.start;
                self.start = 0;
            }
            if self.filled == self.input.len() {
                let size = self.input.len();
                self.input.resize(size * 2, 0);
            }
            let deadline = if self.is_timed { Some(&self.deadline) } else { None };
            let read = self.stream.read(&mut self.input[self.filled..], deadline).await;
            match read {
                // The limit passed. The connection is whole: nothing was half read.
                Err(TIMED_OUT) if self.is_timed => return Err(Error::QueryTimeout),
                Ok(0) => {
                    self.is_broken = true;
                    return Err(Error::Closed);
                }
                Ok(count) => self.filled += count,
                Err(error) => {
                    self.is_broken = true;
                    return Err(Error::Io(error));
                }
            }
        }
    }

    /// Reads up to the next `ReadyForQuery`.
    async fn result(&mut self) -> Result<Rows, Error> {
        self.result_of_copy(None, None).await
    }

    /// Reads up to the next `ReadyForQuery`. If the server asks for the data
    /// of a `COPY`, it gets `copy_in`, and what it sends for one goes to `copy_out`.
    async fn result_of_copy(&mut self, copy_in: Option<&[u8]>, mut copy_out: Option<&mut Vec<u8>>) -> Result<Rows, Error> {
        let mut rows = Rows::new();
        let mut failure: Option<Error> = None;
        let mut has_timed_out = false;
        self.is_timed = false;
        if let Some(limit) = self.query_timeout {
            self.deadline.reset(limit);
            self.is_timed = true;
        }
        loop {
            let (tag, from, to) = match self.next().await {
                Ok(message) => message,
                Err(Error::QueryTimeout) if !has_timed_out => {
                    // Ask the server to stop, and give it a while to say that it did.
                    has_timed_out = true;
                    let _ = self.handle.timeout(Duration::from_secs(CANCEL_GRACE_SECONDS), self.canceller().cancel()).await;
                    self.deadline.reset(Duration::from_secs(CANCEL_GRACE_SECONDS));
                    continue;
                }
                Err(Error::QueryTimeout) => {
                    self.is_timed = false;
                    self.is_broken = true;
                    return Err(Error::QueryTimeout);
                }
                // A fatal error is the server's last word before it hangs up.
                Err(error) => {
                    self.is_timed = false;
                    return Err(failure.unwrap_or(error));
                }
            };
            if tag == b'D' {
                if !rows.push(&self.input[from..to]) {
                    self.is_broken = true;
                    return Err(Error::Protocol("a malformed row"));
                }
            } else if tag == b'T' {
                if !rows.describe(&self.input[from..to]) {
                    self.is_broken = true;
                    return Err(Error::Protocol("a malformed row description"));
                }
            } else if tag == b'C' {
                rows.complete(&self.input[from..to]);
            } else if tag == b'E' {
                if failure.is_none() {
                    failure = Some(Error::Server(protocol::server_error(&self.input[from..to])));
                }
            } else if tag == b'1' {
                self.has_parsed = true;
            } else if tag == b'A' {
                if let Some(notification) = protocol::notification(&self.input[from..to]) {
                    self.notifications.push(notification);
                }
            } else if tag == b'G' {
                // The server waits for the data of a `COPY ... FROM STDIN`.
                match copy_in {
                    Some(data) => {
                        let mut sent = 0;
                        while sent < data.len() {
                            let end = if data.len() - sent > COPY_CHUNK { sent + COPY_CHUNK } else { data.len() };
                            protocol::copy_data(&mut self.output, &data[sent..end]);
                            sent = end;
                        }
                        protocol::copy_done(&mut self.output);
                    }
                    None => protocol::copy_fail(&mut self.output, b"this call carries no data: use copy_in"),
                }
                self.send().await?;
            } else if tag == b'd' {
                if let Some(out) = &mut copy_out {
                    out.extend_from_slice(&self.input[from..to]);
                }
            } else if tag == b'Z' {
                self.status = if to > from { self.input[from] } else { b'I' };
                if self.owed > 0 {
                    self.owed -= 1;
                }
                self.is_timed = false;
                self.used = Instant::now();
                if has_timed_out {
                    return Err(Error::QueryTimeout);
                }
                return match failure {
                    Some(error) => Err(error),
                    None => Ok(rows),
                };
            }
            // Notices, parameter changes and the extended protocol's
            // acknowledgements need no action.
        }
    }

    /// Runs SQL with no parameters. Of several statements, the result is the last one's.
    pub async fn query(&mut self, sql: &str) -> Result<Rows, Error> {
        self.flush_queue().await?;
        protocol::query(&mut self.output, sql.as_bytes());
        self.owed += 1;
        self.send().await?;
        self.result().await
    }

    /// Runs one statement with parameters, which are `$1`, `$2` and so on in
    /// `sql`. Each is its value's text, or `None` for a null.
    ///
    /// The statement stays prepared on the connection, so running the same
    /// SQL again skips its parsing: see `Config::statement_cache`.
    pub async fn execute(&mut self, sql: &str, parameters: &[Option<&[u8]>]) -> Result<Rows, Error> {
        self.flush_queue().await?;
        if self.cache_size == 0 {
            return self.execute_unnamed(sql, parameters).await;
        }
        let mut found: Option<usize> = None;
        let mut i = 0;
        while i < self.cache.len() {
            if self.cache[i].0 == sql.as_bytes() {
                found = Some(i);
                break;
            }
            i += 1;
        }
        self.free_evicted();
        let name = match found {
            Some(at) => {
                let entry = self.cache.remove(at);
                let name = entry.1.clone();
                self.cache.insert(0, entry);
                name
            }
            None => {
                let name = self.new_name();
                protocol::parse(&mut self.output, &name, sql.as_bytes());
                name
            }
        };
        self.has_parsed = false;
        self.queue_bound(&name, parameters);
        self.queued = 0;
        self.owed += 1;
        self.send().await?;
        let result = self.result().await;
        if found.is_none() && self.has_parsed {
            // The statement exists on the server now, whatever became of its run.
            self.cache.insert(0, (sql.as_bytes().to_vec(), name));
            if self.cache.len() > self.cache_size {
                if let Some(last) = self.cache.pop() {
                    self.evicted.push(last.1);
                }
            }
            return result;
        }
        match result {
            // The tables changed under a kept statement, or something freed
            // it: outside a transaction, it can go again from scratch.
            Err(Error::Server(error)) if found.is_some() && self.status == b'I' && (error.code == b"0A000" || error.code == b"26000") => {
                let entry = self.cache.remove(0);
                self.evicted.push(entry.1);
                self.execute_unnamed(sql, parameters).await
            }
            result => result,
        }
    }

    async fn execute_unnamed(&mut self, sql: &str, parameters: &[Option<&[u8]>]) -> Result<Rows, Error> {
        self.free_evicted();
        protocol::parse(&mut self.output, b"", sql.as_bytes());
        self.queue_bound(b"", parameters);
        self.queued = 0;
        self.owed += 1;
        self.send().await?;
        self.result().await
    }

    /// Queues the freeing of the statements that left the cache, ahead of
    /// whatever is about to be sent.
    fn free_evicted(&mut self) {
        while let Some(name) = self.evicted.pop() {
            protocol::close_statement(&mut self.output, &name);
        }
    }

    fn new_name(&mut self) -> Vec<u8> {
        let mut name = b"s".to_vec();
        let mut number = self.statements;
        self.statements += 1;
        loop {
            name.push(b'0' + (number % 10) as u8);
            number /= 10;
            if number == 0 {
                break;
            }
        }
        name
    }

    /// How many statements `execute` keeps prepared on this connection.
    pub fn cached_statements(&self) -> usize {
        self.cache.len()
    }

    /// Has the server parse and plan `sql` once, to run many times.
    pub async fn prepare(&mut self, sql: &str) -> Result<Statement, Error> {
        self.flush_queue().await?;
        let name = self.new_name();
        protocol::parse(&mut self.output, &name, sql.as_bytes());
        protocol::sync(&mut self.output);
        self.owed += 1;
        self.send().await?;
        self.result().await?;
        Ok(Statement { name })
    }

    fn queue_bound(&mut self, statement: &[u8], parameters: &[Option<&[u8]>]) {
        protocol::bind(&mut self.output, statement, parameters);
        protocol::describe_portal(&mut self.output);
        protocol::execute(&mut self.output);
        protocol::sync(&mut self.output);
        self.queued += 1;
    }

    pub async fn run(&mut self, statement: &Statement, parameters: &[Option<&[u8]>]) -> Result<Rows, Error> {
        self.flush_queue().await?;
        self.queue_bound(&statement.name, parameters);
        self.queued = 0;
        self.owed += 1;
        self.send().await?;
        self.result().await
    }

    /// Adds a run of `statement` to the pipeline. Nothing is sent until `flush`.
    pub fn queue(&mut self, statement: &Statement, parameters: &[Option<&[u8]>]) {
        self.queue_bound(&statement.name, parameters);
    }

    /// Sends every queued run in one write, and gives their results in order.
    /// One that the server refuses doesn't stop the others.
    pub async fn flush(&mut self) -> Result<Vec<Result<Rows, Error>>, Error> {
        let count = self.queued;
        self.queued = 0;
        self.owed += count;
        self.send().await?;
        let mut results = Vec::with_capacity(count);
        let mut i = 0;
        while i < count {
            match self.result().await {
                Ok(rows) => results.push(Ok(rows)),
                Err(Error::Server(error)) => results.push(Err(Error::Server(error))),
                Err(error) => return Err(error),
            }
            i += 1;
        }
        Ok(results)
    }

    /// Runs what is queued before a call that isn't part of the pipeline,
    /// and rolls back a transaction that was dropped unfinished.
    async fn flush_queue(&mut self) -> Result<(), Error> {
        if self.queued > 0 {
            self.flush().await?;
        }
        if self.owes_rollback {
            self.owes_rollback = false;
            protocol::query(&mut self.output, b"ROLLBACK");
            self.owed += 1;
            self.send().await?;
            self.result().await?;
        }
        Ok(())
    }

    /// Starts a transaction. What the guard runs is part of it, until its
    /// `commit` or `rollback`. A guard that is dropped without either rolls
    /// back, with the connection's next call.
    pub async fn begin(&mut self) -> Result<Transaction<'_>, Error> {
        self.query("BEGIN").await?;
        Ok(Transaction { client: self, is_finished: false })
    }

    /// Loads `data` with a `COPY ... FROM STDIN` statement, and gives how
    /// many rows went in. The data is in the format that the statement
    /// names: by default, a line per row with tabs between the values.
    pub async fn copy_in(&mut self, sql: &str, data: &[u8]) -> Result<u64, Error> {
        self.flush_queue().await?;
        protocol::query(&mut self.output, sql.as_bytes());
        self.owed += 1;
        self.send().await?;
        Ok(self.result_of_copy(Some(data), None).await?.affected)
    }

    /// Runs a `COPY ... TO STDOUT` statement, and gives all that it wrote.
    pub async fn copy_out(&mut self, sql: &str) -> Result<Vec<u8>, Error> {
        self.flush_queue().await?;
        protocol::query(&mut self.output, sql.as_bytes());
        self.owed += 1;
        self.send().await?;
        let mut out = Vec::new();
        self.result_of_copy(None, Some(&mut out)).await?;
        Ok(out)
    }

    /// Subscribes to a channel, whose name is quoted as needed.
    pub async fn listen(&mut self, channel: &str) -> Result<(), Error> {
        let mut sql = String::from("LISTEN \"");
        for letter in channel.chars() {
            if letter == '"' {
                sql.push('"');
            }
            sql.push(letter);
        }
        sql.push('"');
        self.query(&sql).await?;
        Ok(())
    }

    /// Sends `payload` to every session that listens to `channel`.
    pub async fn notify(&mut self, channel: &str, payload: &str) -> Result<(), Error> {
        self.execute("select pg_notify($1, $2)", &[Some(channel.as_bytes()), Some(payload.as_bytes())]).await?;
        Ok(())
    }

    /// The notifications that arrived while other calls were reading, oldest first.
    pub fn take_notifications(&mut self) -> Vec<Notification> {
        std::mem::take(&mut self.notifications)
    }

    /// The next notification: one that already arrived, or else it waits for
    /// one, for as long as `limit` says, and forever with `None`. It gives
    /// `Ok(None)` if the limit passes.
    pub async fn notification(&mut self, limit: Option<Duration>) -> Result<Option<Notification>, Error> {
        self.flush_queue().await?;
        if !self.notifications.is_empty() {
            return Ok(Some(self.notifications.remove(0)));
        }
        self.is_timed = false;
        if let Some(limit) = limit {
            self.deadline.reset(limit);
            self.is_timed = true;
        }
        let mut failure: Option<Error> = None;
        loop {
            let (tag, from, to) = match self.next().await {
                Ok(message) => message,
                Err(Error::QueryTimeout) => {
                    self.is_timed = false;
                    return Ok(None);
                }
                Err(error) => {
                    self.is_timed = false;
                    return Err(failure.unwrap_or(error));
                }
            };
            if tag == b'A' {
                if let Some(notification) = protocol::notification(&self.input[from..to]) {
                    self.is_timed = false;
                    return Ok(Some(notification));
                }
            } else if tag == b'E' {
                // Unasked, an error is the server saying why it is about to hang up.
                failure = Some(Error::Server(protocol::server_error(&self.input[from..to])));
            }
        }
    }

    /// Says goodbye and closes the socket.
    pub async fn close(mut self) {
        self.output.clear();
        protocol::terminate(&mut self.output);
        let _ = self.send().await;
    }
}

/// A transaction in progress: `Client::begin` gives one. It runs whatever a
/// `Client` runs.
pub struct Transaction<'a> {
    client: &'a mut Client,
    is_finished: bool,
}

impl Deref for Transaction<'_> {
    type Target = Client;

    fn deref(&self) -> &Client {
        self.client
    }
}

impl DerefMut for Transaction<'_> {
    fn deref_mut(&mut self) -> &mut Client {
        self.client
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.is_finished {
            self.client.owes_rollback = true;
        }
    }
}

fn quoted(prefix: &str, name: &str) -> String {
    let mut sql = String::from(prefix);
    sql.push('"');
    for letter in name.chars() {
        if letter == '"' {
            sql.push('"');
        }
        sql.push(letter);
    }
    sql.push('"');
    sql
}

impl Transaction<'_> {
    /// Makes the transaction's changes permanent. If a statement in it had
    /// failed, the server rolls back instead, and this gives `Error::RolledBack`.
    pub async fn commit(mut self) -> Result<(), Error> {
        self.is_finished = true;
        let rows = self.client.query("COMMIT").await?;
        if rows.command == b"ROLLBACK" { Err(Error::RolledBack) } else { Ok(()) }
    }

    /// Undoes the transaction's changes.
    pub async fn rollback(mut self) -> Result<(), Error> {
        self.is_finished = true;
        self.client.query("ROLLBACK").await?;
        Ok(())
    }

    /// Marks a point to roll back to without giving up the whole transaction.
    pub async fn savepoint(&mut self, name: &str) -> Result<(), Error> {
        self.client.query(&quoted("SAVEPOINT ", name)).await?;
        Ok(())
    }

    /// Undoes what was done since the savepoint, which also clears a failure since it.
    pub async fn rollback_to(&mut self, name: &str) -> Result<(), Error> {
        self.client.query(&quoted("ROLLBACK TO SAVEPOINT ", name)).await?;
        Ok(())
    }
}
