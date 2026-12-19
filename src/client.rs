//! A connection, over the coil runtime. Each call writes its messages into one
//! buffer, sends that once, and reads the answers, waiting without blocking
//! its thread.

use std::time::Duration;

use coil::{Handle, TcpStream};

use crate::crypto::base64_encode;
use crate::protocol::{self, Frame, Reader, Rows, ServerError};
use crate::scram::Scram;
use crate::sys;

const INITIAL_BUFFER: usize = 16 * 1024;
/// The largest backend message that is accepted.
const MAX_MESSAGE: usize = 256 * 1024 * 1024;

pub enum Error {
    /// A system call failed, with this negated error number.
    Io(isize),
    /// The server closed the connection.
    Closed,
    /// The server didn't answer the connection in time.
    Timeout,
    /// The server sent something that isn't the protocol.
    Protocol(&'static str),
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
            Error::Protocol(what) => what.as_bytes().to_vec(),
            Error::Auth(what) => what.as_bytes().to_vec(),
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

/// A statement that the server has parsed, for this connection only.
pub struct Statement {
    name: Vec<u8>,
}

pub struct Client {
    stream: TcpStream,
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
        let stream = match handle.connect(config.address, config.port).await {
            Ok(stream) => stream,
            Err(error) => return Err(Error::Io(error)),
        };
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
        !self.is_broken && self.owed == 0 && self.queued == 0 && self.status == b'I'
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
            match self.stream.read(&mut self.input[self.filled..]).await {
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
        let mut rows = Rows::new();
        let mut failure: Option<Error> = None;
        loop {
            let (tag, from, to) = match self.next().await {
                Ok(message) => message,
                // A fatal error is the server's last word before it hangs up.
                Err(error) => return Err(failure.unwrap_or(error)),
            };
            let body = &self.input[from..to];
            if tag == b'D' {
                if !rows.push(body) {
                    self.is_broken = true;
                    return Err(Error::Protocol("a malformed row"));
                }
            } else if tag == b'T' {
                if !rows.describe(body) {
                    self.is_broken = true;
                    return Err(Error::Protocol("a malformed row description"));
                }
            } else if tag == b'C' {
                rows.complete(body);
            } else if tag == b'E' {
                if failure.is_none() {
                    failure = Some(Error::Server(protocol::server_error(body)));
                }
            } else if tag == b'Z' {
                self.status = if to > from { body[0] } else { b'I' };
                if self.owed > 0 {
                    self.owed -= 1;
                }
                return match failure {
                    Some(error) => Err(error),
                    None => Ok(rows),
                };
            }
            // Notices, parameter changes, notifications and the extended
            // protocol's acknowledgements need no action.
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
    pub async fn execute(&mut self, sql: &str, parameters: &[Option<&[u8]>]) -> Result<Rows, Error> {
        self.flush_queue().await?;
        protocol::parse(&mut self.output, b"", sql.as_bytes());
        self.queue_bound(b"", parameters);
        self.queued = 0;
        self.owed += 1;
        self.send().await?;
        self.result().await
    }

    /// Has the server parse and plan `sql` once, to run many times.
    pub async fn prepare(&mut self, sql: &str) -> Result<Statement, Error> {
        self.flush_queue().await?;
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

    /// Runs what is queued before a call that isn't part of the pipeline.
    async fn flush_queue(&mut self) -> Result<(), Error> {
        if self.queued > 0 {
            self.flush().await?;
        }
        Ok(())
    }

    /// Says goodbye and closes the socket.
    pub async fn close(mut self) {
        self.output.clear();
        protocol::terminate(&mut self.output);
        let _ = self.send().await;
    }
}
