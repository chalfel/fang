//! The wire protocol, version 3, with no IO: writers that append frontend
//! messages to a buffer, and readers over the bytes of backend messages.

// ---- Frontend messages

fn begin(out: &mut Vec<u8>, tag: u8) -> usize {
    out.push(tag);
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0]);
    start
}

/// Fills in the length of the message whose length field is at `start`.
fn finish(out: &mut Vec<u8>, start: usize) {
    let length = ((out.len() - start) as u32).to_be_bytes();
    out[start] = length[0];
    out[start + 1] = length[1];
    out[start + 2] = length[2];
    out[start + 3] = length[3];
}

fn text(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    out.push(0);
}

pub fn startup(out: &mut Vec<u8>, user: &[u8], database: &[u8]) {
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0, 0, 3, 0, 0]);
    text(out, b"user");
    text(out, user);
    text(out, b"database");
    text(out, database);
    text(out, b"client_encoding");
    text(out, b"UTF8");
    out.push(0);
    finish(out, start);
}

pub fn password(out: &mut Vec<u8>, password: &[u8]) {
    let start = begin(out, b'p');
    text(out, password);
    finish(out, start);
}

pub fn sasl_initial(out: &mut Vec<u8>, mechanism: &[u8], data: &[u8]) {
    let start = begin(out, b'p');
    text(out, mechanism);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    finish(out, start);
}

pub fn sasl_response(out: &mut Vec<u8>, data: &[u8]) {
    let start = begin(out, b'p');
    out.extend_from_slice(data);
    finish(out, start);
}

pub fn query(out: &mut Vec<u8>, sql: &[u8]) {
    let start = begin(out, b'Q');
    text(out, sql);
    finish(out, start);
}

/// Prepares `sql` as `name`, leaving every parameter's type to the server.
pub fn parse(out: &mut Vec<u8>, name: &[u8], sql: &[u8]) {
    let start = begin(out, b'P');
    text(out, name);
    text(out, sql);
    out.extend_from_slice(&[0, 0]);
    finish(out, start);
}

/// Binds the unnamed portal. Parameters and results are all in text format.
pub fn bind(out: &mut Vec<u8>, statement: &[u8], parameters: &[Option<&[u8]>]) {
    let start = begin(out, b'B');
    out.push(0);
    text(out, statement);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&(parameters.len() as u16).to_be_bytes());
    let mut i = 0;
    while i < parameters.len() {
        match parameters[i] {
            Some(value) => {
                out.extend_from_slice(&(value.len() as u32).to_be_bytes());
                out.extend_from_slice(value);
            }
            None => out.extend_from_slice(&[0xff, 0xff, 0xff, 0xff]),
        }
        i += 1;
    }
    out.extend_from_slice(&[0, 0]);
    finish(out, start);
}

pub fn describe_portal(out: &mut Vec<u8>) {
    out.extend_from_slice(&[b'D', 0, 0, 0, 6, b'P', 0]);
}

pub fn execute(out: &mut Vec<u8>) {
    out.extend_from_slice(&[b'E', 0, 0, 0, 9, 0, 0, 0, 0, 0]);
}

pub fn sync(out: &mut Vec<u8>) {
    out.extend_from_slice(&[b'S', 0, 0, 0, 4]);
}

pub fn terminate(out: &mut Vec<u8>) {
    out.extend_from_slice(&[b'X', 0, 0, 0, 4]);
}

// ---- Backend messages

pub enum Frame {
    /// A whole message: its tag, and where its body ends. The body starts at 5.
    Message(u8, usize),
    Partial,
    /// The length is impossible, or over the limit.
    Bad,
}

/// Frames the message that starts at `buffer[0]`.
pub fn frame(buffer: &[u8], max_message: usize) -> Frame {
    if buffer.len() < 5 {
        return Frame::Partial;
    }
    let length = u32::from_be_bytes([buffer[1], buffer[2], buffer[3], buffer[4]]) as usize;
    if length < 4 || length > max_message {
        return Frame::Bad;
    }
    if buffer.len() - 1 < length { Frame::Partial } else { Frame::Message(buffer[0], length + 1) }
}

/// Walks a message's body. A read past the end marks it as failed and gives zeros.
pub struct Reader<'a> {
    body: &'a [u8],
    at: usize,
    pub failed: bool,
}

impl<'a> Reader<'a> {
    pub fn new(body: &'a [u8]) -> Reader<'a> {
        Reader { body, at: 0, failed: false }
    }

    pub fn u8(&mut self) -> u8 {
        if self.at + 1 > self.body.len() {
            self.failed = true;
            return 0;
        }
        self.at += 1;
        self.body[self.at - 1]
    }

    pub fn u16(&mut self) -> u16 {
        if self.at + 2 > self.body.len() {
            self.failed = true;
            return 0;
        }
        self.at += 2;
        u16::from_be_bytes([self.body[self.at - 2], self.body[self.at - 1]])
    }

    pub fn u32(&mut self) -> u32 {
        if self.at + 4 > self.body.len() {
            self.failed = true;
            return 0;
        }
        self.at += 4;
        u32::from_be_bytes([self.body[self.at - 4], self.body[self.at - 3], self.body[self.at - 2], self.body[self.at - 1]])
    }

    pub fn bytes(&mut self, count: usize) -> &'a [u8] {
        if count > self.body.len() - self.at {
            self.failed = true;
            return &self.body[0..0];
        }
        self.at += count;
        &self.body[self.at - count..self.at]
    }

    /// Text up to a zero byte, which is skipped.
    pub fn text(&mut self) -> &'a [u8] {
        let start = self.at;
        while self.at < self.body.len() && self.body[self.at] != 0 {
            self.at += 1;
        }
        if self.at == self.body.len() {
            self.failed = true;
            return &self.body[0..0];
        }
        self.at += 1;
        &self.body[start..self.at - 1]
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let start = self.at;
        self.at = self.body.len();
        &self.body[start..]
    }

    pub fn is_empty(&self) -> bool {
        self.at == self.body.len()
    }
}

/// What the server said went wrong, from an `ErrorResponse`.
pub struct ServerError {
    pub severity: Vec<u8>,
    /// The five-character SQLSTATE, such as `23505`.
    pub code: Vec<u8>,
    pub message: Vec<u8>,
}

pub fn server_error(body: &[u8]) -> ServerError {
    let mut error = ServerError { severity: Vec::new(), code: Vec::new(), message: Vec::new() };
    let mut reader = Reader::new(body);
    loop {
        let kind = reader.u8();
        if kind == 0 || reader.failed {
            return error;
        }
        let value = reader.text();
        if kind == b'S' {
            error.severity = value.to_vec();
        } else if kind == b'C' {
            error.code = value.to_vec();
        } else if kind == b'M' {
            error.message = value.to_vec();
        }
    }
}

pub struct Column {
    pub name: Vec<u8>,
    pub type_oid: u32,
}

#[derive(Clone, Copy)]
struct Cell {
    start: usize,
    len: usize,
    is_null: bool,
}

/// A statement's result. Every value is in one buffer, in text format.
pub struct Rows {
    columns: Vec<Column>,
    data: Vec<u8>,
    cells: Vec<Cell>,
    /// The count from the command's tag, such as the rows that an `UPDATE` changed.
    pub affected: u64,
}

impl Rows {
    pub fn new() -> Rows {
        Rows { columns: Vec::new(), data: Vec::new(), cells: Vec::new(), affected: 0 }
    }

    pub fn columns(&self) -> &[Column] {
        &self.columns
    }

    pub fn len(&self) -> usize {
        if self.columns.is_empty() { 0 } else { self.cells.len() / self.columns.len() }
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    /// A value's text, or `None` for a null or a place that doesn't exist.
    pub fn get(&self, row: usize, column: usize) -> Option<&[u8]> {
        if column >= self.columns.len() || row >= self.len() {
            return None;
        }
        let cell = self.cells[row * self.columns.len() + column];
        if cell.is_null { None } else { Some(&self.data[cell.start..cell.start + cell.len]) }
    }

    pub fn get_i64(&self, row: usize, column: usize) -> Option<i64> {
        let digits = self.get(row, column)?;
        let is_negative = !digits.is_empty() && digits[0] == b'-';
        let mut i = if is_negative { 1 } else { 0 };
        if i == digits.len() || digits.len() - i > 18 {
            return None;
        }
        let mut value: i64 = 0;
        while i < digits.len() {
            if digits[i] < b'0' || digits[i] > b'9' {
                return None;
            }
            value = value * 10 + (digits[i] - b'0') as i64;
            i += 1;
        }
        Some(if is_negative { -value } else { value })
    }

    pub fn get_bool(&self, row: usize, column: usize) -> Option<bool> {
        match self.get(row, column)? {
            b"t" => Some(true),
            b"f" => Some(false),
            _ => None,
        }
    }

    /// Takes a `RowDescription`. It gives `false` if the message is malformed.
    pub fn describe(&mut self, body: &[u8]) -> bool {
        let mut reader = Reader::new(body);
        let count = reader.u16();
        self.columns.clear();
        self.cells.clear();
        self.data.clear();
        let mut i = 0;
        while i < count {
            let name = reader.text().to_vec();
            reader.bytes(6);
            let type_oid = reader.u32();
            reader.bytes(8);
            if reader.failed {
                return false;
            }
            self.columns.push(Column { name, type_oid });
            i += 1;
        }
        !reader.failed && reader.is_empty()
    }

    /// Takes a `DataRow`. It gives `false` if the message is malformed.
    pub fn push(&mut self, body: &[u8]) -> bool {
        let mut reader = Reader::new(body);
        let count = reader.u16() as usize;
        if count != self.columns.len() {
            return false;
        }
        let before = self.cells.len();
        let mut i = 0;
        while i < count {
            let length = reader.u32();
            if length == 0xffff_ffff {
                self.cells.push(Cell { start: 0, len: 0, is_null: true });
            } else {
                let value = reader.bytes(length as usize);
                self.cells.push(Cell { start: self.data.len(), len: value.len(), is_null: false });
                self.data.extend_from_slice(value);
            }
            i += 1;
        }
        if reader.failed || !reader.is_empty() {
            self.cells.truncate(before);
            return false;
        }
        true
    }

    /// Takes a `CommandComplete`, whose tag ends with a count for most commands.
    pub fn complete(&mut self, body: &[u8]) {
        let mut end = body.len();
        if end > 0 && body[end - 1] == 0 {
            end -= 1;
        }
        let mut start = end;
        while start > 0 && body[start - 1] >= b'0' && body[start - 1] <= b'9' && end - start < 18 {
            start -= 1;
        }
        let mut value = 0;
        let mut i = start;
        while i < end {
            value = value * 10 + (body[i] - b'0') as u64;
            i += 1;
        }
        self.affected = value;
    }
}
