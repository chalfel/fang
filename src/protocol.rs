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

/// Asks the server to stop what the connection of `pid` is running. It goes
/// alone on a new connection, with the key that the server gave at startup.
pub fn cancel_request(out: &mut Vec<u8>, pid: u32, key: u32) {
    out.extend_from_slice(&[0, 0, 0, 16, 4, 210, 22, 46]);
    out.extend_from_slice(&pid.to_be_bytes());
    out.extend_from_slice(&key.to_be_bytes());
}

/// Asks, before anything else, whether the server will speak TLS. It answers with one byte.
pub fn ssl_request(out: &mut Vec<u8>) {
    out.extend_from_slice(&[0, 0, 0, 8, 4, 210, 22, 47]);
}

/// A piece of the data of a `COPY ... FROM STDIN`.
pub fn copy_data(out: &mut Vec<u8>, data: &[u8]) {
    let start = begin(out, b'd');
    out.extend_from_slice(data);
    finish(out, start);
}

pub fn copy_done(out: &mut Vec<u8>) {
    out.extend_from_slice(&[b'c', 0, 0, 0, 4]);
}

/// Gives up a `COPY ... FROM STDIN`, which then fails with this reason.
pub fn copy_fail(out: &mut Vec<u8>, reason: &[u8]) {
    let start = begin(out, b'f');
    text(out, reason);
    finish(out, start);
}

/// Frees a prepared statement.
pub fn close_statement(out: &mut Vec<u8>, name: &[u8]) {
    let start = begin(out, b'C');
    out.push(b'S');
    text(out, name);
    finish(out, start);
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

/// What another session sent with `NOTIFY`.
pub struct Notification {
    /// The server process of the session that sent it.
    pub pid: u32,
    pub channel: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Reads a `NotificationResponse`.
pub fn notification(body: &[u8]) -> Option<Notification> {
    let mut reader = Reader::new(body);
    let pid = reader.u32();
    let channel = reader.text().to_vec();
    let payload = reader.text().to_vec();
    if reader.failed { None } else { Some(Notification { pid, channel, payload }) }
}

/// Days from 1970-01-01 to a date of the Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = (if year >= 0 { year } else { year - 399 }) / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146097 + day_of_era - 719468
}

/// Digits at `text[*at..]`, at least `least` and at most `most` of them.
fn digits(text: &[u8], at: &mut usize, least: usize, most: usize) -> Option<i64> {
    let start = *at;
    let mut value = 0i64;
    while *at < text.len() && *at - start < most && text[*at] >= b'0' && text[*at] <= b'9' {
        value = value * 10 + (text[*at] - b'0') as i64;
        *at += 1;
    }
    if *at - start < least { None } else { Some(value) }
}

fn expect(text: &[u8], at: &mut usize, byte: u8) -> Option<()> {
    if *at < text.len() && text[*at] == byte {
        *at += 1;
        Some(())
    } else {
        None
    }
}

/// `YYYY-MM-DD` at the start of `text`, as days from 1970-01-01.
fn date(text: &[u8], at: &mut usize) -> Option<i64> {
    let year = digits(text, at, 4, 6)?;
    expect(text, at, b'-')?;
    let month = digits(text, at, 2, 2)?;
    expect(text, at, b'-')?;
    let day = digits(text, at, 2, 2)?;
    if month < 1 || month > 12 || day < 1 || day > 31 {
        return None;
    }
    Some(days_from_civil(year, month, day))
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
    /// The command's tag without its count, such as `INSERT`, `SELECT` or `ROLLBACK`.
    pub command: Vec<u8>,
}

impl Rows {
    pub fn new() -> Rows {
        Rows { columns: Vec::new(), data: Vec::new(), cells: Vec::new(), affected: 0, command: Vec::new() }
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

    /// The place of the column with this name.
    pub fn column(&self, name: &str) -> Option<usize> {
        let mut i = 0;
        while i < self.columns.len() {
            if self.columns[i].name == name.as_bytes() {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// A value as text, if it is UTF-8.
    pub fn get_str(&self, row: usize, column: usize) -> Option<&str> {
        std::str::from_utf8(self.get(row, column)?).ok()
    }

    /// A `real`, `double precision` or `numeric`, as the nearest `f64`.
    /// `NaN`, `Infinity` and `-Infinity` are read too.
    pub fn get_f64(&self, row: usize, column: usize) -> Option<f64> {
        let text = self.get_str(row, column)?;
        match text {
            "NaN" => Some(f64::NAN),
            "Infinity" => Some(f64::INFINITY),
            "-Infinity" => Some(f64::NEG_INFINITY),
            _ => text.parse::<f64>().ok(),
        }
    }

    /// The bytes of a `bytea`, which the server writes as `\x` and hex digits.
    pub fn get_bytes(&self, row: usize, column: usize) -> Option<Vec<u8>> {
        let text = self.get(row, column)?;
        if text.len() < 2 || text[0] != b'\\' || text[1] != b'x' || text.len() % 2 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity(text.len() / 2 - 1);
        let mut i = 2;
        while i < text.len() {
            let high = (text[i] as char).to_digit(16)?;
            let low = (text[i + 1] as char).to_digit(16)?;
            out.push((high << 4 | low) as u8);
            i += 2;
        }
        Some(out)
    }

    /// The 16 bytes of a `uuid`.
    pub fn get_uuid(&self, row: usize, column: usize) -> Option<[u8; 16]> {
        let text = self.get(row, column)?;
        if text.len() != 36 {
            return None;
        }
        let mut out = [0u8; 16];
        let mut filled = 0;
        let mut i = 0;
        while i < 36 {
            if i == 8 || i == 13 || i == 18 || i == 23 {
                if text[i] != b'-' {
                    return None;
                }
                i += 1;
                continue;
            }
            let high = (text[i] as char).to_digit(16)?;
            let low = (text[i + 1] as char).to_digit(16)?;
            out[filled] = (high << 4 | low) as u8;
            filled += 1;
            i += 2;
        }
        Some(out)
    }

    /// A `date`, as days from 1970-01-01. `None` for `infinity` and for dates before Christ.
    pub fn get_date(&self, row: usize, column: usize) -> Option<i64> {
        let text = self.get(row, column)?;
        let mut at = 0;
        let days = date(text, &mut at)?;
        if at == text.len() { Some(days) } else { None }
    }

    /// A `timestamp` or `timestamptz`, as microseconds from 1970-01-01
    /// 00:00:00: in UTC when the value carries an offset, and as written when
    /// it carries none. `None` for `infinity` and for dates before Christ.
    pub fn get_timestamp(&self, row: usize, column: usize) -> Option<i64> {
        let text = self.get(row, column)?;
        let mut at = 0;
        let days = date(text, &mut at)?;
        expect(text, &mut at, b' ')?;
        let hour = digits(text, &mut at, 2, 2)?;
        expect(text, &mut at, b':')?;
        let minute = digits(text, &mut at, 2, 2)?;
        expect(text, &mut at, b':')?;
        let second = digits(text, &mut at, 2, 2)?;
        let mut micros = 0i64;
        if at < text.len() && text[at] == b'.' {
            at += 1;
            let start = at;
            micros = digits(text, &mut at, 1, 6)?;
            let mut places = at - start;
            while places < 6 {
                micros *= 10;
                places += 1;
            }
        }
        let mut offset = 0i64;
        if at < text.len() && (text[at] == b'+' || text[at] == b'-') {
            let sign = if text[at] == b'-' { -1 } else { 1 };
            at += 1;
            offset = digits(text, &mut at, 2, 2)? * 3600;
            if at < text.len() && text[at] == b':' {
                at += 1;
                offset += digits(text, &mut at, 2, 2)? * 60;
            }
            if at < text.len() && text[at] == b':' {
                at += 1;
                offset += digits(text, &mut at, 2, 2)?;
            }
            offset *= sign;
        }
        if at != text.len() || hour > 24 || minute > 59 || second > 60 {
            return None;
        }
        Some((days * 86400 + hour * 3600 + minute * 60 + second - offset) * 1_000_000 + micros)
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
        // `INSERT 0 5` and `SELECT 5` have a first word; `CREATE TABLE` has no count.
        let mut word = 0;
        while word < end && body[word] != b' ' {
            word += 1;
        }
        let name = if start < end { word } else { end };
        self.command = body[..name].to_vec();
    }
}
