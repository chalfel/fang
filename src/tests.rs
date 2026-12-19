//! Unit tests for the hashing, SCRAM and the wire protocol. None needs a server.

use crate::crypto::{base64_decode, base64_encode, hmac, pbkdf2, sha256, sha256_pair};
use crate::protocol::{self, Frame, Reader, Rows};
use crate::scram::Scram;

fn hex(bytes: &[u8]) -> Vec<u8> {
    let digits = b"0123456789abcdef";
    let mut out = Vec::with_capacity(bytes.len() * 2);
    let mut i = 0;
    while i < bytes.len() {
        out.push(digits[(bytes[i] >> 4) as usize]);
        out.push(digits[(bytes[i] & 15) as usize]);
        i += 1;
    }
    out
}

fn encoded(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    base64_encode(bytes, &mut out);
    out
}

// ---- Hashing

#[test]
fn sha256_of_known_messages() {
    assert!(hex(&sha256(b"")) == b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert!(hex(&sha256(b"abc")) == b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert!(
        hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))
            == b"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert!(hex(&sha256(&vec![b'a'; 1000])) == b"41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3");
}

#[test]
fn sha256_of_two_parts_is_that_of_their_join() {
    let message = b"The quick brown fox jumps over the lazy dog, and then over the next sixty-four bytes of it too.";
    let mut split = 0;
    while split <= message.len() {
        assert!(sha256_pair(&message[0..split], &message[split..]) == sha256(message));
        split += 1;
    }
}

#[test]
fn sha256_at_every_padding_length() {
    // Lengths around 55, 56, 63 and 64 take different paths through the padding.
    let bytes = [0x5au8; 200];
    let mut length = 0;
    while length < 200 {
        let once = sha256(&bytes[0..length]);
        assert!(once == sha256_pair(&bytes[0..length / 2], &bytes[length / 2..length]));
        if length > 0 {
            assert!(once != sha256(&bytes[0..length - 1]));
        }
        length += 1;
    }
}

#[test]
fn hmac_of_rfc_4231() {
    assert!(hex(&hmac(&[0x0b; 20], b"Hi There")) == b"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    assert!(
        hex(&hmac(b"Jefe", b"what do ya want for nothing?"))
            == b"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert!(
        hex(&hmac(&[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First"))
            == b"60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn pbkdf2_of_known_inputs() {
    assert!(hex(&pbkdf2(b"passwd", b"salt", 1)) == b"55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
    assert!(
        hex(&pbkdf2(b"password", b"salt", 4096)) == b"c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    );
}

#[test]
fn base64_of_rfc_4648() {
    assert!(encoded(b"") == b"");
    assert!(encoded(b"f") == b"Zg==");
    assert!(encoded(b"fo") == b"Zm8=");
    assert!(encoded(b"foo") == b"Zm9v");
    assert!(encoded(b"foob") == b"Zm9vYg==");
    assert!(encoded(b"fooba") == b"Zm9vYmE=");
    assert!(encoded(b"foobar") == b"Zm9vYmFy");
    assert!(base64_decode(b"Zm9vYmFy") == Some(b"foobar".to_vec()));
    assert!(base64_decode(b"Zm9vYg==") == Some(b"foob".to_vec()));
    assert!(base64_decode(b"Zm8=") == Some(b"fo".to_vec()));
    assert!(base64_decode(b"") == Some(Vec::new()));
}

#[test]
fn base64_refuses_bad_text() {
    assert!(base64_decode(b"Zm9").is_none());
    assert!(base64_decode(b"Zm9v!A==").is_none());
    assert!(base64_decode(b"Zg==Zg==").is_none());
    assert!(base64_decode(b"=m9v").is_none());
    assert!(base64_decode(b"Z===").is_none());
}

#[test]
fn base64_round_trips_every_byte() {
    let mut bytes = Vec::new();
    let mut length = 0;
    while length < 300 {
        assert!(base64_decode(&encoded(&bytes)) == Some(bytes.clone()));
        bytes.push((length * 7 + 3) as u8);
        length += 1;
    }
}

// ---- SCRAM, with the exchange of RFC 7677

const SERVER_FIRST: &[u8] = b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";

#[test]
fn scram_of_rfc_7677() {
    let mut scram = Scram::new(b"user", b"pencil", b"rOprNGfwEbeRWgbNEkqO");
    assert!(scram.client_first() == b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
    let last = scram.client_final(SERVER_FIRST);
    let expected: &[u8] =
        b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    assert!(last == Some(expected.to_vec()));
    assert!(scram.verify(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="));
}

#[test]
fn scram_refuses_a_server_that_does_not_know_the_password() {
    let mut scram = Scram::new(b"user", b"pencil", b"rOprNGfwEbeRWgbNEkqO");
    assert!(!scram.verify(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="));
    scram.client_final(SERVER_FIRST);
    assert!(!scram.verify(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G5="));
    assert!(!scram.verify(b"v="));
    assert!(!scram.verify(b"e=invalid-proof"));
    assert!(!scram.verify(b""));
}

#[test]
fn scram_refuses_a_bad_challenge() {
    let mut scram = Scram::new(b"user", b"pencil", b"rOprNGfwEbeRWgbNEkqO");
    // Another nonce, our nonce alone, no salt, a bad salt, and bad counts.
    assert!(scram.client_final(b"r=XXXXNGfwEbeRWgbNEkqO%hvY,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096").is_none());
    assert!(scram.client_final(b"r=rOprNGfwEbeRWgbNEkqO,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096").is_none());
    assert!(scram.client_final(b"r=rOprNGfwEbeRWgbNEkqO%hvY,i=4096").is_none());
    assert!(scram.client_final(b"r=rOprNGfwEbeRWgbNEkqO%hvY,s=!!!!,i=4096").is_none());
    assert!(scram.client_final(b"r=rOprNGfwEbeRWgbNEkqO%hvY,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=0").is_none());
    assert!(scram.client_final(b"r=rOprNGfwEbeRWgbNEkqO%hvY,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=abc").is_none());
    assert!(scram.client_final(b"r=rOprNGfwEbeRWgbNEkqO%hvY,s=W22ZaJ0SNY7soEsUEjb6gQ==").is_none());
    assert!(scram.client_final(b"").is_none());
}

#[test]
fn scram_proofs_depend_on_the_password() {
    let mut right = Scram::new(b"", b"pencil", b"rOprNGfwEbeRWgbNEkqO");
    let mut wrong = Scram::new(b"", b"pencil2", b"rOprNGfwEbeRWgbNEkqO");
    assert!(right.client_final(SERVER_FIRST) != wrong.client_final(SERVER_FIRST));
}

// ---- Frontend messages

#[test]
fn writes_a_startup_message() {
    let mut out = Vec::new();
    protocol::startup(&mut out, b"ana", b"shop");
    let expected: &[u8] = b"\x00\x00\x00\x35\x00\x03\x00\x00user\x00ana\x00database\x00shop\x00client_encoding\x00UTF8\x00\x00";
    assert!(out == expected);
    assert!(out.len() == 0x35);
}

#[test]
fn writes_a_query() {
    let mut out = Vec::new();
    protocol::query(&mut out, b"select 1");
    assert!(out == b"Q\x00\x00\x00\x0dselect 1\x00");
}

#[test]
fn writes_a_password() {
    let mut out = Vec::new();
    protocol::password(&mut out, b"secret");
    assert!(out == b"p\x00\x00\x00\x0bsecret\x00");
}

#[test]
fn writes_sasl_messages() {
    let mut out = Vec::new();
    protocol::sasl_initial(&mut out, b"SCRAM-SHA-256", b"n,,n=,r=abc");
    assert!(out == b"p\x00\x00\x00\x21SCRAM-SHA-256\x00\x00\x00\x00\x0bn,,n=,r=abc");
    out.clear();
    protocol::sasl_response(&mut out, b"c=biws");
    assert!(out == b"p\x00\x00\x00\x0ac=biws");
}

#[test]
fn writes_a_parse() {
    let mut out = Vec::new();
    protocol::parse(&mut out, b"s1", b"select $1");
    assert!(out == b"P\x00\x00\x00\x13s1\x00select $1\x00\x00\x00");
}

#[test]
fn writes_a_bind_with_a_null() {
    let mut out = Vec::new();
    let parameters: [Option<&[u8]>; 3] = [Some(b"42"), None, Some(b"")];
    protocol::bind(&mut out, b"s1", &parameters);
    let expected: &[u8] = b"B\x00\x00\x00\x1c\x00s1\x00\x00\x00\x00\x03\x00\x00\x00\x0242\xff\xff\xff\xff\x00\x00\x00\x00\x00\x00";
    assert!(out == expected);
}

#[test]
fn writes_the_fixed_messages() {
    let mut out = Vec::new();
    protocol::describe_portal(&mut out);
    protocol::execute(&mut out);
    protocol::sync(&mut out);
    protocol::terminate(&mut out);
    assert!(out == b"D\x00\x00\x00\x06P\x00E\x00\x00\x00\x09\x00\x00\x00\x00\x00S\x00\x00\x00\x04X\x00\x00\x00\x04");
}

#[test]
fn every_written_message_frames_itself() {
    let mut out = Vec::new();
    protocol::query(&mut out, b"select now()");
    protocol::parse(&mut out, b"", b"select $1::int + $2::int");
    let parameters: [Option<&[u8]>; 2] = [Some(b"1"), Some(b"2")];
    protocol::bind(&mut out, b"", &parameters);
    protocol::describe_portal(&mut out);
    protocol::execute(&mut out);
    protocol::sync(&mut out);
    protocol::password(&mut out, b"pw");
    protocol::sasl_response(&mut out, b"data");
    protocol::terminate(&mut out);
    let tags = b"QPBDESppX";
    let mut at = 0;
    let mut i = 0;
    while i < tags.len() {
        match protocol::frame(&out[at..], 1 << 20) {
            Frame::Message(tag, end) => {
                assert!(tag == tags[i]);
                at += end;
            }
            _ => panic!("a message that doesn't frame"),
        }
        i += 1;
    }
    assert!(at == out.len());
}

// ---- Backend messages

#[test]
fn frames_a_whole_message() {
    assert!(matches!(protocol::frame(b"Z\x00\x00\x00\x05I", 1024), Frame::Message(b'Z', 6)));
    assert!(matches!(protocol::frame(b"1\x00\x00\x00\x04", 1024), Frame::Message(b'1', 5)));
    assert!(matches!(protocol::frame(b"Z\x00\x00\x00\x05IZ\x00\x00", 1024), Frame::Message(b'Z', 6)));
}

#[test]
fn every_prefix_of_a_message_is_partial() {
    let message = b"C\x00\x00\x00\x0dSELECT 1\x00";
    let mut length = 0;
    while length < message.len() {
        assert!(matches!(protocol::frame(&message[0..length], 1024), Frame::Partial));
        length += 1;
    }
    assert!(matches!(protocol::frame(message, 1024), Frame::Message(b'C', 14)));
}

#[test]
fn refuses_impossible_lengths() {
    assert!(matches!(protocol::frame(b"Z\x00\x00\x00\x03", 1024), Frame::Bad));
    assert!(matches!(protocol::frame(b"Z\x00\x00\x00\x00", 1024), Frame::Bad));
    assert!(matches!(protocol::frame(b"D\x00\x00\x04\x01", 1024), Frame::Bad));
    assert!(matches!(protocol::frame(b"D\xff\xff\xff\xff", 1024), Frame::Bad));
    assert!(matches!(protocol::frame(b"D\x00\x00\x04\x00", 1024), Frame::Partial));
}

#[test]
fn a_reader_fails_past_the_end() {
    let mut reader = Reader::new(b"\x00\x01\x00\x00\x00\x02ab\x00c");
    assert!(reader.u16() == 1);
    assert!(reader.u32() == 2);
    assert!(reader.text() == b"ab");
    assert!(reader.u8() == b'c');
    assert!(reader.is_empty() && !reader.failed);
    assert!(reader.u8() == 0);
    assert!(reader.failed);

    let mut reader = Reader::new(b"abc");
    assert!(reader.text() == b"");
    assert!(reader.failed);
    let mut reader = Reader::new(b"\x00");
    assert!(reader.u16() == 0 && reader.failed);
    let mut reader = Reader::new(b"\x00\x00\x00");
    assert!(reader.u32() == 0 && reader.failed);
    let mut reader = Reader::new(b"ab");
    assert!(reader.bytes(3) == b"" && reader.failed);
}

#[test]
fn reads_an_error_response() {
    let error = protocol::server_error(b"SERROR\x00VERROR\x00C42601\x00Msyntax error at or near \"selec\"\x00P1\x00\x00");
    assert!(error.severity == b"ERROR");
    assert!(error.code == b"42601");
    assert!(error.message == b"syntax error at or near \"selec\"");
}

#[test]
fn reads_a_truncated_error_response() {
    let error = protocol::server_error(b"SFATAL\x00C28P01\x00Mpassword auth");
    assert!(error.severity == b"FATAL");
    assert!(error.code == b"28P01");
    assert!(error.message == b"");
    assert!(protocol::server_error(b"").code == b"");
}

const TWO_COLUMNS: &[u8] = b"\x00\x02id\x00\x00\x00\x40\x01\x00\x01\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x00\
    name\x00\x00\x00\x40\x01\x00\x02\x00\x00\x00\x19\xff\xff\xff\xff\xff\xff\x00\x00";

fn two_rows() -> Rows {
    let mut rows = Rows::new();
    assert!(rows.describe(TWO_COLUMNS));
    assert!(rows.push(b"\x00\x02\x00\x00\x00\x017\x00\x00\x00\x03ana"));
    assert!(rows.push(b"\x00\x02\x00\x00\x00\x03-12\xff\xff\xff\xff"));
    rows.complete(b"SELECT 2\x00");
    rows
}

#[test]
fn reads_columns() {
    let rows = two_rows();
    assert!(rows.columns().len() == 2);
    assert!(rows.columns()[0].name == b"id" && rows.columns()[0].type_oid == 23);
    assert!(rows.columns()[1].name == b"name" && rows.columns()[1].type_oid == 25);
}

#[test]
fn reads_values_and_nulls() {
    let rows = two_rows();
    assert!(rows.len() == 2 && !rows.is_empty());
    assert!(rows.get(0, 0) == Some(&b"7"[..]));
    assert!(rows.get(0, 1) == Some(&b"ana"[..]));
    assert!(rows.get(1, 0) == Some(&b"-12"[..]));
    assert!(rows.get(1, 1).is_none());
    assert!(rows.get(2, 0).is_none());
    assert!(rows.get(0, 2).is_none());
    assert!(rows.affected == 2);
}

#[test]
fn reads_integers_and_booleans() {
    let rows = two_rows();
    assert!(rows.get_i64(0, 0) == Some(7));
    assert!(rows.get_i64(1, 0) == Some(-12));
    assert!(rows.get_i64(0, 1).is_none());
    assert!(rows.get_i64(1, 1).is_none());

    let mut flags = Rows::new();
    assert!(flags.describe(b"\x00\x01ok\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x01\xff\xff\xff\xff\x00\x00"));
    assert!(flags.push(b"\x00\x01\x00\x00\x00\x01t"));
    assert!(flags.push(b"\x00\x01\x00\x00\x00\x01f"));
    assert!(flags.push(b"\x00\x01\x00\x00\x00\x01-"));
    assert!(flags.push(b"\x00\x01\x00\x00\x00\x00"));
    assert!(flags.get_bool(0, 0) == Some(true));
    assert!(flags.get_bool(1, 0) == Some(false));
    assert!(flags.get_bool(2, 0).is_none());
    assert!(flags.get_i64(2, 0).is_none());
    assert!(flags.get(3, 0) == Some(&b""[..]));
    assert!(flags.get_i64(3, 0).is_none());
}

#[test]
fn refuses_malformed_rows() {
    let mut rows = Rows::new();
    assert!(rows.describe(TWO_COLUMNS));
    // The wrong count, a value that runs past the end, bytes left over, and nothing.
    assert!(!rows.push(b"\x00\x01\x00\x00\x00\x017"));
    assert!(!rows.push(b"\x00\x02\x00\x00\x00\x017\x00\x00\x00\x09ana"));
    assert!(!rows.push(b"\x00\x02\x00\x00\x00\x017\x00\x00\x00\x03anaX"));
    assert!(!rows.push(b""));
    assert!(rows.len() == 0);
    assert!(rows.push(b"\x00\x02\x00\x00\x00\x017\x00\x00\x00\x03ana"));
    assert!(rows.len() == 1);
}

#[test]
fn refuses_malformed_descriptions() {
    let mut rows = Rows::new();
    assert!(!rows.describe(b"\x00\x01id\x00\x00\x00"));
    assert!(!rows.describe(b"\x00\x02id\x00\x00\x00\x40\x01\x00\x01\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x00"));
    assert!(!rows.describe(b""));
    assert!(rows.describe(b"\x00\x00"));
    assert!(rows.len() == 0 && rows.is_empty());
}

#[test]
fn a_new_description_starts_a_new_result() {
    let mut rows = two_rows();
    assert!(rows.describe(b"\x00\x01n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x00"));
    assert!(rows.len() == 0);
    assert!(rows.push(b"\x00\x01\x00\x00\x00\x011"));
    assert!(rows.get_i64(0, 0) == Some(1));
}

#[test]
fn reads_the_count_of_a_command() {
    let mut rows = Rows::new();
    rows.complete(b"INSERT 0 15\x00");
    assert!(rows.affected == 15);
    rows.complete(b"UPDATE 0\x00");
    assert!(rows.affected == 0);
    rows.complete(b"DELETE 1234567\x00");
    assert!(rows.affected == 1_234_567);
    rows.complete(b"CREATE TABLE\x00");
    assert!(rows.affected == 0);
    rows.complete(b"");
    assert!(rows.affected == 0);
}

// ---- Cancelling, COPY, statements and notifications

#[test]
fn writes_a_cancel_request_and_an_ssl_request() {
    let mut out = Vec::new();
    protocol::cancel_request(&mut out, 0x01020304, 0xa0b0c0d0);
    assert!(out == [0, 0, 0, 16, 4, 210, 22, 46, 1, 2, 3, 4, 0xa0, 0xb0, 0xc0, 0xd0]);
    let mut out = Vec::new();
    protocol::ssl_request(&mut out);
    assert!(out == [0, 0, 0, 8, 4, 210, 22, 47]);
}

#[test]
fn writes_the_copy_messages() {
    let mut out = Vec::new();
    protocol::copy_data(&mut out, b"1\tone\n");
    protocol::copy_done(&mut out);
    protocol::copy_fail(&mut out, b"no");
    assert!(out == b"d\x00\x00\x00\x0a1\tone\nc\x00\x00\x00\x04f\x00\x00\x00\x07no\x00");
    let mut out = Vec::new();
    protocol::close_statement(&mut out, b"s12");
    assert!(out == b"C\x00\x00\x00\x09Ss12\x00");
    match protocol::frame(&out, 1024) {
        Frame::Message(tag, end) => assert!(tag == b'C' && end == out.len()),
        _ => assert!(false),
    }
}

#[test]
fn reads_a_notification() {
    let notification = protocol::notification(b"\x00\x00\x30\x39news\x00hello there\x00");
    assert!(notification.is_some());
    if let Some(notification) = notification {
        assert!(notification.pid == 12345);
        assert!(notification.channel == b"news");
        assert!(notification.payload == b"hello there");
    }
    assert!(protocol::notification(b"\x00\x00\x30\x39news\x00").is_none());
    assert!(protocol::notification(b"\x00\x00").is_none());
    assert!(protocol::notification(b"\x00\x00\x30\x39news\x00\x00").map(|notification| notification.payload.len()) == Some(0));
}

#[test]
fn reads_the_tag_of_a_command() {
    let mut rows = Rows::new();
    rows.complete(b"INSERT 0 15\x00");
    assert!(rows.command == b"INSERT");
    rows.complete(b"SELECT 2\x00");
    assert!(rows.command == b"SELECT");
    rows.complete(b"CREATE TABLE\x00");
    assert!(rows.command == b"CREATE TABLE");
    rows.complete(b"ROLLBACK\x00");
    assert!(rows.command == b"ROLLBACK" && rows.affected == 0);
    rows.complete(b"");
    assert!(rows.command.is_empty());
}

// ---- Typed values

/// One row of one column that holds `text`.
fn one(text: &[u8]) -> Rows {
    let mut rows = Rows::new();
    assert!(rows.describe(b"\x00\x01v\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x19\xff\xff\xff\xff\xff\xff\x00\x00"));
    let mut row = vec![0, 1];
    row.extend_from_slice(&(text.len() as u32).to_be_bytes());
    row.extend_from_slice(text);
    assert!(rows.push(&row));
    rows
}

#[test]
fn reads_columns_by_name() {
    let rows = two_rows();
    assert!(rows.column("id") == Some(0));
    assert!(rows.column("name") == Some(1));
    assert!(rows.column("nam").is_none());
    assert!(rows.get_str(0, 1) == Some("ana"));
    assert!(one(b"\xff\xfe").get_str(0, 0).is_none());
}

#[test]
fn reads_floats() {
    assert!(one(b"1.5").get_f64(0, 0) == Some(1.5));
    assert!(one(b"-0.001").get_f64(0, 0) == Some(-0.001));
    assert!(one(b"1e+300").get_f64(0, 0) == Some(1e300));
    assert!(one(b"42").get_f64(0, 0) == Some(42.0));
    assert!(one(b"Infinity").get_f64(0, 0) == Some(f64::INFINITY));
    assert!(one(b"-Infinity").get_f64(0, 0) == Some(f64::NEG_INFINITY));
    assert!(one(b"NaN").get_f64(0, 0).map(|value| value.is_nan()) == Some(true));
    assert!(one(b"").get_f64(0, 0).is_none());
    assert!(one(b"abc").get_f64(0, 0).is_none());
    assert!(one(b"1.5x").get_f64(0, 0).is_none());
    assert!(two_rows().get_f64(1, 1).is_none());
}

#[test]
fn reads_bytes_and_uuids() {
    assert!(one(b"\\x00ffAb").get_bytes(0, 0) == Some(vec![0, 0xff, 0xab]));
    assert!(one(b"\\x").get_bytes(0, 0) == Some(Vec::new()));
    assert!(one(b"\\x0").get_bytes(0, 0).is_none());
    assert!(one(b"\\x0g").get_bytes(0, 0).is_none());
    assert!(one(b"00ff").get_bytes(0, 0).is_none());
    assert!(one(b"").get_bytes(0, 0).is_none());
    assert!(
        one(b"a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11").get_uuid(0, 0)
            == Some([0xa0, 0xee, 0xbc, 0x99, 0x9c, 0x0b, 0x4e, 0xf8, 0xbb, 0x6d, 0x6b, 0xb9, 0xbd, 0x38, 0x0a, 0x11])
    );
    assert!(one(b"a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a1").get_uuid(0, 0).is_none());
    assert!(one(b"a0eebc99x9c0b-4ef8-bb6d-6bb9bd380a11").get_uuid(0, 0).is_none());
    assert!(one(b"a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a1g").get_uuid(0, 0).is_none());
    assert!(one(b"a0eebc999c0b4ef8bb6d6bb9bd380a11----").get_uuid(0, 0).is_none());
}

#[test]
fn reads_dates() {
    assert!(one(b"1970-01-01").get_date(0, 0) == Some(0));
    assert!(one(b"1969-12-31").get_date(0, 0) == Some(-1));
    assert!(one(b"2000-03-01").get_date(0, 0) == Some(11017));
    assert!(one(b"2024-02-29").get_date(0, 0) == Some(19782));
    assert!(one(b"0001-01-01").get_date(0, 0) == Some(-719162));
    assert!(one(b"10000-01-01").get_date(0, 0) == Some(2932897));
    assert!(one(b"infinity").get_date(0, 0).is_none());
    assert!(one(b"2024-13-01").get_date(0, 0).is_none());
    assert!(one(b"2024-02-29 BC").get_date(0, 0).is_none());
    assert!(one(b"2024-2-29").get_date(0, 0).is_none());
    assert!(one(b"").get_date(0, 0).is_none());
}

#[test]
fn reads_timestamps() {
    assert!(one(b"1970-01-01 00:00:00").get_timestamp(0, 0) == Some(0));
    assert!(one(b"2024-02-29 12:34:56").get_timestamp(0, 0) == Some(1709210096000000));
    assert!(one(b"2024-02-29 12:34:56.789").get_timestamp(0, 0) == Some(1709210096789000));
    assert!(one(b"2024-02-29 12:34:56.000001").get_timestamp(0, 0) == Some(1709210096000001));
    assert!(one(b"2024-02-29 12:34:56+00").get_timestamp(0, 0) == Some(1709210096000000));
    assert!(one(b"2024-02-29 09:34:56.5-03").get_timestamp(0, 0) == Some(1709210096500000));
    assert!(one(b"2024-02-29 18:04:56+05:30").get_timestamp(0, 0) == Some(1709210096000000));
    assert!(one(b"1969-12-31 23:59:59.5").get_timestamp(0, 0) == Some(-500000));
    assert!(one(b"infinity").get_timestamp(0, 0).is_none());
    assert!(one(b"2024-02-29").get_timestamp(0, 0).is_none());
    assert!(one(b"2024-02-29 12:34").get_timestamp(0, 0).is_none());
    assert!(one(b"2024-02-29 12:34:56 BC").get_timestamp(0, 0).is_none());
    assert!(one(b"2024-02-29 12:34:56.").get_timestamp(0, 0).is_none());
    assert!(one(b"2024-02-29 12:34:56+").get_timestamp(0, 0).is_none());
    assert!(one(b"2024-02-29T12:34:56").get_timestamp(0, 0).is_none());
}

/// xorshift64, so the runs are the same everywhere.
fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn never_panics_on_random_backend_bytes() {
    let mut state = 0x9e37_79b9_7f4a_7c15;
    let mut round = 0;
    while round < 20_000 {
        let length = (next(&mut state) % 64) as usize;
        let mut body = Vec::with_capacity(length);
        let mut i = 0;
        while i < length {
            // Mostly small bytes, so counts and lengths are often plausible.
            let byte = next(&mut state);
            body.push(if byte % 4 == 0 { (byte >> 8) as u8 } else { (byte >> 8) as u8 % 4 });
            i += 1;
        }
        let _ = protocol::frame(&body, 1024);
        let _ = protocol::server_error(&body);
        let mut rows = Rows::new();
        if rows.describe(&body) {
            let _ = rows.push(&body);
        }
        let mut rows = two_rows();
        let _ = rows.push(&body);
        rows.complete(&body);
        assert!(rows.len() >= 2);
        let mut scram = Scram::new(b"", b"pw", b"abc");
        let _ = scram.client_final(&body);
        let _ = scram.verify(&body);
        let _ = base64_decode(&body);
        round += 1;
    }
}
