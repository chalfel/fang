//! The client's side of SCRAM-SHA-256 (RFC 5802 and 7677), with no channel binding.

use crate::crypto::{base64_decode, base64_encode, hmac, pbkdf2, sha256};

pub struct Scram {
    password: Vec<u8>,
    first_bare: Vec<u8>,
    nonce: Vec<u8>,
    server_signature: [u8; 32],
}

fn field<'a>(message: &'a [u8], key: u8) -> Option<&'a [u8]> {
    let mut at = 0;
    while at < message.len() {
        let mut end = at;
        while end < message.len() && message[end] != b',' {
            end += 1;
        }
        if end >= at + 2 && message[at] == key && message[at + 1] == b'=' {
            return Some(&message[at + 2..end]);
        }
        at = end + 1;
    }
    None
}

fn number(digits: &[u8]) -> Option<u32> {
    if digits.is_empty() || digits.len() > 9 {
        return None;
    }
    let mut value = 0;
    let mut i = 0;
    while i < digits.len() {
        if digits[i] < b'0' || digits[i] > b'9' {
            return None;
        }
        value = value * 10 + (digits[i] - b'0') as u32;
        i += 1;
    }
    Some(value)
}

impl Scram {
    /// `nonce` is printable text with no comma, fresh for each exchange.
    /// Postgres ignores the name here and uses the one from the startup message.
    pub fn new(user: &[u8], password: &[u8], nonce: &[u8]) -> Scram {
        let mut first_bare = Vec::with_capacity(8 + user.len() + nonce.len());
        first_bare.extend_from_slice(b"n=");
        first_bare.extend_from_slice(user);
        first_bare.extend_from_slice(b",r=");
        first_bare.extend_from_slice(nonce);
        Scram { password: password.to_vec(), first_bare, nonce: nonce.to_vec(), server_signature: [0; 32] }
    }

    pub fn client_first(&self) -> Vec<u8> {
        let mut message = b"n,,".to_vec();
        message.extend_from_slice(&self.first_bare);
        message
    }

    /// The answer to the server's first message, or `None` if that is malformed
    /// or doesn't carry our nonce.
    pub fn client_final(&mut self, server_first: &[u8]) -> Option<Vec<u8>> {
        let nonce = field(server_first, b'r')?;
        let salt = base64_decode(field(server_first, b's')?)?;
        let iterations = number(field(server_first, b'i')?)?;
        if iterations == 0 || nonce.len() <= self.nonce.len() || &nonce[0..self.nonce.len()] != self.nonce.as_slice() {
            return None;
        }

        let mut message = b"c=biws,r=".to_vec();
        message.extend_from_slice(nonce);

        let mut signed = Vec::with_capacity(self.first_bare.len() + server_first.len() + message.len() + 2);
        signed.extend_from_slice(&self.first_bare);
        signed.push(b',');
        signed.extend_from_slice(server_first);
        signed.push(b',');
        signed.extend_from_slice(&message);

        let salted = pbkdf2(&self.password, &salt, iterations);
        let client_key = hmac(&salted, b"Client Key");
        let signature = hmac(&sha256(&client_key), &signed);
        let mut proof = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            proof[i] = client_key[i] ^ signature[i];
            i += 1;
        }
        self.server_signature = hmac(&hmac(&salted, b"Server Key"), &signed);

        message.extend_from_slice(b",p=");
        base64_encode(&proof, &mut message);
        Some(message)
    }

    /// Whether the server's last message proves that it knows the password too.
    pub fn verify(&self, server_final: &[u8]) -> bool {
        let sent = match field(server_final, b'v') {
            Some(sent) => sent,
            None => return false,
        };
        let mut expected = Vec::with_capacity(44);
        base64_encode(&self.server_signature, &mut expected);
        // Compared in constant time, though the value isn't secret from the server.
        if sent.len() != expected.len() {
            return false;
        }
        let mut difference = 0;
        let mut i = 0;
        while i < sent.len() {
            difference |= sent[i] ^ expected[i];
            i += 1;
        }
        difference == 0
    }
}
