//! The system calls that a blocking connection needs. Each answer is the raw
//! one: a count or a descriptor, or a negated error number.

use std::os::linux;

pub const EINTR: isize = -4;

const AF_INET: u32 = 2;
/// `SOCK_STREAM | SOCK_CLOEXEC`
const STREAM: u32 = 0x8_0001;
const MSG_NOSIGNAL: u32 = 0x4000;
const SOL_TCP: u32 = 6;
const TCP_NODELAY: u32 = 1;

/// A connected, blocking TCP socket.
pub fn connect(address: [u8; 4], port: u16) -> isize {
    let answer = linux::socket(AF_INET, STREAM, 0);
    if answer < 0 {
        return answer;
    }
    let fd = answer as u32;
    let port = port.to_be_bytes();
    let to: [u8; 16] =
        [2, 0, port[0], port[1], address[0], address[1], address[2], address[3], 0, 0, 0, 0, 0, 0, 0, 0];
    loop {
        let connected = linux::connect(fd, Some(&to), 16);
        if connected == EINTR {
            continue;
        }
        if connected < 0 {
            close(fd);
            return connected;
        }
        break;
    }
    linux::setsockopt_nodelay(fd, SOL_TCP, TCP_NODELAY, Some(&[1, 0, 0, 0]), 4);
    answer
}

pub fn recv(fd: u32, buffer: &mut [u8]) -> isize {
    loop {
        let answer = linux::recvfrom_no_address(fd, buffer, 0, 0);
        if answer != EINTR {
            return answer;
        }
    }
}

pub fn send(fd: u32, bytes: &[u8]) -> isize {
    loop {
        let answer = linux::sendto(fd, bytes, MSG_NOSIGNAL, None, 0);
        if answer != EINTR {
            return answer;
        }
    }
}

/// Fills `buffer` from the kernel's generator. It gives `false` if that fails.
pub fn random(buffer: &mut [u8]) -> bool {
    let mut filled = 0;
    while filled < buffer.len() {
        let answer = linux::getrandom(&mut buffer[filled..], 0);
        if answer == EINTR {
            continue;
        }
        if answer <= 0 {
            return false;
        }
        filled += answer as usize;
    }
    true
}

pub fn close(fd: u32) {
    unsafe {
        linux::close(fd);
    }
}
