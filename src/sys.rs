//! The one system call that the driver makes itself. Its sockets are coil's.

use std::os::linux;

const EINTR: isize = -4;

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
