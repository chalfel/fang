//! Stands in for Rattle's `std::os::linux` so the same sources can be built
//! with rustc for testing. Each call answers a count or a negated error number.

use std::ffi::c_void;

unsafe extern "C" {
    #[link_name = "getrandom"]
    fn c_getrandom(buffer: *mut c_void, size: usize, flags: u32) -> isize;
}

pub fn getrandom(buffer: &mut [u8], flags: u32) -> isize {
    let answer = unsafe { c_getrandom(buffer.as_mut_ptr() as *mut c_void, buffer.len(), flags) };
    if answer < 0 { -(std::io::Error::last_os_error().raw_os_error().unwrap_or(5) as isize) } else { answer }
}
