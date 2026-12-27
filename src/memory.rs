//! Keeping Foil small in memory over days.
//!
//! What Rust frees goes back to the C library, which holds on to it: a scan
//! that needed 100 MB for a second would leave a background watch of 100 MB
//! for the rest of the day. Foil asks it to give such memory back.

/// Call once, before any thread starts: at most two pools of memory for all
/// threads together, instead of one for each (up to eight per processor),
/// of which every one keeps what it once needed.
pub fn few_pools() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        const M_ARENA_MAX: std::ffi::c_int = -8;
        unsafe extern "C" {
            fn mallopt(param: std::ffi::c_int, value: std::ffi::c_int) -> std::ffi::c_int;
        }
        // SAFETY: sets one number in the C library's allocator.
        unsafe { mallopt(M_ARENA_MAX, 2) };
    }
}

/// Give memory that is no longer used back to the system. Takes a few
/// milliseconds: for after a scan, not for every look.
pub fn give_back() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        unsafe extern "C" {
            fn malloc_trim(pad: usize) -> std::ffi::c_int;
        }
        // SAFETY: only returns unused pages; safe from any thread.
        unsafe { malloc_trim(0) };
    }
}
