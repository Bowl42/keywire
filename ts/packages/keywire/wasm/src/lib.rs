//! Raw deflate and inflate with zlib-rs, for keywire/compress: one
//! encoder or decoder per stream direction, each carrying its context from
//! one block to the next, every block ended with a sync flush. Data passes
//! through two buffers of IO bytes the module owns; handles are opaque.

use libz_rs_sys::*;
use std::mem::MaybeUninit;

/// The most a block or its body takes: 65536 bytes of data, or a body of
/// at most 65536 + 1024 bytes and the 4 bytes of the sync flush.
const IO: usize = 65536 + 1024 + 16;

static mut IN: [u8; IO] = [0; IO];
static mut OUT: [u8; IO] = [0; IO];

#[no_mangle]
pub extern "C" fn io_size() -> usize {
    IO
}

#[no_mangle]
pub extern "C" fn in_buf() -> *mut u8 {
    &raw mut IN as *mut u8
}

#[no_mangle]
pub extern "C" fn out_buf() -> *mut u8 {
    &raw mut OUT as *mut u8
}

unsafe fn stream() -> Box<z_stream> {
    Box::new(MaybeUninit::<z_stream>::zeroed().assume_init())
}

/// The encoders' memory level: 6 holds about 294 KiB per encoder, against
/// 390 KiB at zlib's default of 8, for the same ratio and speed on
/// keywire's blocks of at most 64 KiB.
const MEM_LEVEL: i32 = 6;

/// A raw deflate encoder at level, its window 32 KiB; null on failure.
#[no_mangle]
pub unsafe extern "C" fn enc_new(level: i32) -> *mut z_stream {
    let mut s = stream();
    let r = deflateInit2_(&mut *s, level, Z_DEFLATED, -15, MEM_LEVEL, Z_DEFAULT_STRATEGY, zlibVersion(), size_of::<z_stream>() as i32);
    if r != Z_OK {
        return std::ptr::null_mut();
    }
    Box::into_raw(s)
}

#[no_mangle]
pub unsafe extern "C" fn enc_free(s: *mut z_stream) {
    deflateEnd(&mut *s);
    drop(Box::from_raw(s));
}

/// Sets the level of the blocks to come; 0 on success.
#[no_mangle]
pub unsafe extern "C" fn enc_level(s: *mut z_stream, level: i32) -> i32 {
    deflateParams(&mut *s, level, Z_DEFAULT_STRATEGY)
}

/// Empties the context, or sets it to the n bytes in IN; 0 on success.
#[no_mangle]
pub unsafe extern "C" fn enc_reset(s: *mut z_stream, n: usize) -> i32 {
    let s = &mut *s;
    if deflateReset(s) != Z_OK {
        return -1;
    }
    if n == 0 {
        return 0;
    }
    deflateSetDictionary(s, &raw const IN as *const u8, n as u32)
}

/// Copies the context, at most 32 KiB, into OUT; its length, or -1.
#[no_mangle]
pub unsafe extern "C" fn enc_context(s: *mut z_stream) -> isize {
    let mut n: u32 = 0;
    if deflateGetDictionary(&mut *s, &raw mut OUT as *mut u8, &mut n) != Z_OK {
        return -1;
    }
    n as isize
}

/// Deflates the n bytes in IN into OUT with a sync flush: the length
/// written, its last four bytes 00 00 FF FF, or -1.
#[no_mangle]
pub unsafe extern "C" fn enc_block(s: *mut z_stream, n: usize) -> isize {
    let s = &mut *s;
    s.next_in = &raw const IN as *const u8;
    s.avail_in = n as u32;
    s.next_out = &raw mut OUT as *mut u8;
    s.avail_out = IO as u32;
    if deflate(s, Z_SYNC_FLUSH) != Z_OK || s.avail_in != 0 || s.avail_out == 0 {
        return -1;
    }
    (IO - s.avail_out as usize) as isize
}

/// A raw inflate decoder, its window 32 KiB; null on failure.
#[no_mangle]
pub unsafe extern "C" fn dec_new() -> *mut z_stream {
    let mut s = stream();
    if inflateInit2_(&mut *s, -15, zlibVersion(), size_of::<z_stream>() as i32) != Z_OK {
        return std::ptr::null_mut();
    }
    Box::into_raw(s)
}

/// Empties a decoder's context, for another stream; 0 on success.
#[no_mangle]
pub unsafe extern "C" fn dec_reset(s: *mut z_stream) -> i32 {
    inflateReset(&mut *s)
}

#[no_mangle]
pub unsafe extern "C" fn dec_free(s: *mut z_stream) {
    inflateEnd(&mut *s);
    drop(Box::from_raw(s));
}

/// Inflates the n bytes in IN, a body and 00 00 FF FF, into OUT, at most
/// cap bytes: the length produced, or -1 where the input is not a body as
/// keywire's spec has it: malformed for RFC 1951, a block that ends the
/// stream (BFINAL), or input that does not end exactly with the empty
/// stored block 00 00 FF FF completes. It decodes a DEFLATE block at a
/// time (Z_BLOCK) to tell: the input must end at a block boundary, no bit
/// left over, and its last block must have begun within the last five
/// bytes and made nothing, which only that stored block can (a dynamic
/// block's header alone takes more bits; a fixed block cannot end on the
/// marker's one bits without making output).
#[no_mangle]
pub unsafe extern "C" fn dec_block(s: *mut z_stream, n: usize, cap: usize) -> isize {
    let s = &mut *s;
    let cap = cap.min(IO);
    s.next_in = &raw const IN as *const u8;
    s.avail_in = n as u32;
    s.next_out = &raw mut OUT as *mut u8;
    s.avail_out = cap as u32;
    // Where the block being decoded began, in input and output.
    let (mut start_in, mut start_out) = (0usize, 0usize);
    let (mut last_in, mut last_out) = (usize::MAX, usize::MAX);
    loop {
        let r = inflate(s, Z_BLOCK);
        if !(r == Z_OK || r == Z_BUF_ERROR) {
            return -1;
        }
        let taken = n - s.avail_in as usize;
        let made = cap - s.avail_out as usize;
        if s.data_type & 128 != 0 {
            // A block ended here (or none began yet).
            if taken != start_in || made != start_out {
                last_in = start_in;
                last_out = made - start_out;
            }
            start_in = taken;
            start_out = made;
        }
        if s.avail_in == 0 || r == Z_BUF_ERROR {
            break;
        }
    }
    let made = cap - s.avail_out as usize;
    if s.avail_in != 0 || s.data_type & 128 == 0 || s.data_type & 7 != 0 || s.data_type & 64 != 0 {
        return -1;
    }
    if last_in == usize::MAX || last_in + 5 < n || last_out != 0 {
        return -1;
    }
    made as isize
}
