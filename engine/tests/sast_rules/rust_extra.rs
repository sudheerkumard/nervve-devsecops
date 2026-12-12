fn demo(v: &[u8], i: usize, p: *const u8, n: usize) {
    unsafe {
        // ruleid: nervve.rust.unchecked-index
        let _a = v.get_unchecked(i);
        // ruleid: nervve.rust.raw-slice-from-parts
        let _b = std::slice::from_raw_parts(p, n);
        // ruleid: nervve.rust.transmute
        let _c: u32 = std::mem::transmute([1u8, 2, 3, 4]);
        // ruleid: nervve.rust.uninitialised-memory
        let _d: u32 = std::mem::uninitialized();
    }
    // ok: nervve.rust.unchecked-index
    let _e = v.get(i);
    // ok: nervve.rust.transmute
    let _f = u32::from_le_bytes([1, 2, 3, 4]);
}
