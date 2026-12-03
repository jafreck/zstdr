use zstd_core::xxhash::{Xxh32, Xxh64};

#[test]
fn classic_state_operations_are_public_and_return_unit() {
    let update32: fn(&mut Xxh32, &[u8]) = Xxh32::update;
    let update64: fn(&mut Xxh64, &[u8]) = Xxh64::update;
    let reset32: fn(&mut Xxh32, u32) = Xxh32::reset;
    let reset64: fn(&mut Xxh64, u64) = Xxh64::reset;

    let mut state32 = Xxh32::new(1);
    let mut state64 = Xxh64::new(1);
    update32(&mut state32, b"prior input");
    update64(&mut state64, b"prior input");
    reset32(&mut state32, 0);
    reset64(&mut state64, 0);
    update32(&mut state32, b"");
    update64(&mut state64, b"");

    assert_eq!(state32.digest(), 0x02cc_5d05);
    assert_eq!(state64.digest(), 0xef46_db37_51d8_e999);
}
