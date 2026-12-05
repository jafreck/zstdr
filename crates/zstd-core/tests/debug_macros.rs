use std::cell::Cell;
use std::sync::atomic::Ordering;
use zstd_core::common::debug::{
    debug_static_assert, debuglog, rawlog, zstd_assert, DEBUG_LEVEL, G_DEBUGLEVEL,
};

#[test]
fn static_assert_accepts_a_const_expression() {
    const WORD_BITS: u32 = u32::BITS;
    debug_static_assert!(WORD_BITS == 32,);
}

#[test]
fn runtime_assert_evaluates_and_rejects_false_only_when_enabled() {
    let evaluated = Cell::new(false);
    let result = std::panic::catch_unwind(|| {
        zstd_assert!(false);
    });
    zstd_assert!({
        evaluated.set(true);
        true
    });
    assert_eq!(evaluated.get(), DEBUG_LEVEL >= 1);
    assert_eq!(result.is_err(), DEBUG_LEVEL >= 1);
}

#[test]
fn logging_checks_the_runtime_threshold_before_evaluating_arguments() {
    assert_eq!(G_DEBUGLEVEL.load(Ordering::Relaxed), DEBUG_LEVEL);
    let threshold = i32::MAX - 1;
    G_DEBUGLEVEL.store(threshold, Ordering::Relaxed);

    let evaluated = Cell::new(0);
    let argument = || {
        evaluated.set(evaluated.get() + 1);
        "debug test"
    };
    let above_threshold = threshold + 1;
    rawlog!(above_threshold, "{}", argument());
    debuglog!(above_threshold, "{}", argument());
    assert_eq!(evaluated.get(), 0);

    rawlog!(threshold, "{}\n", argument());
    debuglog!(threshold, "{}", argument());
    G_DEBUGLEVEL.store(DEBUG_LEVEL, Ordering::Relaxed);
    assert_eq!(evaluated.get(), if DEBUG_LEVEL >= 2 { 2 } else { 0 });
}
