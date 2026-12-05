use std::sync::atomic::AtomicI32;

pub const DEBUG_LEVEL: i32 = match option_env!("DEBUGLEVEL") {
    None => 0,
    Some(value) => match i32::from_str_radix(value, 10) {
        Ok(level) => level,
        Err(_) => panic!("DEBUGLEVEL must be a decimal i32"),
    },
};

pub const NEED_ASSERT: bool = DEBUG_LEVEL >= 1;
pub static G_DEBUGLEVEL: AtomicI32 = AtomicI32::new(DEBUG_LEVEL);

#[macro_export]
macro_rules! zstd_assert {
    ($condition:expr $(,)?) => {{
        if $crate::common::debug::NEED_ASSERT {
            ::core::assert!($condition);
        }
    }};
}
pub use zstd_assert;

#[macro_export]
macro_rules! debug_static_assert {
    ($condition:expr $(,)?) => {
        const { assert!($condition) }
    };
}
pub use debug_static_assert;

#[macro_export]
macro_rules! rawlog {
    ($level:expr, $($args:tt)+) => {{
        use $crate::common::debug::{DEBUG_LEVEL, G_DEBUGLEVEL};
        if DEBUG_LEVEL >= 2
            && $level <= G_DEBUGLEVEL.load(::std::sync::atomic::Ordering::Relaxed)
        {
            // Diagnostic write failures do not affect the caller.
            let _ = ::std::io::Write::write_fmt(
                &mut ::std::io::stderr(),
                ::core::format_args!($($args)+),
            );
        }
    }};
}
pub use rawlog;

#[macro_export]
macro_rules! debuglog {
    ($level:expr, $($args:tt)+) => {
        $crate::common::debug::rawlog!(
            $level,
            "{}:{}: {} \n",
            file!(),
            line!(),
            format_args!($($args)+)
        )
    };
}
pub use debuglog;
