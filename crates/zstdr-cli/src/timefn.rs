use std::sync::OnceLock;
use std::time::Instant;

pub type PTime = u64;

/// A monotonic nanosecond counter. Only differences between readings are meaningful.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UtilTime(PTime);

pub const UTIL_TIME_INITIALIZER: UtilTime = UtilTime(0);
pub const SEC_TO_MICRO: PTime = 1_000_000;

pub fn get_time() -> UtilTime {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    UtilTime(ORIGIN.get_or_init(Instant::now).elapsed().as_nanos() as PTime)
}

pub fn get_span_time_nano(start: UtilTime, end: UtilTime) -> PTime {
    end.0.wrapping_sub(start.0)
}

pub fn get_span_time_micro(start: UtilTime, end: UtilTime) -> PTime {
    get_span_time_nano(start, end) / 1_000
}

pub fn clock_span_micro(start: UtilTime) -> PTime {
    get_span_time_micro(start, get_time())
}

pub fn clock_span_nano(start: UtilTime) -> PTime {
    get_span_time_nano(start, get_time())
}

pub fn wait_for_next_tick() {
    let start = get_time();
    while clock_span_nano(start) == 0 {
        std::hint::spin_loop();
    }
}

pub fn supports_mt_measurements() -> bool {
    // Instant measures elapsed time rather than time spent on a CPU.
    true
}
