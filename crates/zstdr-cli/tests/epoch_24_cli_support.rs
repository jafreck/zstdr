use std::fs::File;
use std::io::{self, Write};
use std::process::Command;
use std::sync::atomic::Ordering::Relaxed;
use zstdr_cli::files::{DisplayPreferences, ProgressSetting};
use zstdr_cli::{datagen, lorem, platform, timefn, util};

#[test]
fn lorem_generates_one_seeded_paragraph_without_touching_the_tail() {
    let mut paragraph = [0xff; 4096];
    let len = lorem::gen_block(&mut paragraph, 17, false, false);
    assert!(paragraph[..len].ends_with(b"\n\n"));
    assert!(len < paragraph.len());
    assert!(paragraph[len..].iter().all(|&byte| byte == 0xff));

    let mut full = [0xff; 4096];
    assert_eq!(
        lorem::gen_block(&mut full, 17, false, true),
        paragraph.len()
    );
    assert_eq!(full[..len], paragraph[..len]);
    assert!(!full.contains(&0xff));

    let mut other_seed = [0xff; 4096];
    lorem::gen_block(&mut other_seed, 18, false, false);
    assert_ne!(other_seed, paragraph);
}

#[test]
fn lorem_fills_short_buffers_without_writing_partial_words() {
    for expected in [b"".as_slice(), b".", b".  \n", b"Lorem ", b"Lorem .\n"] {
        let mut buffer = vec![0xff; expected.len()];
        lorem::gen_buffer(&mut buffer, 17);
        assert_eq!(buffer, expected);
    }
}

#[test]
fn datagen_distinguishes_uniform_weighted_and_sparse_output() {
    let mut uniform = [0; 1024];
    datagen::gen_buffer(&mut uniform, 0.0, 0.0, 0);
    assert_eq!(uniform[0], 0x85);
    assert!(uniform.iter().any(|&byte| byte < b'('));

    let mut weighted = [0; 1024];
    datagen::gen_buffer(&mut weighted, 0.0, 1.0, 0);
    assert_eq!(weighted, [b'0'; 1024]);
    datagen::gen_buffer(&mut weighted, 1.0, 1.0, 0);
    assert_eq!(weighted, [0; 1024]);
    datagen::gen_buffer(&mut [], 0.0, 0.0, 0);
}

#[test]
fn datagen_stdout_keeps_its_prefix_across_block_boundaries() -> io::Result<()> {
    const BLOCK: usize = 128 * 1024;
    const DICTIONARY: usize = 32 * 1024;
    let mut expected_dict = vec![0; DICTIONARY];
    datagen::gen_buffer(&mut expected_dict, 0.5, 0.0, 17);

    let mut prefix = Vec::new();
    datagen::gen_stdout(&mut prefix, BLOCK as u64, 0.5, 0.0, 17)?;
    let mut stream = Vec::new();
    datagen::gen_stdout(&mut stream, (BLOCK + 97) as u64, 0.5, 0.0, 17)?;

    assert_eq!(stream.len(), BLOCK + 97);
    assert_eq!(prefix, stream[..BLOCK]);
    assert_eq!(expected_dict, stream[..DICTIONARY]);
    assert_ne!(stream[BLOCK..], stream[..97]);
    Ok(())
}

#[test]
fn datagen_stdout_propagates_write_errors_but_never_writes_empty_output() -> io::Result<()> {
    struct ClosedPipe;
    impl Write for ClosedPipe {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    datagen::gen_stdout(&mut ClosedPipe, 0, 0.5, 0.0, 0)?;
    let error = datagen::gen_stdout(&mut ClosedPipe, 1, 0.5, 0.0, 0).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    Ok(())
}

#[test]
fn elapsed_time_uses_unsigned_differences_and_truncates_to_microseconds() {
    use timefn::*;

    let start = get_time();
    assert_eq!(get_span_time_nano(start, start), 0);
    wait_for_next_tick();
    let end = get_time();
    let elapsed: PTime = get_span_time_nano(start, end);
    assert!(elapsed > 0);
    assert_eq!(get_span_time_micro(start, end), elapsed / 1_000);
    assert_eq!(get_span_time_nano(end, start), 0_u64.wrapping_sub(elapsed));
    assert!(clock_span_nano(start) >= elapsed);
    assert!(clock_span_micro(start) >= elapsed / 1_000);
    assert!(supports_mt_measurements());
}

#[test]
fn platform_does_not_treat_a_regular_file_as_a_console() -> io::Result<()> {
    let executable = File::open(std::env::current_exe()?)?;
    assert!(!platform::is_console(&executable));
    Ok(())
}

#[test]
fn file_display_preferences_default_to_normal_verbosity_and_auto_progress() {
    let prefs = DisplayPreferences::default();
    assert_eq!(prefs.level, 2);
    assert_eq!(prefs.progress, ProgressSetting::Auto);
}

#[test]
fn realloc_preserves_the_prefix_and_reports_capacity_overflow() {
    let grown = util::realloc(vec![3, 5, 8], 32).unwrap();
    assert_eq!(grown, [3, 5, 8]);
    assert!(grown.capacity() >= 32);
    let shrunk = util::realloc(grown, 2).unwrap();
    assert_eq!(shrunk, [3, 5]);
    assert!(util::realloc(shrunk, 0).unwrap().is_empty());
    assert!(util::realloc(vec![1_u8], usize::MAX).is_err());
}

#[test]
fn util_display_only_invokes_visible_diagnostics_and_returns_their_errors() -> io::Result<()> {
    let previous = util::UTIL_DISPLAY_LEVEL.swap(2, Relaxed);
    let mut invoked = false;
    let hidden = util::display_level(3, |_| {
        invoked = true;
        Ok(())
    });
    let visible = util::display_level(2, |_| Err(io::ErrorKind::BrokenPipe.into()));
    util::UTIL_DISPLAY_LEVEL.store(previous, Relaxed);

    hidden?;
    assert!(!invoked);
    assert_eq!(visible.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    Ok(())
}

#[test]
fn confirmation_uses_the_first_byte_and_leaves_the_following_line() {
    for (answer, accepted) in [
        (b"Y despite trailing bytes\nnext\n".as_slice(), true),
        (b" nY\nnext\n", false),
        (b"\nnext\n", false),
        (b"", false),
    ] {
        let mut input = answer;
        let mut stderr = Vec::new();
        let result = util::require_user_confirmation(
            &mut input,
            &mut stderr,
            "Proceed? ",
            "Aborted",
            b"yY",
            false,
        );
        assert_eq!(result.accepted, accepted);
        assert!(result.input_error.is_none());
        assert!(result.diagnostic_error.is_none());
        assert_eq!(
            input,
            if answer.is_empty() {
                &b""[..]
            } else {
                b"next\n"
            }
        );
        if accepted {
            assert_eq!(stderr, b"Proceed? ");
        } else {
            assert_eq!(stderr, b"Proceed? Aborted \n");
        }
    }
}

#[test]
fn file_stat_trace_pairs_nested_calls_and_returns() -> io::Result<()> {
    const CHILD: &str = "ZSTD_EPOCH_24_STAT_TRACE_CHILD";
    let executable = std::env::current_exe()?;
    if std::env::var_os(CHILD).is_some() {
        util::trace_file_stat();
        assert!(util::is_regular_file(&executable));
        return Ok(());
    }

    let output = Command::new(executable)
        .args(["--exact", "file_stat_trace_pairs_nested_calls_and_returns"])
        .env(CHILD, "1")
        .output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let lines: Vec<_> = stderr.lines().collect();
    assert_eq!(lines.len(), 4, "{stderr}");
    assert!(lines[0].starts_with("Trace:FileStat: > UTIL_isRegularFile("));
    assert!(lines[1].starts_with("Trace:FileStat:  > UTIL_stat("));
    assert_eq!(lines[2], "Trace:FileStat:  < 1");
    assert_eq!(lines[3], "Trace:FileStat: < 1");
    Ok(())
}
