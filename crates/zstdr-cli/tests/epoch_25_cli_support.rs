use std::fs::{self, File, FileTimes, Permissions};
use std::io;
use std::num::NonZeroUsize;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zstdr::train::DictionaryOptions;
use zstdr_cli::bench::{benchmark_memory, BenchMode, BenchOptions};
use zstdr_cli::training::{train_from_files, Trainer, TrainingJob};
use zstdr_cli::{util, CliError};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zstd-epoch-25-{}-{}-{id}",
            std::process::id(),
            now.as_nanos()
        ));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }

    fn write(&self, name: &str, data: &[u8]) -> io::Result<PathBuf> {
        let path = self.0.join(name);
        fs::write(&path, data)?;
        Ok(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn metadata_updates_copy_permissions_and_mtime_but_not_atime() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let source = scratch.write("source", b"source")?;
    let dest = scratch.write("destination", b"destination")?;
    let old = UNIX_EPOCH + Duration::from_secs(1_234_567_890);
    let file = File::open(&source)?;
    file.set_times(FileTimes::new().set_accessed(old).set_modified(old))?;
    util::chmod(&source, None, 0o640)?;
    let metadata = file.metadata()?;
    assert_eq!(metadata.permissions().mode() & 0o777, 0o640);

    fs::set_permissions(&dest, Permissions::from_mode(0o600))?;
    util::set_file_stat(&dest, &metadata)?;
    util::utime(&dest, &metadata)?;
    let copied = fs::metadata(&dest)?;
    assert_eq!(copied.permissions().mode() & 0o777, 0o640);
    assert_eq!(copied.modified()?, old);
    assert!(copied.accessed()? > old);
    assert_eq!(fs::read(&dest)?, b"destination");

    let mode = fs::metadata(&scratch.0)?.permissions().mode();
    util::chmod(&scratch.0, None, 0)?;
    assert_eq!(fs::metadata(&scratch.0)?.permissions().mode(), mode);
    assert_eq!(
        util::set_file_stat(&scratch.0, &metadata)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        util::utime(&scratch.0.join("missing"), &metadata)
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
    Ok(())
}

#[test]
fn file_identity_tracks_links_and_unknown_sizes_invalidate_totals() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let file = scratch.write("file", b"abc")?;
    let other = scratch.write("other", b"abc")?;
    let empty = scratch.write("empty", b"")?;
    let alias = scratch.0.join("alias");
    let missing = scratch.0.join("missing");
    fs::hard_link(&file, &alias)?;
    assert!(util::is_same_file(&file, &alias));
    assert!(!util::is_same_file(&file, &other));
    assert!(!util::is_same_file(&missing, &missing));
    assert!(util::is_directory(&scratch.0));
    assert!(!util::is_directory(&file));
    assert!(!util::is_directory(&missing));

    assert_eq!(util::get_file_size(&empty), Some(0));
    assert_eq!(util::get_file_size(&alias), Some(3));
    assert_eq!(util::get_file_size(&scratch.0), None);
    assert_eq!(util::get_file_size(&missing), None);
    assert_eq!(
        util::get_total_file_size(&[file.clone(), alias, empty]),
        Some(6)
    );
    assert_eq!(util::get_total_file_size(&[file, missing]), None);
    assert_eq!(util::get_total_file_size(&[]), Some(0));
    Ok(())
}

#[test]
fn filename_tables_preserve_raw_entries_and_merge_in_operand_order() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let list = scratch.write("list", b"dir//first\n\nnon-utf8-\xff\nlast")?;
    let list = util::create_file_names_table_from_file_name(&list)?;
    assert_eq!(
        list.file_names
            .iter()
            .map(|name| name.as_os_str().as_bytes())
            .collect::<Vec<_>>(),
        [b"dir//first".as_slice(), b"", b"non-utf8-\xff", b"last"]
    );
    assert_eq!(
        util::search_file_names_table(&list, Path::new("dir/first")),
        None
    );

    let owned = util::assemble_file_names_table(vec!["last".into()]);
    let mut additional = util::allocate_file_names_table(2).unwrap();
    util::ref_filename(&mut additional, "last");
    util::ref_filename(&mut additional, "new");
    let merged =
        util::merge_file_names_table(list, util::merge_file_names_table(owned, additional));
    assert_eq!(
        merged.file_names[3..],
        ["last", "last", "last", "new"].map(PathBuf::from)
    );
    assert_eq!(
        util::search_file_names_table(&merged, Path::new("last")),
        Some(3)
    );
    util::free_file_names_table(Some(merged));
    util::free_file_names_table(None);
    assert!(util::allocate_file_names_table(usize::MAX).is_err());
    Ok(())
}

#[test]
fn filename_lists_reject_empty_oversized_and_nonregular_inputs() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let empty = scratch.write("empty", b"")?;
    let oversized = scratch.0.join("oversized");
    File::create(&oversized)?.set_len(util::MAX_FILE_OF_FILE_NAMES_SIZE as u64 + 1)?;
    for (path, kind) in [
        (empty, io::ErrorKind::InvalidData),
        (oversized, io::ErrorKind::InvalidData),
        (scratch.0.clone(), io::ErrorKind::InvalidInput),
        (scratch.0.join("missing"), io::ErrorKind::NotFound),
    ] {
        let error = util::create_file_names_table_from_file_name(&path).unwrap_err();
        assert_eq!(error.kind(), kind, "{}", path.display());
    }
    Ok(())
}

#[test]
fn recursive_filename_expansion_honors_the_follow_links_option() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let input = scratch.0.join("input");
    let nested = input.join("nested");
    fs::create_dir_all(&nested)?;
    let file = nested.join("file.zst");
    let alias = input.join("alias.zst");
    fs::write(&file, b"input")?;
    symlink(&file, &alias)?;

    let inputs = std::slice::from_ref(&input);
    assert_eq!(
        util::create_expanded_fnt(inputs, false)?.file_names,
        vec![file.clone()]
    );
    let mut followed = util::create_expanded_fnt(inputs, true)?.file_names;
    followed.sort();
    assert_eq!(followed, [alias, file]);
    for (path, compressed) in [
        ("nested/file.zst", true),
        ("file.tar.tzst", true),
        ("file.ZST", false),
        ("dir.zst/plain", false),
        ("file.zst.tmp", false),
    ] {
        assert_eq!(
            util::is_compressed_file(Path::new(path), &[".zst", ".tzst"]),
            compressed,
            "{path}"
        );
    }
    Ok(())
}

#[test]
fn zero_budget_benchmark_still_completes_both_directions() {
    let sample = b"repeat repeat repeat repeat repeat";
    let options = BenchOptions {
        mode: BenchMode::Both,
        time_budget: Duration::ZERO,
        ..BenchOptions::default()
    };
    let result = benchmark_memory(&[sample], None, &options).unwrap();
    assert!(result.compressed_bytes > 0);
    assert!(result
        .compression_bytes_per_second
        .is_some_and(|speed| speed > 0));
    assert!(result
        .decompression_bytes_per_second
        .is_some_and(|speed| speed > 0));
    assert_eq!(result.first_mismatch, None);
}

#[test]
fn training_caps_unchunked_samples_and_rejects_chunks_above_the_cap() -> io::Result<()> {
    const CAP: usize = 128 * 1024;
    let scratch = Scratch::new()?;
    let source = scratch.0.join("sample");
    File::create(&source)?.set_len((2 * CAP + 1) as u64)?;
    let mut job = TrainingJob {
        sample_files: vec![source],
        destination: scratch.write("dictionary", b"original")?,
        trainer: Trainer::Legacy { selectivity: None },
        max_dictionary_size: 256,
        chunk_size: None,
        memory_limit: None,
    };
    let messages = Mutex::new(String::new());
    let notify = |_, message: &str| messages.lock().unwrap().push_str(message);
    let options = DictionaryOptions {
        notify: Some(&notify),
        ..DictionaryOptions::default()
    };
    assert!(matches!(
        train_from_files(&job, options),
        Err(CliError::Policy(_))
    ));
    assert!(messages
        .lock()
        .unwrap()
        .contains("only the first 131072 bytes"));
    job.chunk_size = NonZeroUsize::new(CAP);
    assert!(matches!(
        train_from_files(&job, options),
        Err(CliError::Policy(_))
    ));
    job.chunk_size = NonZeroUsize::new(CAP + 1);
    assert!(matches!(
        train_from_files(&job, options),
        Err(CliError::Usage(_))
    ));
    assert_eq!(fs::read(&job.destination)?, b"original");
    Ok(())
}
