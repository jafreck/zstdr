use crate::{
    bench::{self, BenchCommand, BenchInput, BenchMode, BenchOptions, SampleKind},
    files::{self, Destination, DictionaryFile, FileCommand, FileMode, Input},
    platform,
    stdio::Stdio,
    trace::TraceSink,
    training::{self, Trainer, TrainingJob},
    util::{self, ConsoleStream},
    CliError, CliResult,
};
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::num::{NonZeroU32, NonZeroUsize};
use std::ops::RangeInclusive;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{atomic::Ordering, Mutex};
use std::time::Duration;
use zstd_codec::{
    encode::{self, WorkerOptions, MAX_COMPRESSION_LEVEL, MIN_COMPRESSION_LEVEL},
    DecoderOptions, EncoderOptions,
};
use zstd_core::{
    wire::{FrameHeader, MAX_BLOCK_SIZE},
    CompressionParameters, ParameterSwitch, Strategy, DEFAULT_COMPRESSION_LEVEL, VERSION_STRING,
};
use zstd_train::{fast_cover::Tuning, DictionaryOptions, NotificationLevel, SearchOptions};

const COMPRESSOR_NAME: &str = "Zstandard CLI";
const AUTHOR: &str = "Yann Collet";
const ZSTD_ZSTDMT: &str = "zstdmt";
const ZSTD_UNZSTD: &str = "unzstd";
const ZSTD_CAT: &str = "zstdcat";
const ZSTD_ZCAT: &str = "zcat";
const ZSTD_GZ: &str = "gzip";
const ZSTD_GUNZIP: &str = "gunzip";
const ZSTD_GZCAT: &str = "gzcat";
const ZSTD_LZMA: &str = "lzma";
const ZSTD_UNLZMA: &str = "unlzma";
const ZSTD_XZ: &str = "xz";
const ZSTD_UNXZ: &str = "unxz";
const ZSTD_LZ4: &str = "lz4";
const ZSTD_UNLZ4: &str = "unlz4";
const STDIN_MARK: &str = r"/*stdin*\";
const STDOUT_MARK: &str = r"/*stdout*\";
const KB: u64 = 1 << 10;
const MB: u64 = 1 << 20;
const DISPLAY_LEVEL_DEFAULT: i32 = 2;
const CLI_MAX_LEVEL: i32 = 19;
const DEFAULT_DICT_NAME: &str = "dictionary";
const DEFAULT_MAX_DICT_SIZE: u32 = 110 * KB as u32;
const DEFAULT_SELECTIVITY: u32 = 9;
const DEFAULT_WINDOW_LOG: u32 = FrameHeader::DEFAULT_WINDOW_LOG_LIMIT;
const DEFAULT_REGRESSION: u32 = 1;
const DEFAULT_LOG_SENTINEL: u32 = 9999;
const ENV_CLEVEL: &str = "ZSTD_CLEVEL";
const ENV_NBTHREADS: &str = "ZSTD_NBTHREADS";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DisplayOptions {
    pub level: i32,
    pub progress: ParameterSwitch,
}

impl Default for DisplayOptions {
    fn default() -> Self {
        Self {
            level: DISPLAY_LEVEL_DEFAULT,
            progress: ParameterSwitch::Auto,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Command {
    Process(FileCommand),
    List(Vec<PathBuf>),
    Benchmark(BenchCommand),
    Train {
        job: TrainingJob,
        compression_level: i32,
        dictionary_id: Option<NonZeroU32>,
    },
    Help {
        advanced: bool,
    },
    Version,
}

#[derive(Clone, Debug)]
pub struct Invocation {
    pub program_name: OsString,
    pub command: Command,
    pub display: DisplayOptions,
    pub trace_file: Option<PathBuf>,
}

/// Parses argv including the executable name. Invalid environment defaults warn on
/// stderr; explicit flags take precedence. Short options can be grouped; `--` ends options.
/// `-1`/`-3`/`-9` set the encoder level, `-d` selects decode, and `-D` loads a dictionary.
/// `-c`/`-o` select output independently of `-f` (force) and `-q` (verbosity).
/// Checksums default on: `--check` writes or verifies a present checksum, not a test command.
pub fn parse(
    argv: impl IntoIterator<Item = OsString>,
    zstd_clevel: Option<&OsStr>,
    zstd_nbthreads: Option<&OsStr>,
    stderr: &mut dyn Write,
) -> CliResult<Invocation> {
    let mut argv = argv.into_iter();
    let mut parser = Parser::new(argv.next());
    parser.parse(argv, zstd_clevel, zstd_nbthreads, stderr, None)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Compress,
    Decompress,
    Test,
    List,
    Benchmark,
    Train,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkerCount {
    Default,
    Auto,
    Fixed(usize),
}

impl WorkerCount {
    fn from_flag(value: u32) -> Self {
        match value {
            u32::MAX => Self::Default,
            0 => Self::Auto,
            value => Self::Fixed(value as usize),
        }
    }
}

#[derive(Default)]
struct RunSettings {
    force_stdin: bool,
    force_stdout: bool,
    stdin_console: bool,
    stdout_console: bool,
    stderr_console: bool,
    trace_file_stat: bool,
    show_default_params: bool,
    patch_memory_limit: Option<usize>,
    realtime: bool,
    pause: bool,
}

struct Parser {
    program_name: OsString,
    operation: Operation,
    display: DisplayOptions,
    encoder: EncoderOptions,
    dict_level: i32,
    paths: Vec<PathBuf>,
    file_lists: Vec<PathBuf>,
    recursive: bool,
    output: Option<Destination>,
    flat_directory: Option<PathBuf>,
    mirrored_directory: Option<PathBuf>,
    dictionary: Option<PathBuf>,
    prefix: Option<PathBuf>,
    force: bool,
    remove_source: bool,
    async_io: bool,
    exclude_compressed: bool,
    sparse: ParameterSwitch,
    pass_through: ParameterSwitch,
    trace_file: Option<PathBuf>,
    workers: WorkerCount,
    single_thread: bool,
    logical_cores: bool,
    external_format: Option<&'static str>,
    ultra: bool,
    adaptive: bool,
    adapt_bounds: RangeInclusive<i32>,
    memory_limit: u32,
    block_size: usize,
    stream_size: Option<u64>,
    bench_mode: BenchMode,
    bench_last_level: Option<i32>,
    bench_seconds: u32,
    separate: bool,
    sample: SampleKind,
    trainer: Trainer,
    selectivity: Option<NonZeroU32>,
    max_dict_size: u32,
    dictionary_id: Option<NonZeroU32>,
    settings: RunSettings,
}

impl Parser {
    fn new(argv0: Option<OsString>) -> Self {
        let program_name = argv0.as_deref().map_or_else(
            || OsString::from("zstd"),
            |name| {
                let bytes = name.as_bytes();
                let start = bytes
                    .iter()
                    .rposition(|&b| b == b'/' || b == b'\\')
                    .map_or(0, |index| index + 1);
                OsStr::from_bytes(&bytes[start..]).to_owned()
            },
        );
        Self {
            program_name,
            operation: Operation::Compress,
            display: DisplayOptions::default(),
            encoder: EncoderOptions::default(),
            dict_level: DEFAULT_COMPRESSION_LEVEL,
            paths: Vec::new(),
            file_lists: Vec::new(),
            recursive: false,
            output: None,
            flat_directory: None,
            mirrored_directory: None,
            dictionary: None,
            prefix: None,
            force: false,
            remove_source: false,
            async_io: files::aio_supported(),
            exclude_compressed: false,
            sparse: if platform::ZSTD_SPARSE_DEFAULT {
                ParameterSwitch::Auto
            } else {
                ParameterSwitch::Disable
            },
            pass_through: ParameterSwitch::Auto,
            trace_file: None,
            workers: WorkerCount::Default,
            single_thread: false,
            logical_cores: false,
            external_format: None,
            ultra: false,
            adaptive: false,
            adapt_bounds: MIN_COMPRESSION_LEVEL..=MAX_COMPRESSION_LEVEL,
            memory_limit: 0,
            block_size: 0,
            stream_size: None,
            bench_mode: BenchMode::Both,
            bench_last_level: None,
            bench_seconds: 3,
            separate: false,
            sample: SampleKind::Lorem,
            trainer: Trainer::FastCover {
                search: SearchOptions {
                    d: NonZeroU32::new(8),
                    steps: NonZeroU32::new(4),
                    split_point: Some(0.75),
                    ..SearchOptions::default()
                },
                tuning: Tuning::default(),
            },
            selectivity: NonZeroU32::new(DEFAULT_SELECTIVITY),
            max_dict_size: DEFAULT_MAX_DICT_SIZE,
            dictionary_id: None,
            settings: RunSettings::default(),
        }
    }

    fn parse(
        &mut self,
        mut argv: impl Iterator<Item = OsString>,
        zstd_clevel: Option<&OsStr>,
        zstd_nbthreads: Option<&OsStr>,
        stderr: &mut dyn Write,
        mut trace: Option<&mut Option<TraceSink>>,
    ) -> CliResult<Invocation> {
        self.encoder.level =
            environment_number(ENV_CLEVEL, zstd_clevel, true, stderr, self.display.level)?
                .map_or(DEFAULT_COMPRESSION_LEVEL, |n| n as i32);
        self.encoder.frame.write_checksum = true;
        self.apply_alias();

        let mut operands_only = false;
        while let Some(argument) = argv.next() {
            let bytes = argument.as_bytes();
            if operands_only || !bytes.starts_with(b"-") {
                self.paths.push(argument.into());
            } else if bytes == b"-" {
                self.paths.push(STDIN_MARK.into());
            } else if bytes == b"--" {
                operands_only = true;
            } else {
                let early = if bytes.starts_with(b"--") {
                    self.long_option(bytes, &mut argv, stderr, trace.as_deref_mut())?
                } else {
                    self.short_options(&bytes[1..], &mut argv)?
                };
                if let Some(command) = early {
                    return Ok(self.invocation(command));
                }
            }
        }

        if self.display.level >= 3 {
            welcome(stderr)?;
        }
        self.resolve_workers(zstd_nbthreads, stderr)?;
        if self.settings.trace_file_stat {
            util::trace_file_stat();
        }
        self.expand_paths(stderr)?;
        let command = self.command(stderr)?;
        Ok(self.invocation(command))
    }

    fn invocation(&self, command: Command) -> Invocation {
        Invocation {
            program_name: self.program_name.clone(),
            command,
            display: self.display,
            trace_file: self.trace_file.clone(),
        }
    }

    fn apply_alias(&mut self) {
        let name = &self.program_name;
        if exe_name_matches(name, ZSTD_ZSTDMT) {
            self.workers = WorkerCount::Auto;
        } else if [ZSTD_CAT, ZSTD_ZCAT, ZSTD_GZCAT]
            .iter()
            .any(|alias| exe_name_matches(name, alias))
        {
            self.operation = Operation::Decompress;
            self.force = true;
            self.pass_through = ParameterSwitch::Enable;
            self.display.level = 1;
            self.select_stdout();
        } else if [ZSTD_UNZSTD, ZSTD_GUNZIP, ZSTD_UNLZMA, ZSTD_UNXZ, ZSTD_UNLZ4]
            .iter()
            .any(|alias| exe_name_matches(name, alias))
        {
            self.operation = Operation::Decompress;
            self.remove_source = [ZSTD_GUNZIP, ZSTD_UNLZMA, ZSTD_UNXZ]
                .iter()
                .any(|alias| exe_name_matches(name, alias));
            self.external_format = [
                (ZSTD_UNLZMA, ZSTD_LZMA),
                (ZSTD_UNXZ, ZSTD_XZ),
                (ZSTD_UNLZ4, ZSTD_LZ4),
            ]
            .into_iter()
            .find_map(|(alias, format)| exe_name_matches(name, alias).then_some(format));
        } else if exe_name_matches(name, ZSTD_GZ) {
            self.external_format = Some(ZSTD_GZ);
            self.remove_source = true;
            self.set_level(6);
        } else if let Some(&alias) = [ZSTD_LZMA, ZSTD_XZ, ZSTD_LZ4]
            .iter()
            .find(|alias| exe_name_matches(name, alias))
        {
            self.external_format = Some(alias);
            self.remove_source = alias != ZSTD_LZ4;
        }
    }

    fn set_level(&mut self, level: i32) {
        self.encoder.level = level;
        self.dict_level = level;
    }

    fn select_stdout(&mut self) {
        self.settings.force_stdout = true;
        self.output = Some(Destination::Stdout);
    }

    fn enable_force(&mut self) {
        self.force = true;
        self.settings.force_stdin = true;
        self.settings.force_stdout = true;
    }

    fn select_training(&mut self) {
        self.operation = Operation::Train;
        self.output
            .get_or_insert_with(|| Destination::File(DEFAULT_DICT_NAME.into()));
    }

    fn short_options(
        &mut self,
        mut options: &[u8],
        argv: &mut impl Iterator<Item = OsString>,
    ) -> CliResult<Option<Command>> {
        use Operation::*;
        while let Some((&flag, rest)) = options.split_first() {
            if flag.is_ascii_digit() {
                self.set_level(read_u32(&mut options)? as i32);
                continue;
            }
            options = rest;
            match flag {
                b'V' => return Ok(Some(Command::Version)),
                b'H' | b'h' => {
                    return Ok(Some(Command::Help {
                        advanced: flag == b'H',
                    }));
                }
                b'z' => self.operation = Compress,
                b'd' => {
                    self.bench_mode = BenchMode::DecodeOnly;
                    if self.operation != Benchmark {
                        self.operation = Decompress;
                    }
                }
                b'c' => self.select_stdout(),
                b'o' | b'D' => {
                    let attached = options.starts_with(b"=");
                    let value = next_field(options.strip_prefix(b"="), argv)?.into();
                    if flag == b'o' {
                        self.output = Some(output_destination(value));
                    } else {
                        self.dictionary = Some(value);
                    }
                    if attached {
                        break;
                    }
                }
                b'n' => {} // Compatibility flag: zstd never stores the original name.
                b'f' => self.enable_force(),
                b'v' => self.display.level += 1,
                b'q' => self.display.level -= 1,
                b'k' => self.remove_source = false,
                b'C' => self.encoder.frame.write_checksum = true,
                b't' => self.operation = Test,
                b'M' => self.memory_limit = read_u32(&mut options)?,
                b'l' => self.operation = List,
                b'r' if util::HAS_CREATE_FILE_LIST => self.recursive = true,
                b'b' => self.operation = Benchmark,
                b'e' => self.bench_last_level = Some(read_u32(&mut options)? as i32),
                b'i' => self.bench_seconds = read_u32(&mut options)?,
                b'B' => self.block_size = read_u32(&mut options)? as usize,
                b'S' => self.separate = true,
                b'T' => self.workers = WorkerCount::from_flag(read_u32(&mut options)?),
                b's' => self.selectivity = NonZeroU32::new(read_u32(&mut options)?),
                b'p' if options.first().is_some_and(u8::is_ascii_digit) => {
                    // The reference benchmark consumes this legacy tuning value but never uses it.
                    read_u32(&mut options)?;
                }
                b'p' => self.settings.pause = true,
                b'P' => {
                    self.sample = SampleKind::Bytes {
                        match_probability: f64::from(read_u32(&mut options)?) / 100.0,
                        literal_probability: None,
                    };
                }
                _ => return Err(incorrect_parameter(&[b'-', flag])),
            }
        }
        Ok(None)
    }

    fn long_option(
        &mut self,
        argument: &[u8],
        argv: &mut impl Iterator<Item = OsString>,
        stderr: &mut dyn Write,
        trace: Option<&mut Option<TraceSink>>,
    ) -> CliResult<Option<Command>> {
        use Operation::*;
        use ParameterSwitch::*;
        let (name, value) = split_field(argument);
        match (name, value) {
            (b"--list", None) => self.operation = List,
            (b"--compress", None) => self.operation = Compress,
            (b"--decompress" | b"--uncompress", None) => self.operation = Decompress,
            (b"--test", None) => self.operation = Test,
            (b"--force", None) => self.enable_force(),
            (b"--version", None) => return Ok(Some(Command::Version)),
            (b"--help", None) => return Ok(Some(Command::Help { advanced: true })),
            (b"--verbose", None) => self.display.level += 1,
            (b"--quiet", None) => self.display.level -= 1,
            (b"--stdout", None) => self.select_stdout(),
            (b"--ultra", None) => self.ultra = true,
            (b"--check", None) => self.encoder.frame.write_checksum = true,
            (b"--no-check", None) => self.encoder.frame.write_checksum = false,
            (b"--sparse", None) => self.sparse = Enable,
            (b"--no-sparse", None) => self.sparse = Disable,
            (b"--pass-through", None) => self.pass_through = Enable,
            (b"--no-pass-through", None) => self.pass_through = Disable,
            (b"--asyncio", None) => self.async_io = true,
            (b"--no-asyncio", None) => self.async_io = false,
            (b"--train", None) => self.select_training(),
            (b"--no-dictID", None) => self.encoder.frame.write_dictionary_id = false,
            (b"--keep", None) => self.remove_source = false,
            (b"--rm", None) => self.remove_source = true,
            (b"--priority", Some(b"rt")) => self.settings.realtime = true,
            (b"--show-default-cparams", None) => self.settings.show_default_params = true,
            (b"--content-size", None) => self.encoder.frame.write_content_size = true,
            (b"--no-content-size", None) => self.encoder.frame.write_content_size = false,
            (b"--no-row-match-finder", None) => self.encoder.row_match_finder = Disable,
            (b"--row-match-finder", None) => self.encoder.row_match_finder = Enable,
            (b"--single-thread", None) => {
                self.workers = WorkerCount::Auto;
                self.single_thread = true;
            }
            (b"--format", Some(b"zstd")) => self.external_format = None,
            // Safe std does not expose mmap; the file layer uses owned dictionary bytes.
            (b"--mmap-dict" | b"--no-mmap-dict", None) => {}
            (b"--rsyncable", None) => self.encoder.workers.rsyncable = true,
            (b"--compress-literals", None) => self.encoder.literal_compression = Enable,
            (b"--no-compress-literals", None) => self.encoder.literal_compression = Disable,
            (b"--no-progress", None) => self.display.progress = Disable,
            (b"--progress", None) => self.display.progress = Enable,
            (b"--exclude-compressed", None) => self.exclude_compressed = true,
            (b"--fake-stdin-is-console", None) => self.settings.stdin_console = true,
            (b"--fake-stdout-is-console", None) => self.settings.stdout_console = true,
            (b"--fake-stderr-is-console", None) => self.settings.stderr_console = true,
            (b"--trace-file-stat", None) => self.settings.trace_file_stat = true,
            (b"--max", None) if platform::IS_64_BIT => {
                self.ultra = true;
                set_max_compression(&mut self.encoder);
            }
            (b"--max", None) => {
                if self.display.level >= 2 {
                    writeln!(stderr, "--max is incompatible with 32-bit mode ")?;
                }
                return Err(incorrect_parameter(argument));
            }
            (b"--train-cover" | b"--train-fastcover", value) => {
                let fast = name == b"--train-fastcover";
                let (search, tuning) = if let Some(value) = value {
                    parse_cover(value, fast, argument)?
                } else {
                    (
                        SearchOptions::default(),
                        Tuning {
                            frequency_log: 0,
                            acceleration: 0,
                        },
                    )
                };
                if value.is_some() && self.display.level >= 4 {
                    display_cover(stderr, search, fast.then_some(tuning))?;
                }
                self.trainer = if fast {
                    Trainer::FastCover { search, tuning }
                } else {
                    Trainer::Cover(search)
                };
                self.select_training();
            }
            (b"--train-legacy", value) => {
                if let Some(value) = value {
                    let mut rest = value
                        .strip_prefix(b"s=")
                        .or_else(|| value.strip_prefix(b"selectivity="))
                        .ok_or_else(|| incorrect_parameter(argument))?;
                    let selectivity = read_u32(&mut rest)?;
                    if !rest.is_empty() {
                        return Err(incorrect_parameter(argument));
                    }
                    self.selectivity = NonZeroU32::new(selectivity);
                    if self.display.level >= 4 {
                        writeln!(stderr, "legacy: selectivity={selectivity}")?;
                    }
                }
                self.trainer = Trainer::Legacy { selectivity: None };
                self.select_training();
            }
            (b"--adapt", value) => {
                if let Some(value) = value {
                    self.adapt_bounds = parse_adapt(value, self.adapt_bounds.clone(), argument)?;
                }
                self.adaptive = true;
            }
            (b"--zstd", Some(value)) => {
                parse_compression_parameters(value, &mut self.encoder, argument)?;
                self.external_format = None;
            }
            (b"--threads", value) => {
                self.workers = WorkerCount::from_flag(numeric_field(value, argv, read_u32)?);
            }
            (b"--memlimit" | b"--memory" | b"--memlimit-decompress", value) => {
                self.memory_limit = numeric_field(value, argv, read_u32)?;
            }
            (b"--block-size", value) => self.block_size = numeric_field(value, argv, read_size)?,
            (b"--maxdict", value) => self.max_dict_size = numeric_field(value, argv, read_u32)?,
            (b"--dictID", value) => {
                self.dictionary_id = NonZeroU32::new(numeric_field(value, argv, read_u32)?);
            }
            (b"--stream-size", value) => {
                let size = numeric_field(value, argv, read_size)? as u64;
                self.stream_size = (size != 0).then_some(size);
            }
            (b"--target-compressed-block-size", value) => {
                let size = numeric_field(value, argv, read_size)?;
                self.encoder.target_compressed_block_size = (size != 0).then_some(size);
            }
            (b"--size-hint", value) => {
                let size = numeric_field(value, argv, read_size)? as u64;
                self.encoder.source_size_hint = (size != 0).then_some(size.min(i32::MAX as u64));
            }
            (b"--output-dir-flat" | b"--output-dir-mirror", value)
                if (name == b"--output-dir-flat" && util::HAS_CREATE_FILE_LIST)
                    || (name == b"--output-dir-mirror" && util::HAS_MIRROR_FILE_LIST) =>
            {
                let directory = next_field(value, argv)?;
                if directory.is_empty() {
                    return Err(CliError::Usage(
                        "error: output dir cannot be empty string (did you mean to pass '.' instead?)"
                            .into(),
                    ));
                }
                if name == b"--output-dir-flat" {
                    self.flat_directory = Some(directory.into());
                } else {
                    self.mirrored_directory = Some(directory.into());
                }
            }
            (b"--auto-threads", value) => {
                if next_field(value, argv)? == "logical" {
                    self.logical_cores = true;
                }
            }
            (b"--trace", value) => {
                let path = PathBuf::from(next_field(value, argv)?);
                if let Some(trace) = trace {
                    if let Some(previous) = trace.take() {
                        previous.finish()?;
                    }
                    *trace = TraceSink::open(&path).map_err(|source| CliError::Io {
                        path: Some(path.clone()),
                        source,
                    })?;
                }
                self.trace_file = Some(path);
            }
            (b"--patch-from", value) => {
                self.prefix = Some(next_field(value, argv)?.into());
                self.ultra = true;
            }
            (b"--long", value) => {
                let window_log = match value {
                    Some(mut value) => read_u32(&mut value)?,
                    None => DEFAULT_WINDOW_LOG,
                };
                if self.encoder.search.window_log.is_none() {
                    self.encoder.search.window_log = nonzero(window_log);
                }
                self.encoder.long_distance.mode = Enable;
                self.ultra = true;
            }
            (b"--fast", Some(mut value)) => {
                let factor = read_u32(&mut value)?.min(MIN_COMPRESSION_LEVEL.unsigned_abs());
                if factor == 0 {
                    return Err(incorrect_parameter(argument));
                }
                self.set_level(-(factor as i32));
            }
            (b"--fast", None) => self.encoder.level = -1,
            (b"--filelist", value) => self.file_lists.push(next_field(value, argv)?.into()),
            _ => return Err(incorrect_parameter(argument)),
        }
        Ok(None)
    }

    fn resolve_workers(
        &mut self,
        environment: Option<&OsStr>,
        stderr: &mut dyn Write,
    ) -> CliResult<()> {
        let workers = match self.workers {
            WorkerCount::Auto if self.single_thread => 0,
            WorkerCount::Fixed(workers) => {
                if self.operation == Operation::Decompress && workers > 1 && self.display.level >= 2
                {
                    writeln!(
                        stderr,
                        "Warning : decompression does not support multi-threading"
                    )?;
                }
                workers
            }
            WorkerCount::Auto => {
                let (workers, kind) = if self.logical_cores {
                    (util::count_logical_cores(), "logical")
                } else {
                    (util::count_physical_cores(), "physical")
                };
                if self.display.level >= 3 {
                    writeln!(stderr, "Note: {workers} {kind} core(s) detected ")?;
                }
                workers
            }
            WorkerCount::Default if self.operation == Operation::Decompress => 1,
            WorkerCount::Default => environment_number(
                ENV_NBTHREADS,
                environment,
                false,
                stderr,
                self.display.level,
            )?
            .map_or_else(
                || (util::count_logical_cores() / 4).clamp(1, 4),
                |value| value as usize,
            ),
        };
        if self.operation != Operation::Benchmark && self.display.level >= 4 {
            writeln!(stderr, "Compressing with {workers} worker threads ")?;
        }
        self.encoder.workers.workers = workers;
        Ok(())
    }

    fn expand_paths(&mut self, stderr: &mut dyn Write) -> CliResult<()> {
        if !util::HAS_CREATE_FILE_LIST {
            return Ok(());
        }
        if !self.force && !self.paths.is_empty() {
            let mut paths = Vec::with_capacity(self.paths.len());
            for path in self.paths.drain(..) {
                if path.as_os_str() != STDIN_MARK && util::is_link(&path) && !util::is_fifo(&path) {
                    if self.display.level >= 2 {
                        writeln!(
                            stderr,
                            "Warning : {} is a symbolic link, ignoring ",
                            path.display()
                        )?;
                    }
                } else {
                    paths.push(path);
                }
            }
            if paths.is_empty() {
                return Err(CliError::Policy(
                    "no inputs remain after ignoring symbolic links".into(),
                ));
            }
            self.paths = paths;
        }
        for list in self.file_lists.drain(..) {
            let table = util::create_file_names_table_from_file_name(&list).map_err(|source| {
                CliError::Io {
                    path: Some(list),
                    source,
                }
            })?;
            self.paths.extend(table.file_names);
        }
        if self.recursive && !self.paths.is_empty() {
            self.paths = util::create_expanded_fnt(&self.paths, self.force)?.file_names;
        } else if self.paths.is_empty()
            && matches!(
                self.operation,
                Operation::Compress | Operation::Decompress | Operation::Test
            )
        {
            self.paths.push(STDIN_MARK.into());
        }
        Ok(())
    }

    fn command(&mut self, stderr: &mut dyn Write) -> CliResult<Command> {
        let paths = std::mem::take(&mut self.paths);
        match self.operation {
            Operation::List => return Ok(Command::List(paths)),
            Operation::Benchmark => {
                if self.external_format.is_some() {
                    return Err(CliError::Policy(
                        "benchmark mode is only compatible with zstd format ".into(),
                    ));
                }
                let last_level = if self.bench_mode == BenchMode::DecodeOnly {
                    self.encoder.level = 0;
                    None
                } else {
                    self.encoder.level = self.encoder.level.min(MAX_COMPRESSION_LEVEL);
                    self.bench_last_level
                        .map(|last| last.min(MAX_COMPRESSION_LEVEL))
                        .filter(|&last| last > self.encoder.level)
                };
                let encoder = EncoderOptions {
                    level: self.encoder.level,
                    search: self.encoder.search,
                    workers: WorkerOptions {
                        workers: self.encoder.workers.workers,
                        ..WorkerOptions::default()
                    },
                    long_distance: self.encoder.long_distance,
                    target_compressed_block_size: self.encoder.target_compressed_block_size,
                    row_match_finder: self.encoder.row_match_finder,
                    literal_compression: self.encoder.literal_compression,
                    ..EncoderOptions::default()
                };
                return Ok(Command::Benchmark(BenchCommand {
                    input: if paths.is_empty() {
                        BenchInput::Synthetic(self.sample)
                    } else {
                        BenchInput::Files {
                            paths,
                            dictionary: self.dictionary.take(),
                            separate: self.separate,
                        }
                    },
                    options: BenchOptions {
                        mode: self.bench_mode,
                        encoder,
                        block_size: NonZeroUsize::new(self.block_size),
                        time_budget: Duration::from_secs(u64::from(self.bench_seconds)),
                    },
                    last_level,
                }));
            }
            Operation::Train => {
                let trainer = match self.trainer {
                    Trainer::Cover(mut search) => {
                        search.threads = self.encoder.workers.workers;
                        Trainer::Cover(search)
                    }
                    Trainer::FastCover { mut search, tuning } => {
                        search.threads = self.encoder.workers.workers;
                        Trainer::FastCover { search, tuning }
                    }
                    Trainer::Legacy { .. } => Trainer::Legacy {
                        selectivity: self.selectivity,
                    },
                };
                let destination = match self.output.take() {
                    Some(Destination::File(path)) => path,
                    Some(Destination::Stdout) => STDOUT_MARK.into(),
                    _ => DEFAULT_DICT_NAME.into(),
                };
                return Ok(Command::Train {
                    job: TrainingJob {
                        sample_files: paths,
                        destination,
                        trainer,
                        max_dictionary_size: self.max_dict_size as usize,
                        chunk_size: NonZeroUsize::new(self.block_size),
                        memory_limit: NonZeroUsize::new(self.memory_limit as usize),
                    },
                    compression_level: self.dict_level,
                    dictionary_id: self.dictionary_id,
                });
            }
            _ => {}
        }
        if paths.is_empty() && self.display.level >= 1 {
            writeln!(
                stderr,
                "please provide correct input file(s) or non-empty directories -- ignored "
            )?;
        }
        let inputs: Vec<_> = paths
            .into_iter()
            .map(|path| {
                if path.as_os_str() == STDIN_MARK {
                    Input::Stdin
                } else {
                    Input::File(path)
                }
            })
            .collect();
        let max_level = if self.ultra {
            MAX_COMPRESSION_LEVEL
        } else {
            CLI_MAX_LEVEL
        };
        if self.encoder.level > max_level {
            self.encoder.level = max_level;
            if self.display.level >= 2 {
                writeln!(
                    stderr,
                    "Warning : compression level higher than max, reduced to {max_level} "
                )?;
            }
        }
        if self.settings.show_default_params && self.operation == Operation::Decompress {
            return Err(CliError::Policy(
                "error : can't use --show-default-cparams in decompression mode ".into(),
            ));
        }
        let dictionary = match (self.dictionary.take(), self.prefix.take()) {
            (Some(_), Some(_)) => {
                return Err(CliError::Usage(
                    "error : can't use -D and --patch-from=# at the same time ".into(),
                ));
            }
            (None, Some(_)) if inputs.len() > 1 => {
                return Err(CliError::Usage(
                    "error : can't use --patch-from=# on multiple files ".into(),
                ));
            }
            (Some(dict), None) => Some(DictionaryFile::Dictionary(dict)),
            (None, Some(prefix)) => Some(DictionaryFile::Prefix(prefix)),
            (None, None) => None,
        };
        let destination = self
            .output
            .take()
            .or_else(|| matches!(&inputs[..], [Input::Stdin]).then_some(Destination::Stdout))
            .or_else(|| {
                self.mirrored_directory
                    .take()
                    .map(Destination::MirroredDirectory)
            })
            .or_else(|| self.flat_directory.take().map(Destination::FlatDirectory))
            .unwrap_or(Destination::Auto);
        if self.operation == Operation::Test {
            self.remove_source = false;
        } else if destination == Destination::Stdout {
            if self.display.level == DISPLAY_LEVEL_DEFAULT {
                self.display.level = 1;
            }
            if self.remove_source && self.display.level >= 3 {
                writeln!(
                    stderr,
                    "Note: src files are not removed when output is stdout "
                )?;
            }
            self.remove_source = false;
        }
        let memory_limit = if self.memory_limit == 0 {
            1usize << (self.encoder.search.window_log.unwrap_or(DEFAULT_WINDOW_LOG) & 31)
        } else {
            self.memory_limit as usize
        };
        let decoder = DecoderOptions {
            max_window_size: Some(memory_limit),
            verify_checksum: self.encoder.frame.write_checksum,
            ..DecoderOptions::default()
        };
        let mode = match self.operation {
            Operation::Compress => {
                if let Some(format) = self.external_format {
                    return Err(CliError::Policy(format!(
                        "{format} format is not supported in this build"
                    )));
                }
                self.encoder.workers.job_size = (self.block_size != 0).then_some(self.block_size);
                self.encoder.level = self
                    .encoder
                    .level
                    .clamp(*self.adapt_bounds.start(), *self.adapt_bounds.end());
                if matches!(dictionary, Some(DictionaryFile::Prefix(_))) {
                    self.settings.patch_memory_limit = Some(memory_limit);
                }
                FileMode::Compress {
                    options: self.encoder,
                    destination,
                    stream_size: self.stream_size,
                    adaptive_levels: self.adaptive.then(|| self.adapt_bounds.clone()),
                }
            }
            Operation::Test => FileMode::Test(decoder),
            _ => FileMode::Decompress {
                options: decoder,
                destination,
                sparse: self.sparse,
            },
        };
        Ok(Command::Process(FileCommand {
            mode,
            inputs,
            dictionary,
            force: self.force,
            remove_source: self.remove_source,
            exclude_compressed: self.exclude_compressed,
            async_io: self.async_io,
            pass_through: self.pass_through,
        }))
    }
}

fn split_field(bytes: &[u8]) -> (&[u8], Option<&[u8]>) {
    match bytes.iter().position(|&b| b == b'=') {
        Some(index) => (&bytes[..index], Some(&bytes[index + 1..])),
        None => (bytes, None),
    }
}

fn nonzero(value: u32) -> Option<u32> {
    (value != 0).then_some(value)
}

fn parse_cover(bytes: &[u8], fast: bool, argument: &[u8]) -> CliResult<(SearchOptions, Tuning)> {
    let mut search = SearchOptions::default();
    let mut tuning = Tuning {
        frequency_log: 0,
        acceleration: 0,
    };
    for field in bytes.split(|&b| b == b',') {
        let (name, value) = split_field(field);
        let number = if let Some(mut value) = value {
            let number = read_u32(&mut value)?;
            if !value.is_empty() {
                return Err(incorrect_parameter(argument));
            }
            number
        } else if name == b"shrink" {
            DEFAULT_REGRESSION
        } else {
            return Err(incorrect_parameter(argument));
        };
        match name {
            b"k" => search.k = NonZeroU32::new(number),
            b"d" => search.d = NonZeroU32::new(number),
            b"steps" => search.steps = NonZeroU32::new(number),
            b"split" => search.split_point = nonzero(number).map(|n| f64::from(n) / 100.0),
            b"shrink" => search.shrink_max_regression = Some(number),
            b"f" if fast => tuning.frequency_log = number,
            b"accel" if fast => tuning.acceleration = number,
            _ => return Err(incorrect_parameter(argument)),
        }
    }
    Ok((search, tuning))
}

fn display_cover(
    stderr: &mut dyn Write,
    search: SearchOptions,
    tuning: Option<Tuning>,
) -> io::Result<()> {
    writeln!(
        stderr,
        "cover: k={}\nd={}",
        search.k.map_or(0, NonZeroU32::get),
        search.d.map_or(0, NonZeroU32::get)
    )?;
    if let Some(tuning) = tuning {
        writeln!(stderr, "f={}", tuning.frequency_log)?;
    }
    writeln!(
        stderr,
        "steps={}\nsplit={}",
        search.steps.map_or(0, NonZeroU32::get),
        (search.split_point.unwrap_or(0.0) * 100.0) as u32
    )?;
    if let Some(tuning) = tuning {
        writeln!(stderr, "accel={}", tuning.acceleration)?;
    }
    writeln!(
        stderr,
        "shrink{}{}",
        if tuning.is_some() { "=" } else { "" },
        search.shrink_max_regression.unwrap_or_default()
    )
}

fn parse_adapt(
    bytes: &[u8],
    bounds: RangeInclusive<i32>,
    argument: &[u8],
) -> CliResult<RangeInclusive<i32>> {
    let (mut min, mut max) = bounds.into_inner();
    for field in bytes.split(|&b| b == b',') {
        let (name, value) = split_field(field);
        let mut value = value.ok_or_else(|| incorrect_parameter(argument))?;
        let limit = read_i32(&mut value)?;
        if !value.is_empty() {
            return Err(incorrect_parameter(argument));
        }
        match name {
            b"min" => min = limit,
            b"max" => max = limit,
            _ => return Err(incorrect_parameter(argument)),
        }
    }
    if min > max {
        return Err(incorrect_parameter(argument));
    }
    Ok(min..=max)
}

const STRATEGIES: [&str; 10] = [
    "",
    "ZSTD_fast",
    "ZSTD_dfast",
    "ZSTD_greedy",
    "ZSTD_lazy",
    "ZSTD_lazy2",
    "ZSTD_btlazy2",
    "ZSTD_btopt",
    "ZSTD_btultra",
    "ZSTD_btultra2",
];

fn parse_compression_parameters(
    bytes: &[u8],
    encoder: &mut EncoderOptions,
    argument: &[u8],
) -> CliResult<()> {
    for field in bytes.split(|&b| b == b',') {
        let (name, value) = split_field(field);
        let mut value = value.ok_or_else(|| incorrect_parameter(argument))?;
        let number = read_u32(&mut value)?;
        if !value.is_empty() {
            return Err(incorrect_parameter(argument));
        }
        let auto = nonzero(number);
        let explicit_log = (number != DEFAULT_LOG_SENTINEL).then_some(number);
        match name {
            b"windowLog" | b"wlog" => encoder.search.window_log = auto,
            b"chainLog" | b"clog" => encoder.search.chain_log = auto,
            b"hashLog" | b"hlog" => encoder.search.hash_log = auto,
            b"searchLog" | b"slog" => encoder.search.search_log = auto,
            b"minMatch" | b"mml" => encoder.search.min_match = auto,
            b"targetLength" | b"tlen" => encoder.search.target_length = auto,
            b"strategy" | b"strat" => {
                encoder.search.strategy = match number {
                    0 => None,
                    1 => Some(Strategy::Fast),
                    2 => Some(Strategy::DoubleFast),
                    3 => Some(Strategy::Greedy),
                    4 => Some(Strategy::Lazy),
                    5 => Some(Strategy::Lazy2),
                    6 => Some(Strategy::BtLazy2),
                    7 => Some(Strategy::BtOpt),
                    8 => Some(Strategy::BtUltra),
                    9 => Some(Strategy::BtUltra2),
                    _ => return Err(incorrect_parameter(argument)),
                };
            }
            b"overlapLog" | b"ovlog" => encoder.workers.overlap_log = explicit_log,
            b"ldmHashLog" | b"lhlog" => encoder.long_distance.hash_log = auto,
            b"ldmMinMatch" | b"lmml" => encoder.long_distance.min_match = auto,
            b"ldmBucketSizeLog" | b"lblog" => encoder.long_distance.bucket_size_log = explicit_log,
            b"ldmHashRateLog" | b"lhrlog" => encoder.long_distance.hash_rate_log = explicit_log,
            _ => return Err(incorrect_parameter(argument)),
        }
    }
    Ok(())
}

fn set_max_compression(encoder: &mut EncoderOptions) {
    encoder.search.window_log = Some(31);
    encoder.search.chain_log = Some(30);
    encoder.search.hash_log = Some(30);
    encoder.search.search_log = Some(30);
    encoder.search.min_match = Some(3);
    encoder.search.target_length = Some(MAX_BLOCK_SIZE as u32);
    encoder.search.strategy = Some(Strategy::BtUltra2);
    encoder.workers.overlap_log = Some(9);
    encoder.long_distance.mode = ParameterSwitch::Enable;
    encoder.long_distance.hash_log = Some(30);
    encoder.long_distance.hash_rate_log = Some(0);
    encoder.long_distance.min_match = Some(16);
    encoder.long_distance.bucket_size_log = Some(8);
}

fn exe_name_matches(name: &OsStr, alias: &str) -> bool {
    name.as_bytes()
        .strip_prefix(alias.as_bytes())
        .is_some_and(|tail| tail.is_empty() || tail.starts_with(b"."))
}

fn incorrect_parameter(argument: &[u8]) -> CliError {
    CliError::Usage(format!(
        "Incorrect parameter: {} ",
        String::from_utf8_lossy(argument)
    ))
}

fn output_destination(path: PathBuf) -> Destination {
    if path.as_os_str() == STDOUT_MARK {
        Destination::Stdout
    } else {
        Destination::File(path)
    }
}

fn next_field(
    attached: Option<&[u8]>,
    argv: &mut impl Iterator<Item = OsString>,
) -> CliResult<OsString> {
    if let Some(value) = attached {
        return Ok(OsStr::from_bytes(value).to_owned());
    }
    let value = argv
        .next()
        .ok_or_else(|| CliError::Usage("error: missing command argument ".into()))?;
    if value.as_bytes().starts_with(b"-") {
        return Err(CliError::Usage(
            "error: command cannot be separated from its argument by another command ".into(),
        ));
    }
    Ok(value)
}

fn read_unsigned(bytes: &mut &[u8], max: u64) -> Option<u64> {
    let mut value = 0u64;
    while let Some((&digit, rest)) = bytes.split_first().filter(|(b, _)| b.is_ascii_digit()) {
        value = value
            .checked_mul(10)?
            .checked_add(u64::from(digit - b'0'))?;
        if value > max {
            return None;
        }
        *bytes = rest;
    }
    if let Some((&unit @ (b'K' | b'M'), rest)) = bytes.split_first() {
        value = value.checked_mul(if unit == b'K' { KB } else { MB })?;
        if value > max {
            return None;
        }
        let rest = rest.strip_prefix(b"i").unwrap_or(rest);
        *bytes = rest.strip_prefix(b"B").unwrap_or(rest);
    }
    Some(value)
}

fn read_u32(bytes: &mut &[u8]) -> CliResult<u32> {
    read_unsigned(bytes, u64::from(u32::MAX))
        .map(|value| value as u32)
        .ok_or_else(|| {
            CliError::Usage("error: numeric value overflows 32-bit unsigned int ".into())
        })
}

fn read_i32(bytes: &mut &[u8]) -> CliResult<i32> {
    let negative = bytes.strip_prefix(b"-").map(|rest| *bytes = rest).is_some();
    let value = read_unsigned(bytes, u64::from(u32::MAX))
        .ok_or_else(|| CliError::Usage("error: numeric value overflows 32-bit int ".into()))?
        as i32;
    Ok(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

fn read_size(bytes: &mut &[u8]) -> CliResult<usize> {
    read_unsigned(bytes, usize::MAX as u64)
        .map(|value| value as usize)
        .ok_or_else(|| CliError::Usage("error: numeric value overflows size_t ".into()))
}

fn numeric_field<T>(
    attached: Option<&[u8]>,
    argv: &mut impl Iterator<Item = OsString>,
    read: fn(&mut &[u8]) -> CliResult<T>,
) -> CliResult<T> {
    let value = next_field(attached, argv)?;
    let mut bytes = value.as_bytes();
    let result = read(&mut bytes)?;
    if !bytes.is_empty() {
        return Err(CliError::Usage(
            "error: only numeric values with optional suffixes K, KB, KiB, M, MB, MiB are allowed "
                .into(),
        ));
    }
    Ok(result)
}

fn environment_number(
    variable: &str,
    value: Option<&OsStr>,
    signed: bool,
    stderr: &mut dyn Write,
    display_level: i32,
) -> CliResult<Option<u32>> {
    let Some(value) = value else { return Ok(None) };
    let mut bytes = value.as_bytes();
    let mut negative = false;
    if signed {
        if let Some(rest) = bytes.strip_prefix(b"-") {
            bytes = rest;
            negative = true;
        } else if let Some(rest) = bytes.strip_prefix(b"+") {
            bytes = rest;
        }
    }
    let mut reason = if signed {
        "not a valid integer value"
    } else {
        "not a valid unsigned value"
    };
    if bytes.first().is_some_and(u8::is_ascii_digit) {
        match read_unsigned(&mut bytes, u64::from(u32::MAX)) {
            Some(number) if bytes.is_empty() => {
                let number = number as u32;
                return Ok(Some(if negative {
                    number.wrapping_neg()
                } else {
                    number
                }));
            }
            None => reason = "numeric value too large",
            _ => {}
        }
    }
    if display_level >= 2 {
        writeln!(
            stderr,
            "Ignore environment variable setting {variable}={}: {reason} ",
            value.to_string_lossy()
        )?;
    }
    Ok(None)
}

fn welcome(out: &mut dyn Write) -> io::Result<()> {
    writeln!(
        out,
        "*** {COMPRESSOR_NAME} ({}-bit) v{VERSION_STRING}, by {AUTHOR} ***",
        usize::BITS
    )
}

fn usage(out: &mut dyn Write, program_name: &OsStr) -> io::Result<()> {
    out.write_all(b"Compress or decompress the INPUT file(s); reads from STDIN if INPUT is `-` or not provided.\n\nUsage: ")?;
    out.write_all(program_name.as_bytes())?;
    writeln!(out, " [OPTIONS...] [INPUT... | -] [-o OUTPUT]\n")?;
    write!(
        out,
        concat!(
            "Options:\n",
            "  -o OUTPUT                     Write output to a single file, OUTPUT.\n",
            "  -k, --keep                    Preserve INPUT file(s). [Default] \n",
            "  --rm                          Remove INPUT file(s) after successful (de)compression.\n\n",
            "  -#                            Desired compression level, where `#` is a number between 1 and {};\n",
            "                                lower numbers provide faster compression, higher numbers yield\n",
            "                                better compression ratios. [Default: {}]\n\n",
            "  -d, --decompress              Perform decompression.\n",
            "  -D DICT                       Use DICT as the dictionary for compression or decompression.\n\n",
            "  -f, --force                   Disable input and output checks. Allows overwriting existing files,\n",
            "                                receiving input from the console, printing output to STDOUT, and\n",
            "                                operating on links, block devices, etc. Unrecognized formats will be\n",
            "                                passed-through through as-is.\n\n",
            "  -h                            Display short usage and exit.\n",
            "  -H, --help                    Display full help and exit.\n",
            "  -V, --version                 Display the program version and exit.\n\n",
        ),
        CLI_MAX_LEVEL, DEFAULT_COMPRESSION_LEVEL
    )
}

fn usage_advanced(out: &mut dyn Write, program_name: &OsStr) -> io::Result<()> {
    welcome(out)?;
    writeln!(out)?;
    usage(out, program_name)?;
    out.write_all(concat!(
        "Advanced options:\n",
        "  -c, --stdout                  Write to STDOUT (even if it is a console) and keep the INPUT file(s).\n\n",
        "  -v, --verbose                 Enable verbose output; pass multiple times to increase verbosity.\n",
        "  -q, --quiet                   Suppress warnings; pass twice to suppress errors.\n",
        "  --trace LOG                   Log tracing information to LOG.\n\n",
        "  --[no-]progress               Forcibly show/hide the progress counter. NOTE: Any (de)compressed\n",
        "                                output to terminal will mix with progress counter text.\n\n",
    ).as_bytes())?;
    if util::HAS_CREATE_FILE_LIST {
        out.write_all(
            concat!(
                "  -r                            Operate recursively on directories.\n",
                "  --filelist LIST               Read a list of files to operate on from LIST.\n",
                "  --output-dir-flat DIR         Store processed files in DIR.\n",
            )
            .as_bytes(),
        )?;
    }
    if util::HAS_MIRROR_FILE_LIST {
        writeln!(
            out,
            "  --output-dir-mirror DIR       Store processed files in DIR, respecting original directory structure."
        )?;
    }
    if files::aio_supported() {
        writeln!(
            out,
            "  --[no-]asyncio                Use asynchronous IO. [Default: Enabled]"
        )?;
    }
    write!(
        out,
        concat!(
            "\n  --[no-]check                  Add XXH64 integrity checksums during compression. [Default: Add, Validate]\n",
            "                                If `-d` is present, ignore/validate checksums during decompression.\n\n",
            "  --                            Treat remaining arguments after `--` as files.\n\n",
            "Advanced compression options:\n",
            "  --ultra                       Enable levels beyond {}, up to {}; requires more memory.\n",
            "  --fast[=#]                    Use to very fast compression levels. [Default: 1]\n",
            "  --adapt                       Dynamically adapt compression level to I/O conditions.\n",
            "  --long[=#]                    Enable long distance matching with window log #. [Default: {}]\n",
            "  --patch-from=REF              Use REF as the reference point for Zstandard's diff engine. \n\n",
            "  -T#                           Spawn # compression threads. [Default: 1; pass 0 for core count.]\n",
            "  --single-thread               Share a single thread for I/O and compression (slightly different than `-T1`).\n",
            "  --auto-threads={{physical|logical}}\n",
            "                                Use physical/logical cores when using `-T0`. [Default: Physical]\n\n",
            "  -B#                           Set job size to #. [Default: 0 (automatic)]\n",
            "  --rsyncable                   Compress using a rsync-friendly method (`-B` sets block size). \n\n",
            "  --exclude-compressed          Only compress files that are not already compressed.\n\n",
            "  --stream-size=#               Specify size of streaming input from STDIN.\n",
            "  --size-hint=#                 Optimize compression parameters for streaming input of approximately size #.\n",
            "  --target-compressed-block-size=#\n",
            "                                Generate compressed blocks of approximately # size.\n\n",
            "  --no-dictID                   Don't write `dictID` into the header (dictionary compression only).\n",
            "  --[no-]compress-literals      Force (un)compressed literals.\n",
            "  --[no-]row-match-finder       Explicitly enable/disable the fast, row-based matchfinder for\n",
            "                                the 'greedy', 'lazy', and 'lazy2' strategies.\n\n",
            "  --format=zstd                 Compress files to the `.zst` format. [Default]\n",
            "  --[no-]mmap-dict              Memory-map dictionary file rather than mallocing and loading all at once\n",
            "\nAdvanced decompression options:\n",
            "  -l                            Print information about Zstandard-compressed files.\n",
            "  --test                        Test compressed file integrity.\n",
            "  -M#                           Set the memory usage limit to # megabytes.\n",
            "  --[no-]sparse                 Enable sparse mode. [Default: {}]\n",
            "  --[no-]pass-through           Pass through uncompressed files as-is. [Default: {}]\n",
            "\nDictionary builder:\n",
            "  --train                       Create a dictionary from a training set of files.\n\n",
            "  --train-cover[=k=#,d=#,steps=#,split=#,shrink[=#]]\n",
            "                                Use the cover algorithm (with optional arguments).\n",
            "  --train-fastcover[=k=#,d=#,f=#,steps=#,split=#,accel=#,shrink[=#]]\n",
            "                                Use the fast cover algorithm (with optional arguments).\n\n",
            "  --train-legacy[=s=#]          Use the legacy algorithm with selectivity #. [Default: {}]\n",
            "  -o NAME                       Use NAME as dictionary name. [Default: {}]\n",
            "  --maxdict=#                   Limit dictionary to specified size #. [Default: {}]\n",
            "  --dictID=#                    Force dictionary ID to #. [Default: Random]\n",
            "\nBenchmark options:\n",
            "  -b#                           Perform benchmarking with compression level #. [Default: {}]\n",
            "  -e#                           Test all compression levels up to #; starting level is `-b#`. [Default: 1]\n",
            "  -i#                           Set the minimum evaluation to time # seconds. [Default: 3]\n",
            "  -B#                           Cut file into independent chunks of size #. [Default: No chunking]\n",
            "  -S                            Output one benchmark result per input file. [Default: Consolidated result]\n",
            "  -D dictionary                 Benchmark using dictionary \n",
            "  --priority=rt                 Set process priority to real-time.\n"
        ),
        CLI_MAX_LEVEL,
        MAX_COMPRESSION_LEVEL,
        DEFAULT_WINDOW_LOG,
        if platform::ZSTD_SPARSE_DEFAULT {
            "Enabled for files, disabled for STDOUT."
        } else {
            "Disabled"
        },
        if [ZSTD_CAT, ZSTD_ZCAT, ZSTD_GZCAT]
            .iter()
            .any(|alias| exe_name_matches(program_name, alias))
        {
            "Enabled"
        } else {
            "Disabled"
        },
        DEFAULT_SELECTIVITY,
        DEFAULT_DICT_NAME,
        DEFAULT_MAX_DICT_SIZE,
        DEFAULT_COMPRESSION_LEVEL,
    )
}

fn print_version(out: &mut dyn Write, level: i32) -> io::Result<()> {
    if level < DISPLAY_LEVEL_DEFAULT {
        return writeln!(out, "{VERSION_STRING}");
    }
    welcome(out)?;
    if level >= 3 {
        writeln!(out, "*** supports: zstd, zstd legacy v0.5+")?;
        if level >= 4 {
            writeln!(out, "zlib version {}", files::zlib_version())?;
            writeln!(out, "lz4 version {}", files::lz4_version())?;
            writeln!(out, "lzma version {}", files::lzma_version())?;
            writeln!(
                out,
                "PLATFORM_POSIX_VERSION defined: {}L",
                platform::PLATFORM_POSIX_VERSION
            )?;
        }
    }
    Ok(())
}

fn print_compression_parameters(
    stderr: &mut dyn Write,
    command: &FileCommand,
    options: &EncoderOptions,
    show_defaults: bool,
    display: DisplayOptions,
) -> io::Result<()> {
    let dictionary_size = match &command.dictionary {
        Some(DictionaryFile::Dictionary(path) | DictionaryFile::Prefix(path)) => {
            util::get_file_size(path).map_or(usize::MAX, |size| size as usize)
        }
        None => 0,
    };
    for input in &command.inputs {
        let (name, size) = match input {
            Input::Stdin => (Path::new(STDIN_MARK), None),
            Input::File(path) => (path.as_path(), util::get_file_size(path)),
        };
        let CompressionParameters {
            window_log,
            chain_log,
            hash_log,
            search_log,
            min_match,
            target_length,
            strategy,
        } = encode::parameters_for_level(options.level, size, dictionary_size).compression;
        if show_defaults {
            if let Some(size) = size {
                writeln!(stderr, "{} ({size} bytes)", name.display())?;
            } else {
                writeln!(stderr, "{} (src size unknown)", name.display())?;
            }
            writeln!(stderr, " - windowLog     : {window_log}")?;
            writeln!(stderr, " - chainLog      : {chain_log}")?;
            writeln!(stderr, " - hashLog       : {hash_log}")?;
            writeln!(stderr, " - searchLog     : {search_log}")?;
            writeln!(stderr, " - minMatch      : {min_match}")?;
            writeln!(stderr, " - targetLength  : {target_length}")?;
            writeln!(
                stderr,
                " - strategy      : {} ({})",
                STRATEGIES[strategy as usize], strategy as u8
            )?;
        }
        if display.level >= 4 {
            let search = &options.search;
            writeln!(
                stderr,
                "--zstd=wlog={},clog={},hlog={},slog={},mml={},tlen={},strat={}",
                search.window_log.unwrap_or(window_log),
                search.chain_log.unwrap_or(chain_log),
                search.hash_log.unwrap_or(hash_log),
                search.search_log.unwrap_or(search_log),
                search.min_match.unwrap_or(min_match),
                search.target_length.unwrap_or(target_length),
                search.strategy.unwrap_or(strategy) as u8
            )?;
        }
    }
    Ok(())
}

/// Dispatches the migrated CLI entry logic using the process environment and supplied streams.
pub fn run(argv: impl IntoIterator<Item = OsString>, stdio: &mut Stdio<'_>) -> ExitCode {
    run_with_stdout_fd(argv, stdio, None)
}

/// Binary entry point; `stdout_fd` must refer to the same output as `stdio.stdout`.
#[doc(hidden)]
pub fn run_with_stdout_fd(
    argv: impl IntoIterator<Item = OsString>,
    stdio: &mut Stdio<'_>,
    stdout_fd: Option<BorrowedFd<'_>>,
) -> ExitCode {
    let (level, threads) = (
        std::env::var_os(ENV_CLEVEL),
        std::env::var_os(ENV_NBTHREADS),
    );
    run_with_defaults(argv, level.as_deref(), threads.as_deref(), stdio, stdout_fd)
}

fn run_with_defaults(
    argv: impl IntoIterator<Item = OsString>,
    level: Option<&OsStr>,
    threads: Option<&OsStr>,
    stdio: &mut Stdio<'_>,
    stdout_fd: Option<BorrowedFd<'_>>,
) -> ExitCode {
    files::add_abort_handler();
    let mut argv = argv.into_iter();
    let mut parser = Parser::new(argv.next());
    let mut trace = None;
    let invocation = parser.parse(argv, level, threads, stdio.stderr, Some(&mut trace));
    let result = match invocation {
        Ok(invocation) => {
            let settings = &parser.settings;
            let mut streams = Stdio {
                stdin: stdio.stdin,
                stdout: stdio.stdout,
                stderr: stdio.stderr,
                stdin_is_terminal: stdio.stdin_is_terminal || settings.stdin_console,
                stdout_is_terminal: stdio.stdout_is_terminal || settings.stdout_console,
                stderr_is_terminal: stdio.stderr_is_terminal || settings.stderr_console,
            };
            dispatch(
                &invocation,
                settings,
                &mut streams,
                trace.as_ref(),
                stdout_fd,
            )
        }
        Err(error) => Err(error),
    };
    let pause = if parser.settings.pause {
        wait_enter(stdio.stdin, stdio.stderr)
    } else {
        Ok(())
    };
    let finish = trace
        .map_or(Ok(()), TraceSink::finish)
        .map_err(CliError::from);
    match result
        .and(pause)
        .and(finish)
        .and_then(|()| Ok(stdio.stdout.flush()?))
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            // A failed diagnostic cannot turn an already-failed command into success.
            let _ = report_error(
                stdio.stderr,
                &error,
                parser.display.level,
                &parser.program_name,
            );
            ExitCode::FAILURE
        }
    }
}

fn report_error(
    stderr: &mut dyn Write,
    error: &CliError,
    level: i32,
    program_name: &OsStr,
) -> io::Result<()> {
    if level >= 1 && !matches!(error, CliError::BatchFailed(_)) {
        writeln!(stderr, "{error}")?;
    }
    if level >= 2
        && matches!(error, CliError::Usage(msg) if msg.starts_with("Incorrect parameter:"))
    {
        usage(stderr, program_name)?;
    }
    Ok(())
}

fn wait_enter(stdin: &mut dyn Read, stderr: &mut dyn Write) -> CliResult<()> {
    writeln!(stderr, "Press enter to continue... ")?;
    stderr.flush()?;
    let mut byte = [0];
    loop {
        match stdin.read(&mut byte) {
            Ok(_) => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

fn dispatch(
    invocation: &Invocation,
    settings: &RunSettings,
    stdio: &mut Stdio<'_>,
    trace: Option<&TraceSink>,
    stdout_fd: Option<BorrowedFd<'_>>,
) -> CliResult<()> {
    let mut display = invocation.display;
    match &invocation.command {
        Command::Help { advanced: true } => {
            usage_advanced(stdio.stdout, &invocation.program_name)?;
        }
        Command::Help { advanced: false } => usage(stdio.stdout, &invocation.program_name)?,
        Command::Version => print_version(stdio.stdout, display.level)?,
        Command::List(paths) => files::list_files(paths, display, stdio)?,
        Command::Benchmark(command) => {
            if settings.realtime {
                if let Err(error) = util::set_realtime_priority() {
                    if display.level >= 2 {
                        writeln!(
                            stdio.stderr,
                            "Warning : could not set real-time priority: {error}"
                        )?;
                    }
                }
            }
            if display.level >= 3 {
                print_benchmark_parameters(stdio.stderr, command)?;
            }
            bench::benchmark(command, display, stdio, trace)?;
        }
        Command::Train {
            job,
            compression_level,
            dictionary_id,
        } => {
            train(
                job,
                *compression_level,
                *dictionary_id,
                display,
                stdio.stderr,
            )?;
        }
        Command::Process(command) => {
            if command.inputs.is_empty() {
                return Ok(()); // A recursive expansion with no files never consumes stdin.
            }
            if command.inputs.contains(&Input::Stdin) {
                if !settings.force_stdin
                    && util::is_console(ConsoleStream::Stdin(stdio.stdin_is_terminal))
                {
                    return Err(CliError::Policy("stdin is a console, aborting".into()));
                }
                // Output directories apply only to named inputs; stdin still goes to stdout.
                if matches!(
                    command.mode,
                    FileMode::Compress {
                        destination: Destination::Auto
                            | Destination::Stdout
                            | Destination::FlatDirectory(_)
                            | Destination::MirroredDirectory(_),
                        ..
                    }
                ) && !settings.force_stdout
                    && util::is_console(ConsoleStream::Stdout(stdio.stdout_is_terminal))
                {
                    return Err(CliError::Policy("stdout is a console, aborting".into()));
                }
            }
            if display.progress == ParameterSwitch::Auto
                && !util::is_console(ConsoleStream::Stderr(stdio.stderr_is_terminal))
            {
                display.progress = ParameterSwitch::Disable;
            }
            if let FileMode::Compress { options, .. } = &command.mode {
                if settings.show_default_params || display.level >= 4 {
                    print_compression_parameters(
                        stdio.stderr,
                        command,
                        options,
                        settings.show_default_params,
                        display,
                    )?;
                }
            }
            util::UTIL_DISPLAY_LEVEL.store(display.level, Ordering::Relaxed);
            files::process_files_with_patch_memory_limit(
                command,
                display,
                stdio,
                trace,
                settings.patch_memory_limit,
                stdout_fd,
            )?;
        }
    }
    Ok(())
}

fn print_benchmark_parameters(stderr: &mut dyn Write, command: &BenchCommand) -> io::Result<()> {
    let level = command.options.encoder.level;
    write!(stderr, "Benchmarking ")?;
    if let BenchInput::Files { paths, .. } = &command.input {
        if paths.len() > 1 {
            write!(stderr, "{} files ", paths.len())?;
        }
    }
    if let Some(last) = command.last_level {
        write!(stderr, "from level {level} to {last} ")?;
    } else {
        write!(stderr, "at level {level} ")?;
    }
    writeln!(
        stderr,
        "using {} threads ",
        command.options.encoder.workers.workers
    )
}

fn train(
    job: &TrainingJob,
    compression_level: i32,
    dictionary_id: Option<NonZeroU32>,
    display: DisplayOptions,
    stderr: &mut (dyn Write + Send),
) -> CliResult<()> {
    let level = match display.level {
        i32::MIN..=0 => None,
        1 => Some(NotificationLevel::Error),
        2 => Some(NotificationLevel::Progress),
        3 => Some(NotificationLevel::Detail),
        _ => Some(NotificationLevel::Debug),
    };
    let output = Mutex::new((stderr, Ok(())));
    let notify = |message_level, message: &str| {
        if level.is_some_and(|level| level >= message_level) {
            let mut output = output
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if output.1.is_ok() {
                output.1 = output.0.write_all(message.as_bytes());
            }
        }
    };
    let options = DictionaryOptions {
        compression_level,
        dictionary_id,
        notify: level.map(|_| &notify as zstd_train::NotificationSink<'_>),
    };
    let result = if let Some(level) = level {
        training::train_from_files_with_notification_level(job, options, level)
    } else {
        training::train_from_files(job, options)
    };
    let (_, diagnostics) = output
        .into_inner()
        .map_err(|_| io::Error::other("training diagnostics lock poisoned"))?;
    result.and(diagnostics.map_err(CliError::from))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(args: &[&str]) -> CliResult<Invocation> {
        parse(
            args.iter().map(OsString::from),
            None,
            Some(OsStr::new("1")),
            &mut Vec::new(),
        )
    }

    #[test]
    fn explicit_grouped_flags_override_environment_and_keep_paths_as_bytes() -> CliResult<()> {
        let dictionary = OsStr::from_bytes(b"dict-\xff");
        let mut stderr = Vec::new();
        let invocation = parse(
            [
                OsStr::new("/usr/bin/zstd"),
                OsStr::new("-9qfT2c"),
                OsStr::new("--no-check"),
                OsStr::new("--check"),
                OsStr::new("-D"),
                dictionary,
                OsStr::new("--rm"),
                OsStr::new("--"),
                OsStr::new("-x"),
            ]
            .into_iter()
            .map(OsStr::to_owned),
            Some(OsStr::new("+3")),
            Some(OsStr::new("5")),
            &mut stderr,
        )?;
        assert_eq!(invocation.display.level, 1);
        assert!(stderr.is_empty());
        let Command::Process(command) = invocation.command else {
            panic!("expected file processing");
        };
        assert!(command.force);
        assert!(!command.remove_source);
        assert_eq!(
            command.dictionary,
            Some(DictionaryFile::Dictionary(dictionary.into()))
        );
        assert_eq!(command.inputs, [Input::File("-x".into())]);
        let FileMode::Compress {
            options,
            destination,
            ..
        } = command.mode
        else {
            panic!("--check should still compress");
        };
        assert_eq!(options.level, 9);
        assert_eq!(options.workers.workers, 2);
        assert!(options.frame.write_checksum);
        assert_eq!(destination, Destination::Stdout);
        Ok(())
    }

    #[test]
    fn benchmark_applies_tuning_without_inheriting_file_frame_options() -> CliResult<()> {
        let invocation = parse_args(&[
            "zstd",
            "-b9T2B4KiB",
            "--check",
            "--no-content-size",
            "--no-dictID",
            "--rsyncable",
            "--size-hint=64KiB",
            "--zstd=wlog=22,ovlog=5,lhlog=20",
            "--long",
            "--row-match-finder",
            "--no-compress-literals",
            "--target-compressed-block-size=4KiB",
        ])?;
        let Command::Benchmark(command) = invocation.command else {
            panic!("expected benchmark");
        };
        let encoder = command.options.encoder;
        assert_eq!(encoder.frame, EncoderOptions::default().frame);
        assert_eq!(encoder.source_size_hint, None);
        assert_eq!(
            encoder.workers,
            WorkerOptions {
                workers: 2,
                ..WorkerOptions::default()
            }
        );
        assert_eq!(encoder.level, 9);
        assert_eq!(encoder.search.window_log, Some(22));
        assert_eq!(encoder.long_distance.mode, ParameterSwitch::Enable);
        assert_eq!(encoder.long_distance.hash_log, Some(20));
        assert_eq!(encoder.row_match_finder, ParameterSwitch::Enable);
        assert_eq!(encoder.literal_compression, ParameterSwitch::Disable);
        assert_eq!(encoder.target_compressed_block_size, Some(4096));
        assert_eq!(command.options.block_size, NonZeroUsize::new(4096));
        Ok(())
    }

    #[test]
    fn compression_tuning_can_reset_logs_without_discarding_explicit_zero() -> CliResult<()> {
        for (tuning, expected) in [
            ("--zstd=ovlog=0,lblog=0,lhrlog=0", Some(0)),
            ("--zstd=ovlog=9999,lblog=9999,lhrlog=9999", None),
        ] {
            let invocation = parse_args(&[
                "zstd",
                "--zstd=overlapLog=2,ldmBucketSizeLog=3,ldmHashRateLog=4",
                tuning,
            ])?;
            let Command::Process(FileCommand {
                mode: FileMode::Compress { options, .. },
                ..
            }) = invocation.command
            else {
                panic!("expected compression");
            };
            assert_eq!(options.workers.overlap_log, expected);
            assert_eq!(options.long_distance.bucket_size_log, expected);
            assert_eq!(options.long_distance.hash_rate_log, expected);
        }
        Ok(())
    }

    #[test]
    fn aliases_and_test_mode_preserve_distinct_stream_policies() -> CliResult<()> {
        let alias = parse_args(&["/bin/zstdcat.exe", "--no-check"])?;
        assert_eq!(alias.program_name, "zstdcat.exe");
        let Command::Process(command) = alias.command else {
            panic!("expected zstdcat file processing");
        };
        assert_eq!(command.inputs, [Input::Stdin]);
        assert_eq!(command.pass_through, ParameterSwitch::Enable);
        let FileMode::Decompress {
            options,
            destination,
            ..
        } = command.mode
        else {
            panic!("expected zstdcat to decode");
        };
        assert!(!options.verify_checksum);
        assert_eq!(destination, Destination::Stdout);
        let test = parse_args(&["zstd", "--rm", "-ct", "archive.zst"])?;
        assert_eq!(test.display.level, 2);
        let Command::Process(command) = test.command else {
            panic!("expected test processing");
        };
        assert!(!command.remove_source);
        assert!(matches!(command.mode, FileMode::Test(options) if options.verify_checksum));
        Ok(())
    }

    #[test]
    fn parses_training_tuning_and_rejects_malformed_or_conflicting_fields() -> CliResult<()> {
        let invocation = parse_args(&[
            "zstd",
            "--train-fastcover=k=48,d=8,split=75,shrink,f=19,accel=2",
            "--dictID=7",
            "-B1KiB",
            "--maxdict",
            "64K",
            "sample",
        ])?;
        let Command::Train {
            job, dictionary_id, ..
        } = invocation.command
        else {
            panic!("expected training");
        };
        let Trainer::FastCover { search, tuning } = job.trainer else {
            panic!("expected fastCover");
        };
        assert_eq!(search.k.map(NonZeroU32::get), Some(48));
        assert_eq!(search.d.map(NonZeroU32::get), Some(8));
        assert_eq!(search.split_point, Some(0.75));
        assert_eq!(search.shrink_max_regression, Some(1));
        assert_eq!(tuning.frequency_log, 19);
        assert_eq!(tuning.acceleration, 2);
        assert_eq!(job.max_dictionary_size, 65_536);
        assert_eq!(job.chunk_size.map(NonZeroUsize::get), Some(1_024));
        assert_eq!(dictionary_id.map(NonZeroU32::get), Some(7));
        for args in [
            &["zstd", "--threads=4096MiB"][..],
            &["zstd", "--block-size=10Z"][..],
            &["zstd", "--adapt=min=3,max=2"][..],
            &["zstd", "-D", "--check"][..],
            &["zstd", "--patch-from=prefix", "-D=dict"][..],
        ] {
            assert!(
                matches!(parse_args(args), Err(CliError::Usage(_))),
                "{args:?}"
            );
        }
        Ok(())
    }

    fn run_captured(args: &[&str], stdin_is_terminal: bool) -> (ExitCode, Vec<u8>, Vec<u8>) {
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let mut stdio = Stdio {
            stdin: &mut io::empty(),
            stdout: &mut stdout,
            stderr: &mut stderr,
            stdin_is_terminal,
            stdout_is_terminal: false,
            stderr_is_terminal: false,
        };
        let status = run_with_defaults(
            args.iter().map(OsString::from),
            None,
            Some(OsStr::new("1")),
            &mut stdio,
            None,
        );
        (status, stdout, stderr)
    }

    #[test]
    fn rejects_terminal_stdout_for_mixed_compression_with_output_directories() {
        for option in ["--output-dir-flat", "--output-dir-mirror"] {
            let (status, stdout, stderr) = run_captured(
                &[
                    "zstd",
                    "--fake-stdout-is-console",
                    option,
                    "out",
                    "-",
                    "terminal-guard-input.txt",
                ],
                false,
            );
            assert_eq!(status, ExitCode::FAILURE, "{option}");
            assert_eq!(stderr, b"stdout is a console, aborting\n", "{option}");
            assert!(stdout.is_empty(), "{option}");
        }
    }

    #[test]
    fn dispatches_early_output_without_turning_quiet_errors_into_success() {
        let (status, stdout, stderr) = run_captured(&["zstd", "-qV", "--bad"], true);
        assert_eq!(status, ExitCode::SUCCESS);
        assert_eq!(stdout, format!("{VERSION_STRING}\n").into_bytes());
        assert!(stderr.is_empty());
        let (status, stdout, stderr) = run_captured(&["zstd", "-qq", "--bad"], false);
        assert_eq!(status, ExitCode::FAILURE);
        assert!(stdout.is_empty() && stderr.is_empty());
        let (status, stdout, stderr) = run_captured(&["zstd", "-c"], true);
        assert_eq!(status, ExitCode::FAILURE);
        assert!(stdout.is_empty());
        assert_eq!(stderr, b"stdin is a console, aborting\n");
    }
}
