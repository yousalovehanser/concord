//! `concord run`: the core on its own, driven through the same calls an embedding app makes
//! over the control connection (`config.validate`, `core.init`, `config.apply`, `engine.start`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use concord_api::{Control, ControlService, Delivery, EventStream};
use concord_proto::ApiError;
use concord_proto::types::{CoreInitParams, Empty, LogEntry, LogLevel, LogWatchParams};
use futures_util::StreamExt;
use tokio_util::sync::CancellationToken;

pub const USAGE: &str = "\
Usage: concord run [-c <file>] [-d <directory>] [options]

  -c, -f, --config <file>             The Clash profile to run [default: <directory>/config.yaml]
  -d, --directory <directory>         Home of the working config, geo data and provider caches
                                      [default: ~/.config/concord]
      --memory-watchdog               Enable the process memory watchdog (Available mode)
      --memory-limit <bytes|auto>     Enable the watchdog with a process memory limit in bytes,
                                      or `auto` to derive it from total RAM (128M:24MiB,
                                      256M:36MiB, 512M:56MiB, 1G:96MiB, linear between)
      --memory-safety-margin <bytes>  Safety margin in bytes for the memory watchdog
      --memory-report-only            Log memory pressure without closing connections
  -h, --help                          Print this help

The profile is copied to <directory>/config.yaml, which the core owns. SIGHUP re-reads it.
";

const CONFIG_FILE: &str = "config.yaml";

#[derive(Debug, PartialEq)]
pub enum Command {
    Run(Options),
    Help,
}

#[derive(Debug, PartialEq)]
pub struct Options {
    pub config: Option<PathBuf>,
    pub home: PathBuf,
    pub memory_watchdog: Option<bool>,
    pub memory_limit: Option<u64>,
    pub memory_limit_auto: bool,
    pub memory_safety_margin: Option<u64>,
    pub memory_report_only: Option<bool>,
}

pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut config = None;
    let mut home = None;
    let mut memory_watchdog = None;
    let mut memory_limit = None;
    let mut memory_limit_auto = false;
    let mut memory_safety_margin = None;
    let mut memory_report_only = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-c" | "-f" | "--config" => {
                let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                config = Some(PathBuf::from(value));
            }
            "-d" | "--directory" => {
                let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                home = Some(PathBuf::from(value));
            }
            "--memory-watchdog" => memory_watchdog = Some(true),
            "--memory-report-only" => memory_report_only = Some(true),
            "--memory-limit" => {
                let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                if value == "auto" {
                    memory_limit = None;
                    memory_limit_auto = true;
                } else {
                    memory_limit = Some(
                        value
                            .parse::<u64>()
                            .map_err(|_| format!("{arg}: invalid byte count {value}"))?,
                    );
                    memory_limit_auto = false;
                }
            }
            "--memory-safety-margin" => {
                let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
                memory_safety_margin = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| format!("{arg}: invalid byte count {value}"))?,
                );
            }
            _ => return Err(format!("unexpected argument {arg}")),
        }
    }
    let home = match home {
        Some(home) => home,
        None => default_home().ok_or("no home directory is known; pass -d")?,
    };
    Ok(Command::Run(Options {
        config,
        home,
        memory_watchdog,
        memory_limit,
        memory_limit_auto,
        memory_safety_margin,
        memory_report_only,
    }))
}

fn default_home() -> Option<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })?;
    Some(PathBuf::from(home).join(".config").join("concord"))
}

pub async fn run(control: Arc<Control>, options: Options) -> ExitCode {
    let controller_stop = CancellationToken::new();
    let controller = tokio::spawn(concord_controller::serve(
        Arc::clone(&control),
        controller_stop.clone(),
    ));
    let code = match start(&control, &options).await {
        Ok(home) => {
            serve(&control, &options, &home).await;
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("[ERROR] {message}");
            ExitCode::FAILURE
        }
    };
    controller_stop.cancel();
    let _ = controller.await;
    super::shut_down(&control).await;
    code
}

async fn start(control: &Arc<Control>, options: &Options) -> Result<PathBuf, String> {
    let home = std::path::absolute(&options.home)
        .map_err(|err| format!("{}: {err}", options.home.display()))?;
    std::fs::create_dir_all(&home).map_err(|err| format!("{}: {err}", home.display()))?;
    let logs = watch_logs(control).await.map_err(|err| err.to_string())?;
    tokio::spawn(print_logs(Arc::clone(control), logs));
    control
        .core_init(CoreInitParams {
            home: home.to_string_lossy().into_owned(),
            sdk_int: None,
        })
        .await
        .map_err(|err| err.to_string())?;
    let memory_limit = match (options.memory_limit, options.memory_limit_auto) {
        (Some(limit), _) => Some(limit),
        (None, true) => match concord_platform::total_memory() {
            Some(total) => {
                let limit = concord_platform::adaptive_memory_budget(total);
                eprintln!(
                    "[INFO] memory-limit auto: total {} MiB -> limit {} MiB",
                    total / (1024 * 1024),
                    limit / (1024 * 1024)
                );
                Some(limit)
            }
            None => {
                eprintln!(
                    "[WARNING] memory-limit auto: total RAM is unknown on this host, \
                     falling back to Available mode"
                );
                None
            }
        },
        (None, false) => None,
    };
    control.set_cli_watchdog_options(concord_proto::types::Options {
        memory_watchdog: options.memory_watchdog,
        memory_limit,
        memory_safety_margin: options.memory_safety_margin,
        memory_report_only: options.memory_report_only,
        ..Default::default()
    });
    load(control, options, &home).await?;
    control
        .engine_start(Empty {})
        .await
        .map_err(|err| err.to_string())?;
    Ok(home)
}

/// Applies the profile `-f` names, which the working copy takes once it is installed, or the
/// working copy itself, which is read once and not written back. A bad edit followed by SIGHUP
/// leaves the running config and the working copy alone.
async fn load(control: &Control, options: &Options, home: &Path) -> Result<(), String> {
    let source = match options.config.as_deref() {
        Some(config) => {
            let source = std::path::absolute(config)
                .map_err(|err| format!("{}: {err}", config.display()))?;
            control.set_profile_source(source.clone());
            source
        }
        None => home.join(CONFIG_FILE),
    };
    let applied = control
        .reload_profile_as(concord_api::Origin::Host, concord_api::Reload::Started)
        .await
        .map_err(|err| format!("{}: {err}", source.display()))?;
    for warning in applied.warnings {
        eprintln!("[WARNING] {}: {}", warning.path, warning.message);
    }
    control.adopt_profile_controller().await;
    Ok(())
}

async fn serve(control: &Control, options: &Options, home: &Path) {
    let terminated = super::termination();
    tokio::pin!(terminated);
    let mut hangup = Hangup::new();
    loop {
        tokio::select! {
            () = &mut terminated => return,
            () = hangup.recv() => {
                match load(control, options, home).await {
                    Ok(()) => eprintln!("[INFO] reloaded the config"),
                    Err(message) => eprintln!("[ERROR] reload: {message}"),
                }
            }
        }
    }
}

/// Leaves the level to the log gate, which `config.apply` sets from the profile's `log-level`.
async fn watch_logs(control: &Control) -> Result<EventStream<LogEntry>, ApiError> {
    let subscription = control
        .log_watch(LogWatchParams {
            level: Some(LogLevel::Debug),
            ..Default::default()
        })
        .await?;
    Ok(subscription.events)
}

async fn print_logs(control: Arc<Control>, mut events: EventStream<LogEntry>) {
    while let Some(delivery) = events.next().await {
        match delivery {
            Delivery::Event { data, .. } => eprintln!("[{}] {}", label(data.level), data.text),
            Delivery::Resync => match watch_logs(&control).await {
                Ok(fresh) => events = fresh,
                Err(_) => return,
            },
        }
    }
}

fn label(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO",
        LogLevel::Warning => "WARNING",
        LogLevel::Error | LogLevel::Silent => "ERROR",
    }
}

#[cfg(unix)]
struct Hangup(Option<tokio::signal::unix::Signal>);

#[cfg(unix)]
impl Hangup {
    fn new() -> Self {
        use tokio::signal::unix::{SignalKind, signal};
        Hangup(signal(SignalKind::hangup()).ok())
    }

    async fn recv(&mut self) {
        if let Some(signal) = &mut self.0
            && signal.recv().await.is_some()
        {
            return;
        }
        std::future::pending().await
    }
}

#[cfg(windows)]
struct Hangup;

#[cfg(windows)]
impl Hangup {
    fn new() -> Self {
        Hangup
    }

    async fn recv(&mut self) {
        std::future::pending().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(|arg| (*arg).to_owned()))
    }

    #[test]
    fn memory_limit_auto_is_a_keyword_and_a_byte_count_is_not() {
        let auto = parse_args(&["-d", "home", "--memory-limit", "auto"]).unwrap();
        let Command::Run(options) = auto else {
            panic!("expected a run command");
        };
        assert!(options.memory_limit_auto);
        assert_eq!(options.memory_limit, None);

        // A later numeric value wins over an earlier `auto`, and vice versa.
        let Command::Run(options) =
            parse_args(&["-d", "home", "--memory-limit", "auto", "--memory-limit", "1048576"])
                .unwrap()
        else {
            panic!("expected a run command");
        };
        assert!(!options.memory_limit_auto);
        assert_eq!(options.memory_limit, Some(1_048_576));
        let Command::Run(options) =
            parse_args(&["-d", "home", "--memory-limit", "1048576", "--memory-limit", "auto"])
                .unwrap()
        else {
            panic!("expected a run command");
        };
        assert!(options.memory_limit_auto);
        assert_eq!(options.memory_limit, None);
    }

    #[test]
    fn config_and_directory_are_read_in_either_spelling() {
        let expected = Command::Run(Options {
            config: Some(PathBuf::from("a.yaml")),
            home: PathBuf::from("home"),
            memory_watchdog: None,
            memory_limit: None,
            memory_limit_auto: false,
            memory_safety_margin: None,
            memory_report_only: None,
        });
        assert_eq!(parse_args(&["-c", "a.yaml", "-d", "home"]), Ok(expected));
        let expected = Command::Run(Options {
            config: Some(PathBuf::from("a.yaml")),
            home: PathBuf::from("home"),
            memory_watchdog: Some(true),
            memory_limit: Some(104_857_600),
            memory_limit_auto: false,
            memory_safety_margin: Some(5_242_880),
            memory_report_only: Some(true),
        });
        assert_eq!(
            parse_args(&[
                "--directory",
                "home",
                "--config",
                "a.yaml",
                "--memory-watchdog",
                "--memory-limit",
                "104857600",
                "--memory-safety-margin",
                "5242880",
                "--memory-report-only",
            ]),
            Ok(expected)
        );
        let Ok(Command::Run(options)) = parse_args(&["-d", "home", "-f", "a.yaml"]) else {
            panic!("-f is -c")
        };
        assert_eq!(options.config, Some(PathBuf::from("a.yaml")));
    }

    async fn standalone_control(home: &Path) -> Arc<Control> {
        let bus = concord_api::EventBus::new();
        let engine = concord_engine::Engine::new(concord_engine::EngineConfig {
            sink: bus.clone(),
            android: false,
            platform: Arc::new(concord_platform::NativePlatform::new()),
        });
        let control = Control::new(
            engine,
            bus,
            concord_api::ControlOptions {
                privileged: false,
                capabilities: Vec::new(),
                build: "test".to_owned(),
                profile_controller: true,
            },
        );
        control
            .core_init(CoreInitParams {
                home: home.to_string_lossy().into_owned(),
                sdk_int: None,
            })
            .await
            .unwrap();
        control
    }

    #[tokio::test]
    async fn a_profile_refused_on_load_changes_neither_the_working_file_nor_the_runtime() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("profile.yaml");
        let working = dir.path().join(CONFIG_FILE);
        let good = "mixed-port: 0\nlog-level: warning\n";
        let bad = "mixed-port: 0\nlog-level: debug\nproxy-providers:\n  \
                   p: {type: file, path: p.yaml, payload: [{name: n, type: direct}]}\n\
                   proxy-groups:\n  - {name: p, type: select, proxies: [DIRECT]}\n";
        std::fs::write(&config, good).unwrap();
        let control = standalone_control(dir.path()).await;
        let options = Options {
            config: Some(config.clone()),
            home: dir.path().to_path_buf(),
            memory_watchdog: None,
            memory_limit: None,
            memory_limit_auto: false,
            memory_safety_margin: None,
            memory_report_only: None,
        };
        load(&control, &options, dir.path()).await.unwrap();
        let level = control
            .engine()
            .general()
            .await
            .map(|general| general.log_level);
        assert!(level.is_some());

        let put = control
            .reload_profile_as(
                concord_api::Origin::Controller,
                concord_api::Reload::Text(bad.into()),
            )
            .await
            .unwrap_err();
        assert!(put.message.contains("duplicate provider name"), "{put:?}");
        assert_eq!(std::fs::read_to_string(&working).unwrap(), good);
        assert_eq!(
            control
                .engine()
                .general()
                .await
                .map(|general| general.log_level),
            level
        );

        std::fs::write(&config, bad).unwrap();
        let sighup = load(&control, &options, dir.path()).await.unwrap_err();
        assert!(sighup.contains("duplicate provider name"), "{sighup}");
        assert_eq!(std::fs::read_to_string(&working).unwrap(), good);
        assert_eq!(
            control
                .engine()
                .general()
                .await
                .map(|general| general.log_level),
            level
        );

        control.shutdown().await;
    }

    #[tokio::test]
    async fn cli_watchdog_options_survive_sighup_and_controller_reload() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("profile.yaml");
        std::fs::write(&config, "mixed-port: 0\n").unwrap();
        let control = standalone_control(dir.path()).await;
        let options = Options {
            config: Some(config.clone()),
            home: dir.path().to_path_buf(),
            memory_watchdog: Some(true),
            memory_limit: Some(256 << 20),
            memory_limit_auto: false,
            memory_safety_margin: Some(16 << 20),
            memory_report_only: Some(true),
        };
        control.set_cli_watchdog_options(concord_proto::types::Options {
            memory_watchdog: options.memory_watchdog,
            memory_limit: options.memory_limit,
            memory_safety_margin: options.memory_safety_margin,
            memory_report_only: options.memory_report_only,
            ..Default::default()
        });
        load(&control, &options, dir.path()).await.unwrap();
        control.engine_start(Empty {}).await.unwrap();

        let cli_want = concord_engine::WatchdogConfig {
            enabled: true,
            memory_limit: 256 << 20,
            safety_margin: 16 << 20,
            report_only: true,
        };
        assert_eq!(control.engine().watchdog_config(), Some(cli_want));

        // Host patch overrides startup CLI (`host > CLI > YAML`).
        control
            .config_patch(concord_proto::types::ConfigPatchParams {
                options: Some(concord_proto::types::Options {
                    memory_limit: Some(128 << 20),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        let host_want = concord_engine::WatchdogConfig {
            memory_limit: 128 << 20,
            ..cli_want
        };
        assert_eq!(control.engine().watchdog_config(), Some(host_want));

        // Controller reload preserves both host patch and startup CLI.
        control
            .reload_profile_as(
                concord_api::Origin::Controller,
                concord_api::Reload::Text(
                    "mixed-port: 0\nlog-level: info\nmemory-limit: 536870912\n".into(),
                ),
            )
            .await
            .unwrap();
        assert_eq!(control.engine().watchdog_config(), Some(host_want));

        // SIGHUP reloads YAML while preserving both host patch and startup CLI.
        std::fs::write(
            &config,
            "mixed-port: 0\nlog-level: warning\nmemory-limit: 536870912\n",
        )
        .unwrap();
        load(&control, &options, dir.path()).await.unwrap();
        assert_eq!(control.engine().watchdog_config(), Some(host_want));

        // Host patch `0` clears the host override and falls back to startup CLI (not YAML).
        control
            .config_patch(concord_proto::types::ConfigPatchParams {
                options: Some(concord_proto::types::Options {
                    memory_limit: Some(0),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(control.engine().watchdog_config(), Some(cli_want));

        control.shutdown().await;
    }

    #[test]
    fn help_wins_and_unknown_or_dangling_arguments_are_refused() {
        assert_eq!(parse_args(&["-c", "a.yaml", "-h"]), Ok(Command::Help));
        assert!(parse_args(&["-x"]).is_err());
        assert!(parse_args(&["-d", "home", "-c"]).is_err());
    }
}
