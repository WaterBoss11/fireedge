//! `foxedge-cli`: the Rust companion of `gecko/opsec_launcher.py` and `profiles/cli.py`.
//!
//! What it does today: validation, planning, the policy/env/timezone/arti guards, preflight (launcher-side checks only), sweep and profile CRUD.
//! What it does NOT do: start Firefox or Arti. Launching stays in the Python launcher; running this binary without a command prints the plan
//! for the flags you gave and exits 5. Nothing here uses a shell: when a child process is ever needed it is `Command::new(..).args([..])`.
use clap::{Parser, Subcommand};
use foxedge_core::{chromium, env, pin, plan, policy, profile, tz};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod launch;
mod store;
mod wipe_all;

#[derive(Parser)]
#[command(
    name = "foxedge-cli",
    version,
    about = "FoxEdge Boss command line (guards, plans, preflight, sweep, profiles). Does not launch a browser."
)]
struct Cli {
    /// Named profile (reads <data-dir>/profiles/ID/profile.json) to plan for.
    #[arg(long)]
    profile: Option<String>,
    /// Use this profile folder instead of a temp profile.
    #[arg(long)]
    profile_dir: Option<String>,
    /// Keep the --profile-dir folder on exit (never with Tor/Arti).
    #[arg(long)]
    persist: bool,
    #[arg(long)]
    backend: Option<String>,
    #[arg(long, value_parser = ["arti", "proxy", "vpn"])]
    network: Option<String>,
    #[arg(long)]
    tz: Option<String>,
    #[arg(long)]
    with_ubo: bool,
    #[arg(long, conflicts_with = "with_ubo")]
    without_ubo: bool,
    /// Launcher-side leak checks without starting a browser. Exit 0 pass, 2 usage, 3 failed.
    #[arg(long, alias = "verify")]
    preflight: bool,
    /// Write the preflight failure reason to FILE (mode 0600). Default: stderr only, no file is created.
    #[arg(long)]
    preflight_log: Option<PathBuf>,
    /// Remove stale FoxEdge temp profiles from a crashed run.
    #[arg(long)]
    sweep: bool,
    #[arg(long, hide = true)]
    sweep_dir: Option<PathBuf>,
    #[arg(long)]
    firefox: Option<PathBuf>,
    #[arg(long)]
    data_dir: Option<PathBuf>,
    #[arg(long)]
    no_anim: bool,
    #[arg(long)]
    json_events: bool,
    /// Treat the platform as Windows for timezone rules (tests only).
    #[arg(long, hide = true)]
    assume_windows: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Findings for a policies.json `policies` object. Exit 0 = accepted.
    ValidatePolicy {
        file: PathBuf,
        #[arg(long)]
        with_ubo: bool,
    },
    /// Read a JSON object of variables on stdin, print it without the variables a browser must not inherit.
    EnvSanitize,
    /// Resolve a --tz value.
    Tz {
        zone: String,
        #[arg(long)]
        windows: bool,
    },
    TomlString {
        value: String,
    },
    ArtiConfig {
        #[arg(long)]
        folder: String,
        #[arg(long)]
        port: u16,
        #[arg(long, default_value = "/")]
        sep: String,
    },
    ProfileValidate {
        file: PathBuf,
    },
    /// Launch plan for a profile file (nothing starts).
    Plan {
        #[arg(long)]
        profile_file: PathBuf,
        #[arg(long)]
        profile_dir: Option<String>,
        #[arg(long = "env", value_name = "NAME=VALUE")]
        env: Vec<String>,
    },
    /// Chrome/Edge enterprise policy (experimental, static, not validated in a running browser).
    ChromiumPolicy {
        #[arg(long)]
        profile_file: PathBuf,
        #[arg(long)]
        proxy: Option<String>,
        #[arg(long)]
        experimental_backends: bool,
    },
    /// SHA-256 and size of a file against distribution/pinned_extensions.json.
    VerifyXpi {
        file: PathBuf,
        #[arg(long)]
        pin: PathBuf,
        #[arg(long, default_value = pin::UBO_ID)]
        id: String,
    },
    /// Wipe one FoxEdge ephemeral profile folder (refuses anything not ours, links, and persistent profiles).
    Wipe {
        path: PathBuf,
    },
    /// Are all listeners on PORT held by PID (or its verified descendants)?
    ListenerOwner {
        #[arg(long)]
        pid: u32,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        created: Option<u64>,
    },
    /// Launch Firefox ESR natively (Tor/Arti, or a loopback socks5 proxy) inside a kill-on-close Job Object. See `launch` module docs for scope.
    Launch {
        #[arg(long)]
        arti: Option<PathBuf>,
        #[arg(long)]
        proxy_uri: Option<String>,
        /// How long to wait for Arti's SOCKS listener.
        #[arg(long, default_value_t = 180)]
        ready_timeout: u64,
        /// Extra arguments for Firefox (after --).
        #[arg(last = true)]
        firefox_args: Vec<String>,
    },
    /// Wipe All FoxEdge Data: stop sessions, delete persistent profiles, metadata and scratch. Exit 2 without --confirm-wipe, 70 on a partial wipe.
    WipeAll {
        #[arg(long)]
        confirm_wipe: bool,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long, hide = true)]
        temp_dir: Option<PathBuf>,
    },
    /// Burn Session: stop every running FoxEdge session (creation-time verified) and wipe their ephemeral profiles. Persistent profiles survive.
    Burn {
        #[arg(long, hide = true)]
        temp_dir: Option<PathBuf>,
    },
    /// Windows Group Policy check (read-only): warns when HKLM/HKCU Mozilla Firefox policy keys exist. Exit 0 clean, 1 warning.
    CheckGpo,
    /// Profile store CRUD (same layout as profiles/store.py).
    #[command(subcommand)]
    Profile(store::ProfileCmd),
}

fn fail(msg: impl AsRef<str>, code: u8) -> ExitCode {
    eprintln!("{}", msg.as_ref());
    ExitCode::from(code)
}

fn read_json(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: not valid JSON ({e})", path.display()))
}

fn print_json(v: &Value) {
    println!("{}", serde_json::to_string(v).unwrap_or_default());
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(cmd) = &cli.cmd {
        return run_cmd(cmd, &cli);
    }
    if cli.sweep {
        let base = cli.sweep_dir.clone().unwrap_or_else(std::env::temp_dir);
        let report =
            foxedge_sweep::sweep(&base, &foxedge_net::identity, std::time::SystemTime::now());
        for (path, why) in &report.skipped {
            eprintln!("skipped {} ({why})", path.display());
        }
        print_json(
            &json!({"removed": report.removed.iter().map(|p| p.display().to_string()).collect::<Vec<_>>()}),
        );
        return ExitCode::SUCCESS;
    }
    if cli.preflight {
        return preflight(&cli);
    }
    if let Some(id) = &cli.profile {
        let store = store::Store::new(cli.data_dir.clone());
        return match store
            .get(id)
            .and_then(|p| plan::plan(&p, &std::env::vars().collect(), cli.profile_dir.as_deref()))
        {
            Ok(p) => {
                print_json(&json!({"argv": p.argv, "env": p.env_names, "notes": p.notes}));
                eprintln!(
                    "foxedge-cli does not launch a browser yet: run gecko/opsec_launcher.py with these arguments."
                );
                ExitCode::from(5)
            }
            Err(e) => fail(e, 1),
        };
    }
    fail(
        "nothing to do: give --sweep, --preflight, --profile ID or a subcommand (see --help)",
        2,
    )
}

fn preflight(cli: &Cli) -> ExitCode {
    let Some(network) = cli.network.as_deref() else {
        return fail(
            "--preflight/--verify needs an explicit --network arti|proxy|vpn: it checks the stack you name and will not guess one.",
            2,
        );
    };
    let firefox = cli.firefox.clone().filter(|p| p.is_file());
    let Some(firefox) = firefox else {
        return fail(
            "Firefox binary not found or not executable; pass --firefox PATH.",
            2,
        );
    };
    let mut reasons: Vec<String> = Vec::new();
    match (network, cli.tz.as_deref()) {
        ("proxy", Some(zone)) => {
            if let Err(e) = tz::resolve(zone, cli.assume_windows || cfg!(windows), None) {
                reasons.push(e);
            }
        }
        (_, Some(_)) => reasons.push("--tz is only allowed with --network proxy".into()),
        _ => {}
    }
    if cli.persist && (network == "arti" || cli.profile_dir.is_none()) {
        reasons.push(if network == "arti" {
            "Tor/Arti sessions are always ephemeral: --persist is refused".into()
        } else {
            "--persist needs --profile-dir".to_string()
        });
    }
    if let Some(dir) = firefox.parent() {
        let file = dir.join("distribution").join("policies.json");
        if file.is_file() {
            match read_json(&file) {
                Ok(doc) => reasons.extend(policy::findings(
                    &file.display().to_string(),
                    doc.get("policies").unwrap_or(&Value::Null),
                    cli.with_ubo,
                )),
                Err(e) => reasons.push(e),
            }
        }
    }
    if reasons.is_empty() {
        eprintln!(
            "Preflight passed (launcher-side checks only; no browser was started and nothing left the machine)."
        );
        return ExitCode::SUCCESS;
    }
    eprintln!("Preflight FAILED, browsing was not started:");
    for r in &reasons {
        eprintln!("  - {r}");
    }
    if let Some(path) = &cli.preflight_log {
        let body =
            std::iter::once("FoxEdge preflight FAILED: browsing was not started.".to_string())
                .chain(reasons.iter().map(|r| format!("- {r}")))
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
        match store::write_private(path, body.as_bytes(), false) {
            Ok(()) => eprintln!("(also written to {})", path.display()),
            Err(e) => eprintln!("WARNING: could not write {}: {e}", path.display()),
        }
    }
    ExitCode::from(3)
}

fn run_cmd(cmd: &Cmd, cli: &Cli) -> ExitCode {
    match cmd {
        Cmd::ValidatePolicy { file, with_ubo } => match read_json(file) {
            Ok(doc) => {
                let found = policy::findings("policy", &doc, *with_ubo);
                print_json(&json!({"findings": found}));
                if found.is_empty() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(e) => fail(e, 2),
        },
        Cmd::EnvSanitize => {
            let mut text = String::new();
            if std::io::stdin().read_to_string(&mut text).is_err() {
                return fail("could not read stdin", 2);
            }
            let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
                return fail("stdin must be a JSON object of strings", 2);
            };
            let vars = map
                .into_iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k, s.to_string())));
            print_json(&json!(env::sanitize(vars)));
            ExitCode::SUCCESS
        }
        Cmd::Tz { zone, windows } => {
            match tz::resolve(zone, *windows || cli.assume_windows, None) {
                Ok(v) => {
                    println!("{v}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e, 1),
            }
        }
        Cmd::TomlString { value } => match foxedge_net::arti::toml_string(value) {
            Ok(v) => {
                println!("{v}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e, 1),
        },
        Cmd::ArtiConfig { folder, port, sep } => {
            match foxedge_net::arti::config(folder, *port, sep.chars().next().unwrap_or('/')) {
                Ok(v) => {
                    print!("{v}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e, 1),
            }
        }
        Cmd::Launch {
            arti,
            proxy_uri,
            ready_timeout,
            firefox_args,
        } => {
            let Some(firefox) = cli.firefox.clone() else {
                return fail("launch needs --firefox PATH", 2);
            };
            ExitCode::from(launch::run(&launch::Opts {
                network: cli.network.clone().unwrap_or_else(|| "arti".into()),
                firefox,
                arti: arti.clone(),
                proxy_uri: proxy_uri.clone(),
                tz: cli.tz.clone(),
                with_ubo: cli.with_ubo,
                profile_dir: cli.profile_dir.clone().map(PathBuf::from),
                persist: cli.persist,
                json_events: cli.json_events,
                ready_timeout: std::time::Duration::from_secs(*ready_timeout),
                extra_args: firefox_args.clone(),
            }))
        }
        Cmd::WipeAll {
            confirm_wipe,
            data_dir,
            temp_dir,
        } => {
            let data = data_dir
                .clone()
                .unwrap_or_else(|| store::Store::new(cli.data_dir.clone()).root());
            let base = temp_dir.clone().unwrap_or_else(std::env::temp_dir);
            match wipe_all::wipe_all(&data, &base, *confirm_wipe) {
                Err(e) => fail(format!("Refused: {e}"), wipe_all::EXIT_REFUSED),
                Ok(report) => {
                    print_json(&report);
                    if report["ok"] == json!(true) {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(wipe_all::EXIT_PARTIAL)
                    }
                }
            }
        }
        Cmd::Burn { temp_dir } => {
            let base = temp_dir.clone().unwrap_or_else(std::env::temp_dir);
            let stopped = wipe_all::burn(&base);
            let report =
                foxedge_sweep::sweep(&base, &foxedge_net::identity, std::time::SystemTime::now());
            print_json(
                &json!({"processes_stopped": stopped, "removed": report.removed.iter().map(|p| p.display().to_string()).collect::<Vec<_>>()}),
            );
            ExitCode::SUCCESS
        }
        Cmd::CheckGpo => {
            let found = foxedge_net::gpo::check();
            for w in &found {
                eprintln!("WARNING: {w}");
            }
            print_json(&json!({"warnings": found}));
            ExitCode::from(u8::from(!found.is_empty()))
        }
        Cmd::ProfileValidate { file } => {
            match read_json(file).and_then(|d| profile::validate(&d)) {
                Ok(_) => ExitCode::SUCCESS,
                Err(e) => fail(e, 1),
            }
        }
        Cmd::Plan {
            profile_file,
            profile_dir,
            env,
        } => {
            let environ: BTreeMap<String, String> = env
                .iter()
                .filter_map(|kv| kv.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            match read_json(profile_file)
                .and_then(|d| profile::validate(&d))
                .and_then(|p| plan::plan(&p, &environ, profile_dir.as_deref()))
            {
                Ok(p) => {
                    print_json(&json!({"argv": p.argv, "env": p.env_names, "notes": p.notes}));
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e, 1),
            }
        }
        Cmd::ChromiumPolicy {
            profile_file,
            proxy,
            experimental_backends,
        } => {
            match read_json(profile_file)
                .and_then(|d| profile::validate(&d))
                .and_then(|p| chromium::generate(&p, proxy.as_deref(), *experimental_backends))
            {
                Ok(out) => {
                    for w in &out.warnings {
                        eprintln!("WARNING: {w}");
                    }
                    print!("{}", chromium::render(&out));
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e, 1),
            }
        }
        Cmd::VerifyXpi {
            file,
            pin: pin_file,
            id,
        } => {
            let result = read_json(pin_file)
                .and_then(|d| pin::load_pin(&d, id))
                .and_then(|p| {
                    let data =
                        std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
                    pin::verify_bytes(&data, &p)
                });
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => fail(e, 1),
            }
        }
        Cmd::Wipe { path } => {
            if foxedge_sweep::wipe(path) {
                ExitCode::SUCCESS
            } else {
                fail(format!("refused or failed: {}", path.display()), 1)
            }
        }
        Cmd::ListenerOwner { pid, port, created } => {
            let created = created.or(match foxedge_net::identity(*pid) {
                foxedge_net::Identity::Known(c) => Some(c),
                _ => None,
            });
            let Some(created) = created else {
                println!("not-owned");
                return ExitCode::from(1);
            };
            match foxedge_net::listener_owned_by(foxedge_net::ProcId { pid: *pid, created }, *port)
            {
                foxedge_net::Ownership::Owned => {
                    println!("owned");
                    ExitCode::SUCCESS
                }
                foxedge_net::Ownership::NotOwned => {
                    println!("not-owned");
                    ExitCode::from(1)
                }
                foxedge_net::Ownership::Unknown => {
                    println!("unknown");
                    ExitCode::from(4)
                }
            }
        }
        Cmd::Profile(sub) => store::run(sub, cli.data_dir.clone()),
    }
}
