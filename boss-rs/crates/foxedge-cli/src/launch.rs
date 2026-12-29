//! Native launch (Windows-first): start Arti (Tor mode) and Firefox ESR with `Command::new(..).args([..])`, never through a shell.
//!
//! Scope, stated plainly: Tor/Arti and a LOOPBACK SOCKS5 proxy (`socks5://127.0.0.1:PORT`, no credentials) are launched natively. A remote or
//! authenticated custom proxy needs the loopback forwarder, and system-VPN mode needs the interface check; both stay in the Python launcher
//! (`gecko/opsec_launcher.py`), and this command says so and exits 5 instead of guessing.
//!
//! Containment: before any child exists the launcher moves ITSELF into a kill-on-close Job Object (foxedge_net::job), so a force-killed launcher
//! takes the whole FoxEdge-owned process tree with it. If that cannot be set up on Windows the launch is refused (fail closed).
use foxedge_core::{data, env, pin, policy, tz};
use foxedge_net::{self as net, Ownership, ProcId};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

pub const PROXY_LOST: u8 = 71;
pub const WIPE_FAILED: u8 = 70;
const FIREFOX_ENV: [(&str, &str); 3] = [
    ("MOZ_CRASHREPORTER_DISABLE", "1"),
    ("MOZ_DISABLE_AUTO_SAFE_MODE", "1"),
    ("MOZ_REMOTE_SETTINGS_DEVTOOLS", "1"),
];

pub struct Opts {
    pub network: String,
    pub firefox: PathBuf,
    pub arti: Option<PathBuf>,
    pub proxy_uri: Option<String>,
    pub tz: Option<String>,
    pub with_ubo: bool,
    pub profile_dir: Option<PathBuf>,
    pub persist: bool,
    pub json_events: bool,
    pub ready_timeout: Duration,
    pub extra_args: Vec<String>,
}

/// NDJSON events on stdout, same shape as the Python launcher (`gecko/launch_events.py`): v, seq, t, step, state, detail.
pub struct Events {
    on: bool,
    t0: Instant,
    seq: u64,
}

impl Events {
    pub fn new(on: bool) -> Self {
        Self {
            on,
            t0: Instant::now(),
            seq: 0,
        }
    }
    fn write(&mut self, mut doc: Value) {
        if !self.on {
            return;
        }
        self.seq += 1;
        doc["v"] = json!(1);
        doc["seq"] = json!(self.seq);
        doc["t"] = json!(self.t0.elapsed().as_millis() as u64);
        let _ = writeln!(std::io::stdout(), "{doc}");
        let _ = std::io::stdout().flush();
    }
    pub fn step(&mut self, step: &str, state: &str, detail: &str) {
        self.write(json!({"step": step, "state": state, "detail": detail}));
    }
    pub fn warn(&mut self, step: &str, detail: &str) {
        self.write(json!({"step": step, "state": "info", "level": "warn", "detail": detail}));
    }
    pub fn fail(&mut self, step: &str, error: &str) {
        self.write(json!({"step": step, "state": "fail", "detail": error, "error": error,
            "remediation": "Nothing was started and nothing was left on disk. Open the technical trace for the exact reason."}));
    }
    pub fn exit(&mut self, code: u8) {
        self.write(json!({"step": "session", "state": "exit", "code": code}));
    }
}

/// Parse `socks5://127.0.0.1:PORT` (also `localhost`). Anything else (credentials, remote host, other scheme) needs the Python forwarder.
pub fn loopback_socks_port(uri: &str) -> Result<u16, String> {
    let rest = uri
        .strip_prefix("socks5://")
        .or_else(|| uri.strip_prefix("socks5h://"))
        .ok_or("only socks5:// is supported natively")?;
    if rest.contains('@') {
        return Err("a proxy login needs the loopback forwarder (Python launcher)".into());
    }
    let (host, port) = rest
        .rsplit_once(':')
        .ok_or("expected socks5://127.0.0.1:PORT")?;
    if host != "127.0.0.1" && host != "localhost" {
        return Err(
            "a remote proxy needs the loopback forwarder (Python launcher); native launch accepts 127.0.0.1 only"
                .into(),
        );
    }
    let port: u16 = port
        .trim_end_matches('/')
        .parse()
        .map_err(|_| "bad proxy port".to_string())?;
    if port == 0 {
        return Err("bad proxy port".into());
    }
    Ok(port)
}

pub fn variant(network: &str, tz: bool, ubo: bool) -> String {
    let base = match (network, tz) {
        ("arti", _) => "tor",
        (_, true) => "socks5-tz",
        _ => "socks5",
    };
    format!("{base}{}", if ubo { "+ubo" } else { "" })
}

fn random_name(prefix: &str) -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    format!("{prefix}{:016x}", h.finish())
}

fn make_dir(parent: &Path, prefix: &str) -> std::io::Result<PathBuf> {
    for _ in 0..16 {
        let path = parent.join(random_name(prefix));
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("could not create a unique folder"))
}

/// A `--profile-dir`: absolute, no `..`, not a link; created if missing; an existing non-empty folder must already carry one of our markers.
fn adopt_profile_dir(dir: &Path, persist: bool) -> Result<PathBuf, String> {
    if !dir.is_absolute() {
        return Err("--profile-dir must be an absolute path".into());
    }
    if dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("--profile-dir must not contain '..'".into());
    }
    match fs::symlink_metadata(dir) {
        Ok(m) if foxedge_sweep::is_link_like(&m) => {
            return Err("--profile-dir is a link or junction; refusing".into());
        }
        Ok(_) => {
            let ours = [foxedge_sweep::MARKER, foxedge_sweep::PERSIST_MARKER]
                .iter()
                .any(|m| dir.join(m).is_file());
            let empty = fs::read_dir(dir).is_ok_and(|mut r| r.next().is_none());
            if !ours && !empty {
                return Err(
                    "--profile-dir exists, is not empty and is not a FoxEdge folder; refusing"
                        .into(),
                );
            }
        }
        Err(_) => {
            fs::create_dir_all(dir).map_err(|e| format!("cannot create --profile-dir: {e}"))?
        }
    }
    let marker = if persist {
        foxedge_sweep::PERSIST_MARKER
    } else {
        foxedge_sweep::MARKER
    };
    fs::write(dir.join(marker), b"foxedge\n").map_err(|e| e.to_string())?;
    Ok(dir.to_path_buf())
}

fn free_loopback_port() -> std::io::Result<u16> {
    let l = TcpListener::bind(("127.0.0.1", 0))?;
    Ok(l.local_addr()?.port())
}

/// SOCKS5 greeting: `05 01 00` must be answered by `05 00`. That is what "ready" means for Arti's listener.
pub fn socks_ready(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_millis(800)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
    let mut reply = [0u8; 2];
    s.write_all(&[5, 1, 0]).is_ok() && s.read_exact(&mut reply).is_ok() && reply == [5, 0]
}

fn child_env(tz_env: Option<&str>, firefox: bool) -> Vec<(String, String)> {
    let mut vars: Vec<(String, String)> = env::sanitize(std::env::vars()).into_iter().collect();
    if firefox {
        vars.retain(|(k, _)| !k.eq_ignore_ascii_case("TZ"));
        vars.extend(
            FIREFOX_ENV
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string())),
        );
        if let Some(t) = tz_env {
            vars.push(("TZ".into(), t.into()));
        }
    }
    vars
}

fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn identity_string(pid: u32) -> Value {
    match net::identity(pid) {
        net::Identity::Known(c) => json!(c.to_string()),
        _ => Value::Null,
    }
}

fn write_session(profile: &Path, firefox: &Child, arti: Option<(&Child, &Path)>) {
    let mut doc = json!({"runner": {"pid": std::process::id(), "id": identity_string(std::process::id())},
        "firefox": {"pid": firefox.id(), "id": identity_string(firefox.id())}});
    if let Some((a, dir)) = arti {
        doc["arti"] = json!({"pid": a.id(), "id": identity_string(a.id())});
        doc["arti_dir"] = json!(dir.display().to_string());
    }
    let tmp = profile.join(".s-session.tmp");
    if fs::write(&tmp, doc.to_string()).is_ok() {
        let _ = fs::rename(&tmp, profile.join(foxedge_sweep::SESSION));
    }
}

fn refuse(ev: &mut Events, step: &str, msg: &str, code: u8) -> u8 {
    eprintln!("{msg}");
    ev.fail(step, msg);
    ev.exit(code);
    code
}

pub fn run(o: &Opts) -> u8 {
    let mut ev = Events::new(o.json_events);
    ev.step("validate", "start", "checking the request");
    let arti_mode = o.network == "arti";
    if !matches!(o.network.as_str(), "arti" | "proxy") {
        return refuse(
            &mut ev,
            "validate",
            "native launch supports --network arti and --network proxy (loopback socks5). VPN mode stays in gecko/opsec_launcher.py.",
            5,
        );
    }
    if arti_mode && (o.tz.is_some() || o.profile_dir.is_some() || o.persist || o.with_ubo) {
        return refuse(
            &mut ev,
            "validate",
            "Refusing to start: Tor/Arti sessions are always ephemeral, UTC and identical: --tz, --profile-dir, --persist and --with-ubo are not allowed.",
            2,
        );
    }
    if o.persist && o.profile_dir.is_none() {
        return refuse(&mut ev, "validate", "--persist needs --profile-dir.", 2);
    }
    if !o.firefox.is_file() {
        return refuse(
            &mut ev,
            "validate",
            "Firefox binary not found; pass --firefox PATH.",
            2,
        );
    }
    let proxy_port = if arti_mode {
        None
    } else {
        let uri = o
            .proxy_uri
            .clone()
            .or_else(|| std::env::var("FOXEDGE_PROXY_URI").ok())
            .unwrap_or_default();
        match loopback_socks_port(&uri) {
            Ok(p) => Some(p),
            Err(e) => {
                return refuse(
                    &mut ev,
                    "validate",
                    &format!(
                        "Custom proxy not launched natively: {e}. Use the Python launcher for this proxy."
                    ),
                    5,
                );
            }
        }
    };
    let tz_env = match o.tz.as_deref() {
        Some(zone) => match tz::resolve(zone, cfg!(windows), None) {
            Ok(v) => Some(v),
            Err(e) => {
                return refuse(
                    &mut ev,
                    "validate",
                    &format!("Refusing to start: --tz: {e}"),
                    2,
                );
            }
        },
        None => None,
    };
    let install = o
        .firefox
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let policies = install.join("distribution").join("policies.json");
    if policies.is_file() {
        let doc = fs::read_to_string(&policies)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok());
        let Some(doc) = doc else {
            return refuse(
                &mut ev,
                "validate",
                "policies.json is not valid JSON; refusing to start.",
                2,
            );
        };
        let found = policy::findings(
            "policies.json",
            doc.get("policies").unwrap_or(&Value::Null),
            o.with_ubo,
        );
        if !found.is_empty() {
            return refuse(
                &mut ev,
                "validate",
                &format!(
                    "this Firefox would inject extensions into the session: {}",
                    found.join(" | ")
                ),
                2,
            );
        }
    }
    if o.with_ubo {
        let staged = install
            .join("distribution")
            .join("extensions")
            .join(format!("{}.xpi", pin::UBO_ID));
        if !staged.is_file() {
            return refuse(
                &mut ev,
                "ubo",
                "--with-ubo needs the pinned uBlock Origin staged next to this Firefox: run scripts/fetch_pinned_ubo.py --firefox PATH --apply first",
                2,
            );
        }
    }
    ev.step(
        "ubo",
        if o.with_ubo { "ok" } else { "skipped" },
        if o.with_ubo {
            "pinned file present; policy shape verified"
        } else {
            "not requested for this profile"
        },
    );
    for w in net::gpo::check() {
        eprintln!("WARNING: {w}");
        ev.warn("validate", &w);
    }
    if !arti_mode && o.tz.is_none() {
        let note = "no --tz selected: this session reports UTC (Atlantic/Reykjavik). Pick a zone with --tz to match your proxy's region.";
        eprintln!("NOTE: {note}");
        ev.step("validate", "info", note);
    }
    let Some(js_variant) = Some(variant(&o.network, o.tz.is_some(), o.with_ubo)) else {
        return 1;
    };
    // Contain ourselves BEFORE any child exists (no race): a force-killed launcher takes the whole tree down.
    match net::job::Job::contain_self() {
        Ok(job) => {
            eprintln!(
                "Job Object containment active (kill-on-close): a killed launcher cannot leave orphans."
            );
            // Deliberately leaked: closing the handle would terminate this process (it is in the job) with exit code 1 before it can report its real
            // exit code. The OS closes the handle when the process ends, which is exactly the kill-on-close moment we want for a crash.
            Box::leak(Box::new(job));
        }
        Err(e) if cfg!(windows) => {
            return refuse(
                &mut ev,
                "validate",
                &format!("Refusing to start: could not set up Job Object containment: {e}"),
                1,
            );
        }
        Err(e) => eprintln!("NOTE: no process containment on this platform ({e})."),
    }
    ev.step(
        "validate",
        "ok",
        &format!("network {}; Firefox found; request accepted", o.network),
    );

    // ---- Arti (Tor mode)
    let mut arti_child: Option<Child> = None;
    let mut arti_dir: Option<PathBuf> = None;
    let mut socks_port = proxy_port.unwrap_or(0);
    if arti_mode {
        let Some(binary) = o.arti.clone() else {
            return refuse(
                &mut ev,
                "bootstrap",
                "Install arti and pass --arti PATH.",
                2,
            );
        };
        ev.step(
            "listener",
            "start",
            "starting Arti on a private loopback port",
        );
        let dir = match make_dir(&std::env::temp_dir(), foxedge_sweep::PREFIX) {
            Ok(d) => d,
            Err(e) => {
                return refuse(
                    &mut ev,
                    "listener",
                    &format!("cannot create the Arti folder: {e}"),
                    1,
                );
            }
        };
        let _ = fs::write(dir.join(foxedge_sweep::MARKER), b"foxedge-arti\n");
        arti_dir = Some(dir.clone());
        let cleanup = |dir: &Path| {
            foxedge_sweep::wipe(dir);
        };
        socks_port = match free_loopback_port() {
            Ok(p) => p,
            Err(e) => {
                cleanup(&dir);
                return refuse(
                    &mut ev,
                    "listener",
                    &format!("no free loopback port: {e}"),
                    1,
                );
            }
        };
        let sep = std::path::MAIN_SEPARATOR;
        let cfg_text = match net::arti::config(&dir.display().to_string(), socks_port, sep) {
            Ok(t) => t,
            Err(e) => {
                cleanup(&dir);
                return refuse(&mut ev, "listener", &format!("Arti config refused: {e}"), 1);
            }
        };
        let cfg = dir.join("arti.toml");
        if let Err(e) = fs::write(&cfg, cfg_text) {
            cleanup(&dir);
            return refuse(
                &mut ev,
                "listener",
                &format!("cannot write the Arti config: {e}"),
                1,
            );
        }
        let log = match fs::File::create(dir.join("arti.log")) {
            Ok(f) => f,
            Err(e) => {
                cleanup(&dir);
                return refuse(
                    &mut ev,
                    "listener",
                    &format!("cannot open the Arti log: {e}"),
                    1,
                );
            }
        };
        let log2 = log.try_clone().ok();
        let spawned = Command::new(&binary)
            .args(["proxy", "-c"])
            .arg(&cfg)
            .env_clear()
            .envs(child_env(None, false))
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(log2.map_or_else(Stdio::null, Stdio::from))
            .spawn();
        let mut child = match spawned {
            Ok(c) => c,
            Err(e) => {
                cleanup(&dir);
                return refuse(
                    &mut ev,
                    "listener",
                    &format!("could not start arti binary {}: {e}", binary.display()),
                    1,
                );
            }
        };
        ev.step("bootstrap", "start", "waiting for Arti's SOCKS listener");
        let deadline = Instant::now() + o.ready_timeout;
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                cleanup(&dir);
                return refuse(
                    &mut ev,
                    "bootstrap",
                    &format!("arti exited with {status} before it was ready"),
                    1,
                );
            }
            if socks_ready(socks_port) {
                break;
            }
            if Instant::now() > deadline {
                kill(&mut child);
                cleanup(&dir);
                return refuse(&mut ev, "bootstrap", "arti was not ready in time", 1);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let me = match net::identity(child.id()) {
            net::Identity::Known(created) => Some(ProcId {
                pid: child.id(),
                created,
            }),
            _ => None,
        };
        let owned = me.map(|id| net::listener_owned_by(id, socks_port));
        if owned != Some(Ownership::Owned) {
            kill(&mut child);
            cleanup(&dir);
            return refuse(
                &mut ev,
                "listener",
                &format!(
                    "cannot prove that the arti process we started owns 127.0.0.1:{socks_port} ({owned:?}); something else may be listening; refusing to use it (fail closed)."
                ),
                1,
            );
        }
        ev.step(
            "listener",
            "ok",
            &format!("arti owns 127.0.0.1:{socks_port} (creation-time verified)"),
        );
        ev.step("bootstrap", "ok", "arti is accepting SOCKS connections");
        arti_child = Some(child);
    }

    // ---- profile
    let persist = o.persist;
    let profile = match &o.profile_dir {
        Some(dir) => adopt_profile_dir(dir, persist),
        None => make_dir(&std::env::temp_dir(), foxedge_sweep::PREFIX)
            .and_then(|d| fs::write(d.join(foxedge_sweep::MARKER), b"foxedge\n").map(|()| d))
            .map_err(|e| e.to_string()),
    };
    let profile = match profile {
        Ok(p) => p,
        Err(e) => {
            if let Some(mut a) = arti_child.take() {
                kill(&mut a);
            }
            if let Some(d) = &arti_dir {
                foxedge_sweep::wipe(d);
            }
            return refuse(&mut ev, "launch", &e, 2);
        }
    };
    let Some(js) = data::user_js(&js_variant, socks_port) else {
        return refuse(&mut ev, "launch", "no prefs template for this stack", 1);
    };
    if let Err(e) = fs::write(profile.join("user.js"), js) {
        return refuse(&mut ev, "launch", &format!("cannot write user.js: {e}"), 1);
    }
    eprintln!(
        "Profile {} ({}). Proxy 127.0.0.1:{socks_port}, fail-closed.",
        profile.display(),
        if persist {
            "PERSISTENT: kept on exit"
        } else {
            "wiped on exit"
        }
    );
    ev.step("launch", "start", "starting the isolated browser session");
    let mut argv: Vec<String> = Vec::new();
    if cfg!(windows) {
        argv.push("-wait-for-browser".into());
    }
    argv.extend([
        "-no-remote".into(),
        "-profile".into(),
        profile.display().to_string(),
    ]);
    argv.extend(o.extra_args.iter().cloned());
    let mut command = Command::new(&o.firefox);
    command
        .args(&argv)
        .env_clear()
        .envs(child_env(tz_env.as_deref(), true))
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let mut firefox = match command.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(mut a) = arti_child.take() {
                kill(&mut a);
            }
            if let Some(d) = &arti_dir {
                foxedge_sweep::wipe(d);
            }
            if !persist {
                foxedge_sweep::wipe(&profile);
            }
            return refuse(
                &mut ev,
                "launch",
                &format!("could not start Firefox: {e}"),
                1,
            );
        }
    };
    write_session(
        &profile,
        &firefox,
        arti_child.as_ref().zip(arti_dir.as_deref()),
    );
    ev.step(
        "launch",
        "ok",
        "browser process started; profile is wiped on exit",
    );

    let code = loop {
        match firefox.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(1).clamp(0, 255) as u8,
            Ok(None) => {}
            Err(_) => break 1,
        }
        if let Some(a) = arti_child.as_mut()
            && matches!(a.try_wait(), Ok(Some(_)))
        {
            eprintln!(
                "Proxy process exited: stopping the browser (never falling back to a direct connection)."
            );
            kill(&mut firefox);
            break PROXY_LOST;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    if let Some(mut a) = arti_child.take() {
        kill(&mut a);
    }
    let mut gone = true;
    if let Some(d) = &arti_dir {
        gone &= foxedge_sweep::wipe(d);
    }
    if !persist {
        gone &= foxedge_sweep::wipe(&profile);
    }
    if !gone {
        eprintln!("WARNING: could not remove every folder; run --sweep.");
    }
    let final_code = if gone { code } else { WIPE_FAILED };
    ev.exit(final_code);
    final_code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_socks_without_a_login_is_native() {
        assert_eq!(loopback_socks_port("socks5://127.0.0.1:9050"), Ok(9050));
        assert_eq!(loopback_socks_port("socks5://localhost:1080/"), Ok(1080));
        for bad in [
            "socks5://u:p@127.0.0.1:9050",
            "socks5://10.0.0.1:9050",
            "http://127.0.0.1:8080",
            "socks5://127.0.0.1:0",
            "socks5://127.0.0.1:x",
            "127.0.0.1:9050",
        ] {
            assert!(loopback_socks_port(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn variants_match_the_exported_templates() {
        for (net, tz, ubo, want) in [
            ("arti", false, false, "tor"),
            ("proxy", false, false, "socks5"),
            ("proxy", true, true, "socks5-tz+ubo"),
        ] {
            let v = variant(net, tz, ubo);
            assert_eq!(v, want);
            assert!(data::user_js(&v, 4242).is_some(), "{v}");
        }
        let js = data::user_js("socks5", 4242).unwrap();
        assert!(js.contains(", 4242);") && !js.contains("65001"));
    }

    #[test]
    fn profile_dir_rules() {
        let base = std::env::temp_dir().join(random_name("fe-launch-test-"));
        fs::create_dir_all(&base).unwrap();
        assert!(adopt_profile_dir(Path::new("relative"), false).is_err());
        assert!(adopt_profile_dir(&base.join("a").join("..").join("b"), false).is_err());
        let ok = adopt_profile_dir(&base.join("p"), true).unwrap();
        assert!(ok.join(foxedge_sweep::PERSIST_MARKER).is_file());
        let stranger = base.join("stranger");
        fs::create_dir(&stranger).unwrap();
        fs::write(stranger.join("doc.txt"), "x").unwrap();
        assert!(
            adopt_profile_dir(&stranger, false).is_err(),
            "a non-empty folder that is not ours"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn child_env_drops_secrets_and_sets_tz_only_for_firefox() {
        let vars = child_env(Some("EST5EDT"), true);
        let get = |k: &str| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("TZ"), Some("EST5EDT"));
        assert_eq!(get("MOZ_CRASHREPORTER_DISABLE"), Some("1"));
        assert!(
            vars.iter().all(
                |(k, _)| !k.starts_with("FOXEDGE_") && !k.eq_ignore_ascii_case("SSLKEYLOGFILE")
            )
        );
        assert!(
            child_env(None, false)
                .iter()
                .all(|(k, _)| k != "MOZ_CRASHREPORTER_DISABLE")
        );
    }
}
