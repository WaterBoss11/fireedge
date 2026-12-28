"""[NEW DRAFT] Profile store: metadata JSON in the OS app-data directory (never the repository), atomic writes, pid+start-time locks,
sweep that skips live and persistent_opt_in profiles, and a delete that needs an explicit confirm. Standard library only."""
from __future__ import annotations

import datetime
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import tempfile

from . import proc, schema, wipe as wipe_mod

REPO_ROOT = Path(__file__).resolve().parent.parent
SESSION_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}-[0-9a-f]{12}$")
NEWBORN_SECONDS = 60


class StoreError(RuntimeError):
    pass


class ProfileBusy(StoreError):
    pass


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def app_data_dir(environ=None, platform=None) -> Path:
    """OS app-data location. FOXEDGE_DATA_DIR overrides it (tests, portable installs)."""
    environ, platform = os.environ if environ is None else environ, sys.platform if platform is None else platform
    if environ.get("FOXEDGE_DATA_DIR"):
        return Path(environ["FOXEDGE_DATA_DIR"])
    if platform == "win32":
        return Path(environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local") / "FoxEdge"
    if platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "FoxEdge"
    return Path(environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "foxedge"


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    """temp file in the same directory -> fsync -> rename over the target -> fsync the directory. A crash leaves the old file or the new one."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    if os.name == "posix":
        dfd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


def preset(**over) -> dict:
    base = {"schema_version": schema.SCHEMA_VERSION, "icon": "shield", "accent_token": "slate", "mode": "ephemeral", "proxy_ref": None, "tz": None,
            "ubo_enabled": False, "wallet_enabled": False, "created_at": now_iso(), "last_launched_at": None}
    base.update(over)
    return base


def default_profiles() -> list[dict]:
    """Three curated presets. tz is left null on purpose: a default zone would be a guess; set it to match your proxy exit (US zones on Windows)."""
    return [
        preset(id="disposable-browsing", name="Disposable Browsing", icon="globe", accent_token="green", backend="firefox-esr",
               network="custom-proxy", proxy_ref="env:FOXEDGE_PROXY_URI", ubo_enabled=True),
        preset(id="tor-ephemeral", name="Tor Ephemeral", icon="eye-off", accent_token="violet", backend="tor-arti", network="tor-arti"),
        preset(id="wallet-vault", name="Wallet Vault", icon="wallet", accent_token="amber", backend="firefox-esr", network="custom-proxy",
               proxy_ref="env:FOXEDGE_PROXY_URI", wallet_enabled=True),
    ]


def badges(profile: dict) -> list[tuple[str, str]]:
    """(status colour, text) pairs for the UI/CLI. Colours are the shared semantic tokens: green/amber/red/slate."""
    out = [("green" if profile["mode"] == "ephemeral" else "amber", "EPHEMERAL" if profile["mode"] == "ephemeral" else "PERSISTENT: data stays on disk")]
    if profile["backend"] in ("chrome", "edge"):
        out.append(("amber", "EXPERIMENTAL BACKEND"))
    if profile["wallet_enabled"]:
        out.append(("amber", "WALLET: TESTNET ONLY, BROADCAST DISABLED"))
        if profile["mode"] == "persistent_opt_in":
            out.append(("red", "WALLET DATA PERSISTS ON DISK"))
    return out


class Session:
    def __init__(self, store, profile, data_dir, lock_path, ephemeral_root=None):
        self.store, self.profile, self.data_dir, self.lock_path, self._ephemeral_root = store, profile, Path(data_dir), Path(lock_path), ephemeral_root

    def release(self) -> None:
        """Ephemeral: wipe the whole per-launch directory. Persistent: drop the lock only; the data stays by design."""
        if self._ephemeral_root is not None:
            wipe_mod.wipe(self._ephemeral_root)
        else:
            try:
                os.unlink(self.lock_path)
            except FileNotFoundError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.release()


class ProfileStore:
    def __init__(self, root=None, environ=None):
        root = Path(root) if root is not None else app_data_dir(environ)
        resolved = root.resolve()
        if resolved == REPO_ROOT or REPO_ROOT in resolved.parents:
            raise StoreError("profile metadata must live in the OS app-data directory, never inside the repository")
        self.root, self.profiles_dir, self.sessions_dir = resolved, resolved / "profiles", resolved / "sessions"

    # ---- metadata CRUD
    def _dir(self, profile_id: str) -> Path:
        if not isinstance(profile_id, str) or not schema.ID_RE.fullmatch(profile_id):
            raise schema.ProfileError("invalid profile id")
        return self.profiles_dir / profile_id

    def _write(self, profile: dict) -> None:
        clean = schema.validate(profile)
        atomic_write(self._dir(clean["id"]) / "profile.json", (json.dumps(clean, indent=2, sort_keys=True) + "\n").encode("utf-8"))

    def create(self, doc: dict) -> dict:
        clean = schema.validate(doc)
        if (self._dir(clean["id"]) / "profile.json").exists():
            raise StoreError(f"profile {clean['id']} already exists")
        self._write(clean)
        return clean

    def ensure_defaults(self) -> list[str]:
        made = []
        for doc in default_profiles():
            if not (self._dir(doc["id"]) / "profile.json").exists():
                self.create(doc)
                made.append(doc["id"])
        return made

    def get(self, profile_id: str) -> dict:
        path = self._dir(profile_id) / "profile.json"
        try:
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                raise StoreError(f"{path} is not a regular file")
            doc = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise StoreError(f"no profile {profile_id}") from None
        except (OSError, ValueError) as error:
            raise StoreError(f"profile {profile_id} is unreadable: {error}") from error
        clean = schema.validate(doc)
        if clean["id"] != profile_id:
            raise StoreError("profile.json id does not match its folder")
        return clean

    def list(self) -> list[dict]:
        out = []
        if self.profiles_dir.is_dir():
            for child in sorted(self.profiles_dir.iterdir()):
                if child.is_dir() and not child.is_symlink() and schema.ID_RE.fullmatch(child.name):
                    out.append(self.get(child.name))
        return out

    def update(self, profile_id: str, **changes) -> dict:
        if "id" in changes and changes["id"] != profile_id:
            raise StoreError("a profile id cannot change")
        current = self.get(profile_id)
        current.update(changes)
        self._write(current)
        return current

    def touch_launched(self, profile_id: str) -> dict:
        return self.update(profile_id, last_launched_at=now_iso())

    # ---- locks and sessions
    def _try_lock(self, lock: Path) -> None:
        body = json.dumps({"pid": os.getpid(), "start": proc.probe(os.getpid()), "created": now_iso()}).encode()
        for _ in range(2):
            try:
                fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            except FileExistsError:
                holder = self._read_lock(lock)
                if holder and proc.is_live(holder["pid"], holder.get("start")):
                    raise ProfileBusy(f"{lock.parent.name} is in use by pid {holder['pid']}")
                os.unlink(lock)                           # stale: the owner is gone (or the start time differs: recycled pid)
                continue
            with os.fdopen(fd, "wb") as stream:
                stream.write(body)
                stream.flush()
                os.fsync(stream.fileno())
            return
        raise ProfileBusy("could not take the profile lock")

    @staticmethod
    def _read_lock(lock: Path):
        try:
            st = os.lstat(lock)
            if not stat.S_ISREG(st.st_mode):
                return {"pid": -1, "start": None}         # not a file we wrote: treat as not live, but sweep will refuse non-regular
            doc = json.loads(lock.read_text(encoding="utf-8"))
            return doc if isinstance(doc.get("pid"), int) else None
        except (OSError, ValueError, AttributeError):
            return None

    def acquire(self, profile_id: str) -> Session:
        profile = self.get(profile_id)
        if profile["mode"] == "persistent_opt_in":
            folder = self._dir(profile_id)
            data = folder / "data"
            data.mkdir(parents=True, exist_ok=True)
            lock = folder / "lock.json"
            self._try_lock(lock)
            return Session(self, profile, data, lock)
        # an ephemeral profile also refuses a second concurrent launch of the SAME profile
        for existing in (self.sessions_dir.iterdir() if self.sessions_dir.is_dir() else []):
            if existing.name.startswith(profile_id + "-") and SESSION_RE.fullmatch(existing.name):
                holder = self._read_lock(existing / "lock.json")
                if holder and proc.is_live(holder["pid"], holder.get("start")):
                    raise ProfileBusy(f"{profile_id} is already running (pid {holder['pid']})")
        root = self.sessions_dir / f"{profile_id}-{secrets.token_hex(6)}"
        root.mkdir(parents=True, mode=0o700)
        data = root / "data"
        data.mkdir(mode=0o700)
        self._try_lock(root / "lock.json")
        return Session(self, profile, data, root / "lock.json", ephemeral_root=root)

    # ---- sweep and delete
    def sweep(self, now: float | None = None) -> dict:
        """Remove dead per-launch directories. Skips: live owners, sessions younger than 60 s, and EVERY persistent_opt_in profile."""
        import time
        now = time.time() if now is None else now
        report = {"removed": [], "skipped_live": [], "skipped_newborn": [], "skipped_unrecognised": [], "skipped_persistent": []}
        for profile in self.list():
            if profile["mode"] == "persistent_opt_in":
                report["skipped_persistent"].append(profile["id"])
        for child in (sorted(self.sessions_dir.iterdir()) if self.sessions_dir.is_dir() else []):
            try:
                st = os.lstat(child)
            except OSError:
                continue
            lock = child / "lock.json"
            if not SESSION_RE.fullmatch(child.name) or not stat.S_ISDIR(st.st_mode) or not lock.is_file() or lock.is_symlink():
                report["skipped_unrecognised"].append(child.name)           # never delete what we did not create
                continue
            holder = self._read_lock(lock)
            if holder and proc.is_live(holder["pid"], holder.get("start")):
                report["skipped_live"].append(child.name)
            elif now - st.st_mtime < NEWBORN_SECONDS:
                report["skipped_newborn"].append(child.name)
            else:
                wipe_mod.wipe(child)
                report["removed"].append(child.name)
        return report

    def delete(self, profile_id: str, confirm: bool = False) -> None:
        """The only way to remove a persistent_opt_in profile's data. Needs confirm=True; refuses while a session is live."""
        if confirm is not True:
            raise StoreError("deleting a profile needs confirm=True (--confirm on the command line)")
        folder = self._dir(profile_id)
        self.get(profile_id)
        holder = self._read_lock(folder / "lock.json")
        if holder and proc.is_live(holder["pid"], holder.get("start")):
            raise ProfileBusy(f"{profile_id} is running; close it first")
        for existing in (self.sessions_dir.iterdir() if self.sessions_dir.is_dir() else []):
            if existing.name.startswith(profile_id + "-") and SESSION_RE.fullmatch(existing.name):
                h = self._read_lock(existing / "lock.json")
                if h and proc.is_live(h["pid"], h.get("start")):
                    raise ProfileBusy(f"{profile_id} has a running session")
                wipe_mod.wipe(existing)
        wipe_mod.wipe(folder)

    # ---- metadata-only transfer
    EXPORT_MAGIC = "foxedge-profile-export"

    def export_profile(self, profile_id: str) -> dict:
        p = self.get(profile_id)
        return {"magic": self.EXPORT_MAGIC, "version": 1,
                "profile": {k: v for k, v in p.items() if k not in ("created_at", "last_launched_at")}}

    def import_profile(self, doc: dict, new_id: str | None = None) -> dict:
        if not isinstance(doc, dict) or doc.get("magic") != self.EXPORT_MAGIC or doc.get("version") != 1 or set(doc) != {"magic", "version", "profile"}:
            raise StoreError("not a FoxEdge profile export")
        body = doc["profile"]
        if not isinstance(body, dict):
            raise StoreError("export has no profile object")
        merged = dict(body, created_at=now_iso(), last_launched_at=None)
        if new_id is not None:
            merged["id"] = new_id
        return self.create(merged)                       # schema.validate refuses cookies/keys/passwords/unknown keys
