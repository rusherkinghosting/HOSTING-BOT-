from __future__ import annotations

import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Optional

try:
    import telebot
    from telebot import types
except ImportError as exc:
    raise SystemExit("pip install pyTelegramBotAPI cryptography psutil flask") from exc
try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError as exc:
    raise SystemExit("pip install cryptography") from exc
try:
    import psutil
except Exception:
    psutil = None
try:
    from flask import Flask, jsonify
except Exception:
    Flask = None
    jsonify = None


PANEL_VERSION = "2.1.4"

BOT_TOKEN = os.getenv("BOT_TOKEN", "").strip()
if not BOT_TOKEN:
    raise SystemExit("BOT_TOKEN is required.")


def _parse_id_set(raw: str) -> set[int]:
    out: set[int] = set()
    for part in re.split(r"[,\s]+", raw or ""):
        part = part.strip()
        if part.lstrip("-").isdigit():
            out.add(int(part))
    return out


ADMIN_IDS: set[int] = _parse_id_set(os.getenv("ADMIN_IDS", ""))
ALLOWED_USER_IDS: set[int] = _parse_id_set(os.getenv("ALLOWED_USER_IDS", ""))

PARTY_EFFECT_ID = "5046509860389126442"

DATA_DIR = Path(os.getenv("HOSTING_DATA_DIR", "data")).resolve()
PROJECTS_DIR = Path(os.getenv("HOSTING_PROJECTS_DIR", "hosted_bots")).resolve()
DB_FILE = DATA_DIR / "hosting_db.json"
KEY_FILE = DATA_DIR / "master.key"
AUDIT_FILE = DATA_DIR / "audit.log"


def _env_mb(name: str, default_mb: int) -> int:

    try:
        mb = int(os.getenv(name, str(default_mb)))
    except ValueError:
        mb = default_mb
    return mb * 1024 * 1024 if mb > 0 else 0


def _env_int(name: str, default: int) -> int:

    try:
        return int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


_MAX_MB = max(0, _env_int("MAX_UPLOAD_MB", 75))
MAX_UPLOAD = _MAX_MB * 1024 * 1024

MAX_EXTRACTED = _env_mb("MAX_EXTRACTED_MB", 200)
MAX_FILES = _env_int("MAX_FILES", 2000)
MAX_SINGLE_FILE = _env_mb("MAX_SINGLE_FILE_MB", 50)
MAX_BOTS_PER_USER = _env_int("MAX_BOTS_PER_USER", 0)
MAX_BACKUP_MEM = _env_mb("MAX_BACKUP_MEM_MB", 100)
MAX_BOT_RAM_MB = _env_int("MAX_BOT_RAM_MB", 5120)
MAX_BOT_CPU_PCT = _env_float("MAX_BOT_CPU_PCT", 200.0)
MAX_BOT_DISK_MB = _env_int("MAX_BOT_DISK_MB", 10240)
LOG_ROTATE_BYTES = _env_int("LOG_ROTATE_BYTES", 5 * 1024 * 1024)
LOG_ROTATE_FILES = max(1, _env_int("LOG_ROTATE_FILES", 5))
RESOURCE_CHECK_INTERVAL = 5
BOTS_PAGE_SIZE = 10
BLOCKED_ENV = {"PATH", "PYTHONPATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONHOME",
               "VIRTUAL_ENV", "HOME", "TMPDIR", "TMP", "TEMP", "XDG_CACHE_HOME"}
BACKUP_CHANNEL = os.getenv("BACKUP_CHANNEL", "").strip()

BACKUP_INTERVAL_HOURS = max(1, _env_int("BACKUP_INTERVAL_HOURS", 24))

_TOKEN_PATTERN = re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{33,}\b")

DATA_DIR.mkdir(parents=True, exist_ok=True)
PROJECTS_DIR.mkdir(parents=True, exist_ok=True)
SANDBOX_DIR = DATA_DIR / "bot_sandboxes"
SANDBOX_DIR.mkdir(parents=True, exist_ok=True)
try:
    os.chmod(DATA_DIR, 0o700)
    os.chmod(PROJECTS_DIR, 0o700)
except OSError:
    pass

_db_lock = threading.RLock()
_proc_lock = threading.RLock()
_audit_lock = threading.Lock()
RUNNING: dict[str, dict[str, Any]] = {}
RETRY_AT: dict[str, float] = {}
STATES: dict[int, dict[str, Any]] = {}
LAST_ACTION: dict[int, float] = {}
LAST_DOC_ACTION: dict[int, float] = {}
_CPU_SAMPLES: dict[str, tuple[float, float]] = {}
_LAST_DISK_CHECK: dict[str, float] = {}
_PSUTIL_PROCS: dict[int, Any] = {}
_DISK_CACHE: dict[str, tuple[float, float]] = {}
_RESOURCE_WARN_AT: dict[tuple[str, str], float] = {}


_BOT_LOCKS: dict[str, threading.RLock] = {}
_BOT_LOCKS_GUARD = threading.Lock()

MENU_LEVEL: dict[int, str] = {}
SELECTED_BOT: dict[int, str] = {}
BOT_INDEX: dict[int, list[str]] = {}
BOTS_PAGE: dict[int, int] = {}
LIVE_LOGS_ACTIVE: dict[str, int] = {}
LIVE_LOGS_STOP: dict[str, threading.Event] = {}


def _load_key() -> bytes:
    if KEY_FILE.exists():
        key = KEY_FILE.read_bytes().strip()
        Fernet(key)
        return key
    key = Fernet.generate_key()
    fd = os.open(str(KEY_FILE), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key)
        fh.flush()
        os.fsync(fh.fileno())
    return key


FERNET = Fernet(_load_key())


def encrypt_obj(value: dict[str, str]) -> str:
    return FERNET.encrypt(json.dumps(value, separators=(",", ":")).encode()).decode()


def decrypt_obj(value: str) -> dict[str, str]:
    if not value:
        return {}
    try:
        data = json.loads(FERNET.decrypt(value.encode()).decode())
        return data if isinstance(data, dict) else {}
    except (InvalidToken, ValueError, TypeError):
        return {}


def db_load() -> dict[str, Any]:
    with _db_lock:
        if not DB_FILE.exists():
            return {"bots": {}, "users": {}}
        try:
            data = json.loads(DB_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("invalid db")
            if not isinstance(data.get("bots"), dict):
                data["bots"] = {}
            if not isinstance(data.get("users"), dict):
                data["users"] = {}


            data["bots"] = {k: v for k, v in data["bots"].items() if isinstance(v, dict)}
            data["users"] = {k: v for k, v in data["users"].items() if isinstance(v, dict)}
            return data
        except Exception:
            try:
                shutil.copy2(DB_FILE, DB_FILE.with_suffix(".corrupt.json"))
            except OSError:
                pass
            backup = DB_FILE.with_suffix(".bak")
            if backup.exists():
                try:
                    recovered = json.loads(backup.read_text(encoding="utf-8"))
                    if isinstance(recovered, dict) and isinstance(recovered.get("bots", {}), dict):
                        if not isinstance(recovered.get("bots"), dict):
                            recovered["bots"] = {}
                        if not isinstance(recovered.get("users"), dict):
                            recovered["users"] = {}
                        recovered["bots"] = {k: v for k, v in recovered["bots"].items()
                                             if isinstance(v, dict)}
                        recovered["users"] = {k: v for k, v in recovered["users"].items()
                                              if isinstance(v, dict)}
                        return recovered
                except Exception:
                    pass
            return {"bots": {}, "users": {}}


def db_save(data: dict[str, Any]) -> None:
    with _db_lock:
        fd, tmp_name = tempfile.mkstemp(prefix=".hosting-db-", suffix=".tmp", dir=str(DATA_DIR))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as tmp:
                json.dump(data, tmp, ensure_ascii=False, indent=2)
                tmp.flush()
                os.fsync(tmp.fileno())
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            if DB_FILE.exists():
                backup = DB_FILE.with_suffix(".bak")
                try:
                    shutil.copy2(DB_FILE, backup)
                    os.chmod(backup, 0o600)
                except OSError:
                    pass
            os.replace(tmp_name, DB_FILE)
            try:
                dfd = os.open(str(DATA_DIR), os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:
                pass
        finally:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass


def mutate_bot(bot_id: str, **changes: Any) -> Optional[dict[str, Any]]:
    with _db_lock:
        data = db_load()
        item = data["bots"].get(bot_id)
        if not item:
            return None
        item.update(changes)
        db_save(data)
        return item


def get_bot(bot_id: str) -> Optional[dict[str, Any]]:
    return db_load()["bots"].get(bot_id)


def user_bots(uid: int) -> list[dict[str, Any]]:
    bots = [b for b in db_load()["bots"].values() if _safe_int(b.get("owner", 0)) == uid]
    return sorted(bots, key=lambda b: (_safe_int(b.get("created", 0)),
                                       str(b.get("name", "")).lower()))


def owned_bot(uid: int, bot_id: str) -> Optional[dict[str, Any]]:
    if not bot_id or not re.fullmatch(r"[a-f0-9]{10}", str(bot_id)):
        return None
    b = get_bot(bot_id)
    return b if b and _safe_int(b.get("owner", 0)) == uid else None


def get_user(uid: int) -> dict[str, Any]:
    user = db_load()["users"].get(str(uid), {})
    return user if isinstance(user, dict) else {}


def save_user(uid: int, **changes: Any) -> dict[str, Any]:
    with _db_lock:
        d = db_load()
        d["users"].setdefault(str(uid), {})
        d["users"][str(uid)].update(changes)
        db_save(d)
        return d["users"][str(uid)]


def encrypt_secret(value: str) -> str:
    return FERNET.encrypt(value.encode("utf-8")).decode("ascii") if value else ""


def decrypt_secret(value: str) -> str:
    if not value:
        return ""
    try:
        return FERNET.decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        return ""


def get_github_token(uid: int) -> str:
    user = get_user(uid)
    encrypted = user.get("gh_token_enc", "")
    if encrypted:
        return decrypt_secret(encrypted)
    legacy = user.get("gh_token", "")
    if legacy:
        save_user(uid, gh_token_enc=encrypt_secret(str(legacy)), gh_token="")
        return str(legacy)
    return ""


def is_admin(uid: int) -> bool:
    return uid in ADMIN_IDS


def guard(m: types.Message) -> bool:


    if getattr(m.chat, "type", "private") != "private":
        return False
    uid = m.from_user.id
    if ALLOWED_USER_IDS and uid not in ALLOWED_USER_IDS and not is_admin(uid):
        try:
            bot.reply_to(
                m,
                premium_error("Panel Private Hai",
                              "Tumhara user ID allowlist mein nahi hai.\n"
                              f"Apna ID admin ko bhejo: <code>{uid}</code>"),
                parse_mode="HTML",
            )
        except Exception:
            pass
        return False
    return True


def audit(action: str, uid: int = 0, bot_id: str = "", detail: str = "") -> None:

    try:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime())
        clean = re.sub(r"\s+", " ", str(detail))[:300]
        line = f"{stamp} UTC action={action} uid={uid} bot={bot_id or '-'} {clean}\n"
        with _audit_lock:
            with AUDIT_FILE.open("a", encoding="utf-8") as fh:
                fh.write(line)
            try:
                os.chmod(AUDIT_FILE, 0o600)
            except OSError:
                pass
    except Exception:
        pass


def audit_tail(lines: int = 50) -> str:
    try:
        if not AUDIT_FILE.exists():
            return "Audit log empty hai."
        data = AUDIT_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(data[-lines:]) if data else "Audit log empty hai."
    except Exception as exc:
        return f"Audit read error: {exc}"


def human_uptime(seconds: float) -> str:
    seconds = max(0, int(seconds))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def premium_text(text: str) -> str:

    return str(text)


def premium_label(text: str) -> str:

    return premium_text(text)


def premium_title(text: str, emoji: str = "") -> str:
    icon = emoji or "✨"
    return f"<b><i>{icon} {premium_text(text)}</i></b>"


def premium_bar(pct: float, width: int = 10) -> str:

    try:
        pct = float(pct)
    except (TypeError, ValueError):
        pct = 0.0
    if pct != pct or pct in (float("inf"), float("-inf")):
        pct = 0.0
    pct = max(0.0, min(100.0, pct))
    filled = int(round(pct / 100.0 * width))
    return "█" * filled + "░" * (width - filled) + f" {pct:.0f}%"


def premium_success(title: str, body: str = "") -> str:
    return premium_title(title, "✅") + (f"\n{body}" if body else "")


def premium_error(title: str, body: str = "") -> str:
    return premium_title(title, "❌") + (f"\n{body}" if body else "")


def premium_warn(title: str, body: str = "") -> str:
    return premium_title(title, "⚠️") + (f"\n{body}" if body else "")


def _fmt_ts(ts: Any) -> str:
    try:
        ts = float(ts)
    except (TypeError, ValueError):
        return "-"
    if ts <= 0:
        return "-"
    return time.strftime("%d %b %H:%M UTC", time.gmtime(ts))


def _plain_text(text: str) -> str:


    out = []
    for ch in str(text):
        o = ord(ch)
        if 0x1D5D4 <= o <= 0x1D5ED:
            out.append(chr(ord("A") + o - 0x1D5D4))
        elif 0x1D5EE <= o <= 0x1D607:
            out.append(chr(ord("a") + o - 0x1D5EE))
        elif 0x1D7EC <= o <= 0x1D7F5:
            out.append(chr(ord("0") + o - 0x1D7EC))
        else:
            out.append(ch)
    return "".join(out)


_BUTTON_LABELS = {
    "📦 My Bots", "➕ Upload Bot", "🐙 GitHub Host", "📊 Dashboard",
    "❔ Help", "⬅️ Prev Page", "➡️ Next Page", "⬅️ Main Menu",
    "🔴 Stop", "🟢 Start", "🔄 Restart", "📊 Status", "📜 Logs",
    "🚨 Errors", "🔴 Live", "📁 Files", "🔐 Env Vars", "📦 Pip",
    "🌐 Tunnel", "⛔ Stop Tunnel", "🗃 Backup", "✏️ Edit",
    "📋 Clone Bot", "🗑 Delete Bot", "⬅️ My Bots", "👁 Show Vars",
    "➕ Set Variable", "📥 Bulk Import", "➖ Delete Variable",
    "⬅️ Bot Menu", "⬇️ Download Backup", "♻️ Restore Backup",
    "✏️ Rename", "🎯 Set Entry", "⏰ Daily Restart", "📋 List Files",
    "➕ Upload File", "⬇️ Download File", "⬇️ Download Project",
    "🗑 Delete File", "🔴 YES DELETE", "⬅️ Cancel", "👀 View File",
    "➕ Create File", "📦 Install Packages", "📋 Installed Packages",
    "📄 Requirements", "🗑 Uninstall Package", "🐙 Update from GitHub",
    "📜 Logs 50", "📜 Logs 200",
}


def normalize_button_text(text: str) -> str:


    plain = _plain_text(text)
    if plain in _BUTTON_LABELS or re.match(r"^\d+\.\s", plain):
        return plain
    return text


def project_dir(bot_id: str) -> Path:
    if not re.fullmatch(r"[a-f0-9]{10}", bot_id):
        raise ValueError("Invalid project ID")
    return (PROJECTS_DIR / bot_id).resolve()


def safe_name(name: str) -> str:
    name = Path(name.replace("\\", "/")).name
    name = re.sub(r"[^A-Za-z0-9_. -]", "_", name).strip(" .")
    if not name or name in {".", ".."}:
        raise ValueError("Invalid filename")
    return name[:200]


def safe_project_path(root: Path, relative: str, allow_env: bool = False) -> Path:
    rel = PurePosixPath(relative.replace("\\", "/"))
    if rel.is_absolute() or any(p in {"", ".", ".."} for p in rel.parts):
        raise ValueError("Unsafe path")
    if any(p in {".git", ".venv", "__pycache__"} for p in rel.parts):
        raise ValueError("Reserved path")
    if not allow_env:
        if any(p == ".env" or (p.startswith(".env.") and p != ".env.example") for p in rel.parts):
            raise ValueError("Reserved path")
    target = (root / Path(*rel.parts)).resolve()
    if root.resolve() not in target.parents and target != root.resolve():
        raise ValueError("Escapes project")
    return target


def safe_extract_zip(raw: bytes, dest: Path) -> int:
    total = 0
    count = 0
    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        raise ValueError("Yeh valid ZIP file nahi hai. Dobara sahi .zip bhejo.")
    with zf_ctx as zf:
        infos = zf.infolist()


        if MAX_FILES and len(infos) > MAX_FILES:
            raise ValueError(f"ZIP mein bahut zyada files hain (>{MAX_FILES}).")
        declared_total = sum(int(i.file_size) for i in infos if not i.is_dir())
        if MAX_EXTRACTED and declared_total > MAX_EXTRACTED:
            raise ValueError(
                f"ZIP extract hone par bahut bada ho jayega "
                f"(>{MAX_EXTRACTED // (1024 * 1024)} MB limit)."
            )
        bad = zf.testzip()
        if bad:
            raise ValueError(f"ZIP corrupt hai (bad file: {bad}). Dobara upload karo.")
        for info in infos:
            if info.is_dir():
                continue
            name = info.filename.replace("\\", "/")
            if name.startswith("__MACOSX/") or name.endswith("/.DS_Store") or name == ".DS_Store":
                continue
            mode = (info.external_attr >> 16) & 0xFFFF
            if mode and (mode & 0o170000) == 0o120000:
                raise ValueError("ZIP mein symlink allowed nahi hai.")
            target = safe_project_path(dest, name, allow_env=True)
            size = int(info.file_size)
            if MAX_SINGLE_FILE and size > MAX_SINGLE_FILE:
                raise ValueError(
                    f"Ek file bahut badi hai: {name} "
                    f"({size // (1024 * 1024)} MB > {MAX_SINGLE_FILE // (1024 * 1024)} MB limit)."
                )
            total += size
            count += 1
            if MAX_EXTRACTED and total > MAX_EXTRACTED:
                raise ValueError(
                    f"ZIP extract hone par bahut bada ho jayega "
                    f"(>{MAX_EXTRACTED // (1024 * 1024)} MB limit)."
                )
            target.parent.mkdir(parents=True, exist_ok=True)


            written = 0
            with zf.open(info) as src, target.open("wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if MAX_SINGLE_FILE and written > MAX_SINGLE_FILE:
                        raise ValueError(f"Ek file bahut badi hai: {name}")
                    if MAX_EXTRACTED and (total - size + written) > MAX_EXTRACTED:
                        raise ValueError("ZIP extract limit se bada ho gaya.")
                    dst.write(chunk)
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
    if not count:
        raise ValueError("ZIP empty hai — andar koi file nahi mili.")
    return count


_ENTRY_NAMES = ("main.py", "bot.py", "app.py", "run.py",
                "index.js", "bot.js", "app.js", "server.js")


def flatten_single_folder(root: Path) -> bool:


    try:
        entries = [p for p in root.iterdir()
                   if p.name not in {".venv", ".git", "__pycache__", ".hosting.log"}]
        if any(p.is_file() and p.suffix.lower() in {".py", ".js", ".mjs", ".cjs"}
               for p in entries):
            return False
        dirs = [p for p in entries if p.is_dir()]
        files = [p for p in entries if p.is_file()]
        if len(dirs) != 1 or files:
            return False
        inner = dirs[0]


        has_entry = any((inner / n).is_file() for n in _ENTRY_NAMES) or any(
            p.is_file() and p.suffix.lower() in {".py", ".js", ".mjs", ".cjs"}
            for p in inner.iterdir()
        )
        if not has_entry:
            return False
        for child in list(inner.iterdir()):
            dest = root / child.name
            if dest.exists():
                if dest.is_dir() and child.is_dir():
                    shutil.copytree(child, dest, dirs_exist_ok=True)
                    shutil.rmtree(child, ignore_errors=True)
                else:
                    continue
            else:
                shutil.move(str(child), str(dest))
        try:
            inner.rmdir()
        except OSError:
            pass
        return True
    except Exception:
        return False


def detect_entry(root: Path) -> str:
    if not root.is_dir():
        return "main.py"
    for name in _ENTRY_NAMES:
        if (root / name).is_file():
            return name
    cands = sorted(p for p in root.iterdir()
                   if p.is_file() and p.suffix.lower() in {".py", ".js", ".mjs", ".cjs"})
    if cands:
        return cands[0].name

    for sub in sorted(p for p in root.iterdir()
                      if p.is_dir() and p.name not in {".venv", ".git", "__pycache__"}):
        for name in _ENTRY_NAMES:
            if (sub / name).is_file():
                return f"{sub.name}/{name}"
    return "main.py"


def find_requirements(root: Path) -> Optional[Path]:
    if not root.is_dir():
        return None
    req = root / "requirements.txt"
    if req.is_file():
        return req
    for sub in sorted(p for p in root.iterdir()
                      if p.is_dir() and p.name not in {".venv", ".git", "__pycache__"}):
        cand = sub / "requirements.txt"
        if cand.is_file():
            return cand
    return None


def _scan_hardcoded_token(bot_id: str) -> Optional[str]:
    try:
        root = project_dir(bot_id)
        for src_file in root.rglob("*"):
            if not src_file.is_file() or src_file.is_symlink():
                continue
            if src_file.suffix.lower() not in {".py", ".js", ".mjs", ".cjs"}:
                continue
            if any(part in {".venv", "__pycache__", "node_modules"} for part in src_file.parts):
                continue
            try:
                if src_file.stat().st_size > 2 * 1024 * 1024:
                    continue
                content = src_file.read_text(errors="ignore")
            except Exception:
                continue
            m = _TOKEN_PATTERN.search(content)
            if m:
                return m.group(0)
        return None
    except Exception:
        return None


def _find_duplicate_token(uid: int, current_bot_id: str, token: str) -> Optional[str]:
    if not token or len(token) < 20:
        return None
    for b in user_bots(uid):
        if b.get("id") == current_bot_id:
            continue
        envs = decrypt_obj(b.get("env_enc", ""))
        if envs.get("BOT_TOKEN", "") == token:
            return b["id"]


        if _scan_hardcoded_token(b["id"]) == token:
            return b["id"]
    return None


def _extract_env_token(bot_id: str) -> str:
    b = get_bot(bot_id)
    if not b:
        return ""
    envs = decrypt_obj(b.get("env_enc", ""))
    return envs.get("BOT_TOKEN", "").strip()


def _create_record(uid: int, name: str, source: str = "upload") -> dict[str, Any]:
    if MAX_BOTS_PER_USER and len(user_bots(uid)) >= MAX_BOTS_PER_USER:
        raise ValueError(f"Bot limit ho gaya hai ({MAX_BOTS_PER_USER} bots). Pehle ek bot delete karo.")
    for _ in range(20):
        bot_id = os.urandom(5).hex()
        root = project_dir(bot_id)
        if not root.exists() and get_bot(bot_id) is None:
            break
    root.mkdir(parents=True, mode=0o700)
    now = int(time.time())
    rec = {
        "id": bot_id, "owner": uid, "name": (name[:200] or "My Bot"), "source": source,
        "entry": "main.py", "created": now, "desired_running": False,
        "auto_restart": True, "restart_interval": 0, "last_interval_restart": now,
        "restart_count": 0, "env_enc": "", "last_exit": None,
        "deps_signature": "", "resource_killed": False,
        "daily_restart": "", "last_daily_restart": 0,
        "recent_crashes": [], "failed_state": False, "failed_reason": "",
        "env_changed_at": 0, "last_exit_at": 0,
        "github_url": "", "github_branch": "", "github_updated_at": 0,
    }
    data = db_load()
    data["bots"][bot_id] = rec
    db_save(data)
    audit("create", uid, bot_id, f"name={rec['name']} source={source}")
    return rec


def _log_path(bot_id: str) -> Path:
    return project_dir(bot_id) / ".hosting.log"


def write_log(bot_id: str, message: str) -> None:
    try:
        p = _log_path(bot_id)
        p.parent.mkdir(parents=True, exist_ok=True)
        line = time.strftime("[%Y-%m-%d %H:%M:%S] ") + message.rstrip() + "\n"
        with p.open("a", encoding="utf-8", errors="replace") as fh:
            fh.write(line)
            fh.flush()
        if LOG_ROTATE_BYTES > 0 and p.stat().st_size >= LOG_ROTATE_BYTES:
            oldest = p.with_name(p.name + f".{LOG_ROTATE_FILES}")
            oldest.unlink(missing_ok=True)
            for idx in range(LOG_ROTATE_FILES - 1, 0, -1):
                src = p.with_name(p.name + f".{idx}")
                if src.exists():
                    os.replace(src, p.with_name(p.name + f".{idx + 1}"))


            if p.exists():
                shutil.copyfile(p, p.with_name(p.name + ".1"))
                with p.open("r+b") as fh:
                    fh.truncate(0)
    except Exception:
        pass


def tail_logs(bot_id: str, lines: int = 500) -> str:
    lines = max(1, _safe_int(lines, 500))
    p = _log_path(bot_id)
    candidates = [p.with_name(p.name + f".{i}") for i in range(LOG_ROTATE_FILES, 0, -1)] + [p]
    candidates = [x for x in candidates if x.exists()]
    if not candidates:
        return "No logs yet."
    try:
        chunks = []
        for item in candidates:
            with item.open("rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                fh.seek(max(0, size - 500_000))
                chunks.append(fh.read().decode("utf-8", "replace"))
        data = "\n".join(chunks)
        out = data.splitlines()[-lines:]
        return "\n".join(out) if out else "No logs yet."
    except Exception as exc:
        return f"Read error: {exc}"


_ERROR_HINTS = ("error", "traceback", "exception", "failed", "401", "409",
                "modulenotfound", "syntaxerror", "importerror", "permissionerror")


def error_logs(bot_id: str, lines: int = 100) -> str:
    log = tail_logs(bot_id, lines=5000)
    if log == "No logs yet.":
        return log
    matches = [ln for ln in log.splitlines()
               if any(h in ln.lower() for h in _ERROR_HINTS)]
    if not matches:
        return "✅ Koi error line nahi mili last logs mein."
    return "\n".join(matches[-lines:])


def _entry_candidates(root: Path) -> list[str]:
    if not root.is_dir():
        return []
    out = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(root)
        if any(part in {".venv", ".git", "__pycache__", "node_modules"}
               for part in rel.parts):
            continue
        if p.suffix.lower() in {".py", ".js", ".mjs", ".cjs"}:
            out.append(rel.as_posix())
    return out[:20]


def _log_stats(bot_id: str) -> dict[str, Any]:
    p = _log_path(bot_id)
    total = 0
    for cand in [p] + [p.with_name(p.name + f".{i}")
                        for i in range(1, LOG_ROTATE_FILES + 1)]:
        try:
            if cand.exists():
                total += cand.stat().st_size
        except OSError:
            pass
    log = tail_logs(bot_id, lines=5000)
    lines = [] if log == "No logs yet." else log.splitlines()
    errors = [ln for ln in lines if any(h in ln.lower() for h in _ERROR_HINTS)]
    return {"size": total, "lines": len(lines), "errors": len(errors),
            "last_error": errors[-1] if errors else ""}


_TUNNEL_URL_RE = re.compile(
    r"https://[A-Za-z0-9][A-Za-z0-9-]*\.trycloudflare\.com")


def _extract_tunnel_url(bot_id: str) -> str:
    log = tail_logs(bot_id, lines=500)
    found = _TUNNEL_URL_RE.findall(log)
    return found[-1] if found else ""


def _mask_env_value(key: str, value: Any) -> str:
    v = str(value or "")
    if not v:
        return "(empty)"
    upper = str(key).upper()
    if any(x in upper for x in ("TOKEN", "SECRET", "PASSWORD", "PASSWD",
                                 "API_KEY", "PRIVATE")):
        return "•" * min(len(v), 12)
    if len(v) > 4:
        return "••••" + v[-4:]
    return "•" * len(v)


def _env_warnings(envs: dict[str, str]) -> list[str]:
    out = []
    for k, v in sorted(envs.items()):
        if not str(v or ""):
            out.append(f"<code>{esc(k)}</code> empty hai")
        elif str(v) != str(v).strip():
            out.append(f"<code>{esc(k)}</code> value ke aage/peeche spaces hain")
    return out[:10]


def _utc_to_ist(hm: str) -> str:
    try:
        hh, mn = (int(x) for x in hm.split(":"))
    except Exception:
        return hm
    total = (hh * 60 + mn + 330) % 1440
    return f"{total // 60:02d}:{total % 60:02d}"


def parse_daily_restart_input(text: str) -> Optional[tuple[str, str]]:

    val = str(text or "").strip().lower()
    is_ist = val.endswith("ist")
    val = re.sub(r"\s*(ist|utc)$", "", val).strip()
    mm = re.fullmatch(r"(\d{1,2}):(\d{2})", val)
    if not mm:
        return None
    hh, mn = int(mm.group(1)), int(mm.group(2))
    if not (0 <= hh < 24 and 0 <= mn < 60):
        return None
    if is_ist:
        total = (hh * 60 + mn - 330) % 1440
        utc = f"{total // 60:02d}:{total % 60:02d}"
        return utc, f"{hh:02d}:{mn:02d} IST = {utc} UTC"
    utc = f"{hh:02d}:{mn:02d}"
    return utc, f"{utc} UTC = {_utc_to_ist(utc)} IST"


_IMPORT_PYPI = {
    "telebot": "pyTelegramBotAPI", "telegram": "python-telegram-bot",
    "aiogram": "aiogram", "pyrogram": "pyrogram", "telethon": "telethon",
    "PIL": "Pillow", "cv2": "opencv-python", "bs4": "beautifulsoup4",
    "yaml": "PyYAML", "dotenv": "python-dotenv", "Crypto": "pycryptodome",
    "Cryptodome": "pycryptodomex", "sklearn": "scikit-learn", "skimage": "scikit-image",
    "dateutil": "python-dateutil", "OpenSSL": "pyOpenSSL", "MySQLdb": "mysqlclient",
    "psycopg2": "psycopg2-binary", "serial": "pyserial", "magic": "python-magic",
    "googleapiclient": "google-api-python-client", "nacl": "PyNaCl",
    "jose": "python-jose", "pkg_resources": "setuptools", "discord": "discord.py",
    "github": "PyGithub", "git": "GitPython", "cryptography": "cryptography",
    "requests": "requests", "aiohttp": "aiohttp", "httpx": "httpx",
    "flask": "flask", "fastapi": "fastapi", "psutil": "psutil",
    "redis": "redis", "motor": "motor", "pymongo": "pymongo",
    "numpy": "numpy", "pandas": "pandas", "matplotlib": "matplotlib",
    "firebase_admin": "firebase-admin", "jwt": "PyJWT",
    "sqlalchemy": "SQLAlchemy", "pydantic": "pydantic", "uvicorn": "uvicorn",
    "gunicorn": "gunicorn", "websockets": "websockets", "lxml": "lxml",
    "openpyxl": "openpyxl", "reportlab": "reportlab", "qrcode": "qrcode",
    "apscheduler": "APScheduler", "schedule": "schedule", "pytz": "pytz",
    "bs4": "beautifulsoup4", "fitz": "PyMuPDF", "docx": "python-docx",
    "pptx": "python-pptx", "selenium": "selenium", "playwright": "playwright",
    "stripe": "stripe", "razorpay": "razorpay", "gspread": "gspread",
}


def scan_imports(root: Path) -> set[str]:
    import ast
    found: set[str] = set()
    if not root.is_dir():
        return found
    for f in root.rglob("*.py"):
        try:
            rel_parts = f.relative_to(root).parts
        except ValueError:
            continue
        if any(p in {".venv", "__pycache__", ".git", "node_modules"} for p in rel_parts):
            continue
        try:
            if f.stat().st_size > 2 * 1024 * 1024:
                continue
            tree = ast.parse(f.read_text(errors="ignore"))
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    for a in n.names:
                        found.add(a.name.split(".")[0])
                elif isinstance(n, ast.ImportFrom):
                    if n.level == 0 and n.module:
                        found.add(n.module.split(".")[0])
        except Exception:
            pass
    return found


def missing_imports(root: Path, venv_py: Path) -> list[str]:
    stdlib = set(getattr(sys, "stdlib_module_names", set()))
    skip = stdlib | {"__future__", ""}
    if root.is_dir():
        for p in root.rglob("*.py"):
            try:
                rel_parts = p.relative_to(root).parts
            except ValueError:
                continue
            if any(x in {".venv", "__pycache__", ".git", "node_modules"} for x in rel_parts):
                continue
            skip.add(p.stem)
    imports = sorted(scan_imports(root) - skip)
    if not imports:
        return []


    probe = (
        "import importlib.util, sys\n"
        "missing = []\n"
        "for name in sys.argv[1:]:\n"
        "    try:\n"
        "        if importlib.util.find_spec(name) is None:\n"
        "            missing.append(name)\n"
        "    except Exception:\n"
        "        missing.append(name)\n"
        "print(','.join(missing))\n"
    )
    try:
        r = subprocess.run([str(venv_py), "-c", probe, *imports],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            return [_IMPORT_PYPI.get(i, i) for i in imports]
        found_missing = [x for x in r.stdout.strip().split(",") if x]
        return [_IMPORT_PYPI.get(i, i) for i in found_missing]
    except Exception:
        return [_IMPORT_PYPI.get(i, i) for i in imports]


def _base_child_env(bot: dict[str, Any]) -> dict[str, str]:
    bid = str(bot.get("id", ""))
    if not re.fullmatch(r"[a-f0-9]{10}", bid):
        raise ValueError("Invalid bot ID for sandbox")
    private_root = SANDBOX_DIR / bid
    private_home = private_root / "home"
    private_tmp = private_root / "tmp"
    private_home.mkdir(parents=True, exist_ok=True, mode=0o700)
    private_tmp.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(private_root, 0o700)
        os.chmod(private_home, 0o700)
        os.chmod(private_tmp, 0o700)
    except OSError:
        pass
    env = {k: v for k, v in os.environ.items()
           if k in {"PATH", "LANG", "LC_ALL", "SYSTEMROOT"}}
    env.update({"HOME": str(private_home), "TMPDIR": str(private_tmp),
                "TMP": str(private_tmp), "TEMP": str(private_tmp),
                "XDG_CACHE_HOME": str(private_home / ".cache"),
                "PYTHONUNBUFFERED": "1", "PYTHONDONTWRITEBYTECODE": "1",
                "PIP_DISABLE_PIP_VERSION_CHECK": "1"})
    custom = decrypt_obj(bot.get("env_enc", ""))
    for k, v in custom.items():
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", k) and k not in BLOCKED_ENV:
            env[k] = str(v)
    return env


def _venv_python(root: Path) -> Path:
    return root / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def ensure_venv(bot_id: str, timeout: int = 3600) -> tuple[bool, str]:
    root = project_dir(bot_id)
    py = _venv_python(root)
    if py.exists() and (root / ".venv" / "pyvenv.cfg").exists():
        return True, "venv ready"
    if (root / ".venv").exists():


        shutil.rmtree(root / ".venv", ignore_errors=True)
    try:
        p = subprocess.run([sys.executable, "-m", "venv", str(root / ".venv")],
                           cwd=root, capture_output=True, text=True, timeout=timeout)
        if p.returncode:
            return False, (p.stderr or p.stdout)[-3800:]
        return True, "venv created"
    except Exception as exc:
        return False, str(exc)


def _deps_signature(root: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    req = find_requirements(root)
    if req is not None:
        try:
            h.update(req.read_bytes())
        except OSError:
            pass
    h.update(",".join(sorted(scan_imports(root))).encode())
    h.update(sys.version.encode())
    return h.hexdigest()


def _pip_tail(out: str, limit: int = 2500) -> str:

    lines = [ln for ln in out.splitlines()
             if not ln.strip().startswith(("Downloading", "Collecting", "Using cached"))]
    text = "\n".join(lines).strip()
    return text[-limit:] if text else out.strip()[-limit:]


def install_requirements(bot_id: str, packages: Optional[list[str]] = None) -> tuple[bool, str]:
    root = project_dir(bot_id)
    ok, msg = ensure_venv(bot_id)
    if not ok:
        return False, msg
    py = _venv_python(root)
    bot = get_bot(bot_id) or {}

    sig = _deps_signature(root)
    if not packages and bot.get("deps_signature") == sig:
        return True, "Dependencies cached (koi change nahi)."

    pip = [str(py), "-m", "pip", "install", "--disable-pip-version-check"]
    installed_any = False

    if packages:
        for item in packages:
            if not re.fullmatch(
                    r"[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?"
                    r"(?:(?:[<>=!~]=?|===)[A-Za-z0-9*_.+!-]+"
                    r"(?:,(?:[<>=!~]=?|===)[A-Za-z0-9*_.+!-]+)*)?", item):
                return False, f"Invalid package spec: {item}"
        try:
            p = subprocess.run(pip + packages, cwd=root, capture_output=True, text=True, timeout=7200)
            out = (p.stdout + "\n" + p.stderr).strip()
            if p.returncode != 0:
                return False, "pip install fail ho gaya:\n" + _pip_tail(out)
            mutate_bot(bot_id, deps_signature=_deps_signature(root))
            return True, _pip_tail(out) or "Installed"
        except subprocess.TimeoutExpired:
            return False, "pip timed out (bahut der lag gayi)."
        except Exception as exc:
            return False, str(exc)

    req = find_requirements(root)
    if req is not None:
        try:
            p = subprocess.run(pip + ["-r", str(req)], cwd=root, capture_output=True, text=True, timeout=7200)
            installed_any = True
            if p.returncode != 0:
                write_log(bot_id, "requirements.txt install failed")
                return False, "requirements.txt install fail:\n" + _pip_tail(p.stdout + "\n" + p.stderr)
        except subprocess.TimeoutExpired:
            return False, "pip install -r timed out."
        except Exception as exc:
            return False, str(exc)

    try:
        miss = missing_imports(root, py)
        if miss:
            write_log(bot_id, f"auto-pip: {', '.join(miss[:50])}")
            p = subprocess.run(pip + miss, cwd=root, capture_output=True, text=True, timeout=7200)
            installed_any = True
            if p.returncode != 0:
                return False, f"Auto-pip fail ({', '.join(miss[:10])}):\n" + _pip_tail(p.stdout + "\n" + p.stderr)
    except Exception as exc:
        write_log(bot_id, f"auto-pip error: {exc}")

    if not installed_any:
        mutate_bot(bot_id, deps_signature=sig)
        return True, "No requirements found (koi package nahi chahiye)."
    mutate_bot(bot_id, deps_signature=_deps_signature(root))
    write_log(bot_id, "Dependencies OK")
    return True, "Dependencies installed ✅"


_PKG_NAME_RE = re.compile(r"[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?")


def pip_list_packages(bot_id: str) -> tuple[bool, str]:
    root = project_dir(bot_id)
    py = _venv_python(root)
    if not py.exists():
        return False, "venv abhi bana nahi hai — pehle bot ek baar Start karo."
    try:
        p = subprocess.run([str(py), "-m", "pip", "list", "--format=freeze",
                            "--disable-pip-version-check"],
                           cwd=root, capture_output=True, text=True, timeout=120)
        out = (p.stdout or "").strip()
        if p.returncode != 0:
            return False, _pip_tail((p.stdout or "") + "\n" + (p.stderr or ""))
        lines = [ln for ln in out.splitlines() if ln.strip()]
        shown = lines[:80]
        text = "\n".join(shown) if shown else "(koi package installed nahi)"
        if len(lines) > 80:
            text += f"\n... aur {len(lines) - 80} packages"
        return True, f"Total {len(lines)} packages\n\n{text}"
    except subprocess.TimeoutExpired:
        return False, "pip list timed out."
    except Exception as exc:
        return False, str(exc)


def pip_uninstall(bot_id: str, packages: list[str]) -> tuple[bool, str]:
    root = project_dir(bot_id)
    py = _venv_python(root)
    if not py.exists():
        return False, "venv abhi bana nahi hai — pehle bot ek baar Start karo."
    for item in packages:
        if not _PKG_NAME_RE.fullmatch(item):
            return False, f"Invalid package naam: {item}"
    try:
        p = subprocess.run([str(py), "-m", "pip", "uninstall", "-y",
                            "--disable-pip-version-check"] + packages,
                           cwd=root, capture_output=True, text=True, timeout=600)
        out = _pip_tail((p.stdout or "") + "\n" + (p.stderr or ""))
        if p.returncode != 0:
            return False, "pip uninstall fail:\n" + out
        mutate_bot(bot_id, deps_signature="")
        return True, out or "Uninstalled"
    except subprocess.TimeoutExpired:
        return False, "pip uninstall timed out."
    except Exception as exc:
        return False, str(exc)


def install_node_requirements(bot_id: str) -> tuple[bool, str]:
    root = project_dir(bot_id)
    pkg = root / "package.json"
    if not pkg.is_file():
        return True, "No package.json"


    import hashlib
    pkg_hash = hashlib.sha256(pkg.read_bytes()).hexdigest()
    hash_file = root / "node_modules" / ".panel_pkg_hash"
    if (root / "node_modules").exists() and hash_file.is_file():
        try:
            if hash_file.read_text().strip() == pkg_hash:
                return True, "node_modules cached"
        except OSError:
            pass
    npm = shutil.which("npm")
    if not npm:
        return False, "npm not installed"
    try:
        p = subprocess.run([npm, "install", "--omit=dev", "--no-audit", "--no-fund"],
                           cwd=root, capture_output=True, text=True, timeout=3600)
        out = (p.stdout + "\n" + p.stderr).strip()
        write_log(bot_id, "npm install: " + ("OK" if p.returncode == 0 else "FAILED"))
        if p.returncode == 0:
            try:
                hash_file.parent.mkdir(parents=True, exist_ok=True)
                hash_file.write_text(pkg_hash)
            except OSError:
                pass
        return p.returncode == 0, out[-3800:] or ("Installed" if p.returncode == 0 else "npm failed")
    except subprocess.TimeoutExpired:
        return False, "npm timed out"
    except Exception as exc:
        return False, str(exc)


def _command_for(bot: dict[str, Any]) -> list[str]:
    root = project_dir(bot["id"])
    entry = safe_project_path(root, bot.get("entry", "main.py"))
    if not entry.is_file():
        raise FileNotFoundError(
            f"Entry file nahi mili: {bot.get('entry', 'main.py')} — "
            "✏️ Edit → 🎯 Set Entry se sahi file select karo."
        )
    ext = entry.suffix.lower()
    if ext == ".py":
        py = _venv_python(root)
        return [str(py if py.exists() else Path(sys.executable)), str(entry)]
    if ext in {".js", ".mjs", ".cjs"}:
        node = shutil.which("node")
        if not node:
            raise RuntimeError("Node.js not installed")
        return [node, str(entry)]
    raise RuntimeError("Entry must be .py / .js / .mjs / .cjs")


def _get_bot_lock(bot_id: str) -> threading.RLock:
    with _BOT_LOCKS_GUARD:
        lock = _BOT_LOCKS.get(bot_id)
        if lock is None:
            lock = threading.RLock()
            _BOT_LOCKS[bot_id] = lock
        return lock


def _bot_busy(bot_id: str) -> bool:

    lock = _get_bot_lock(bot_id)
    acquired = lock.acquire(blocking=False)
    if acquired:
        lock.release()
        return False
    return True


def _terminate(proc: Any, grace_seconds: float = 5.0) -> None:


    if not proc or proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            proc.terminate()
        else:
            os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.terminate()
        except Exception:
            pass
    deadline = time.time() + grace_seconds
    while time.time() < deadline:
        if proc.poll() is not None:
            return
        time.sleep(0.2)
    try:
        if os.name == "nt":
            proc.kill()
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except Exception:
            pass

    try:
        proc.wait(timeout=3)
    except Exception:
        pass


def stop_process(bot_id: str, stop_tunnel: bool = True) -> str:
    lock = _get_bot_lock(bot_id)
    if not lock.acquire(timeout=10):
        return "⏳ Operation in progress hai, thodi der baad try karo."
    try:
        with _proc_lock:
            state = RUNNING.pop(bot_id, None)
        if not state:
            return "Already stopped (pehle se band hai)."
        proc = state.get("proc")
        tunnel = state.get("tunnel")
        was_running = bool(proc and proc.poll() is None)
        _terminate(proc)
        if stop_tunnel and tunnel:
            _terminate(tunnel, grace_seconds=2.0)
            tunnel = None
        if tunnel and tunnel.poll() is None:


            with _proc_lock:
                RUNNING[bot_id] = {"proc": None, "started": state.get("started", time.time()),
                                   "tunnel": tunnel}
        RETRY_AT.pop(bot_id, None)
        _CPU_SAMPLES.pop(bot_id, None)
        _LAST_DISK_CHECK.pop(bot_id, None)
        if proc:
            _PSUTIL_PROCS.pop(proc.pid, None)
        if was_running:
            b = get_bot(bot_id) or {}
            audit("stop", _safe_int(b.get("owner", 0)), bot_id, f"name={b.get('name', '')}")
            return "Stopped ⏹"
        return "Already stopped (pehle se band hai)."
    finally:
        lock.release()


def start_process(bot_id: str, manual: bool = True,
                  wait_lock: bool = True) -> tuple[bool, str]:
    lock = _get_bot_lock(bot_id)
    if wait_lock:
        lock.acquire()
    elif not lock.acquire(blocking=False):
        return False, "⏳ Operation in progress hai (start/restart chal raha hai)."
    try:
        return _start_process_locked(bot_id, manual=manual)
    finally:
        lock.release()


def _start_process_locked(bot_id: str, manual: bool = True) -> tuple[bool, str]:
    bot = get_bot(bot_id)
    if not bot:
        return False, "Bot not found"
    root = project_dir(bot_id)
    if not root.exists():
        return False, "Project folder missing"
    with _proc_lock:
        ex = RUNNING.get(bot_id)
        if ex and ex.get("proc") and ex["proc"].poll() is None:
            return True, "Already running 🟢 (pehle se chal raha hai)."
    try:
        my_token = _extract_env_token(bot_id) or (_scan_hardcoded_token(bot_id) or "")
        if my_token:
            dup = _find_duplicate_token(bot["owner"], bot_id, my_token)
            if dup:
                dup_bot = get_bot(dup)
                return False, (
                    f"Duplicate BOT_TOKEN — same as '{dup_bot['name'] if dup_bot else dup}'\n"
                    f"Telegram 409 Conflict dega. Dusra token use karo ya pehle wala bot band/delete karo."
                )

        ext = Path(bot.get("entry", "main.py")).suffix.lower()
        if ext == ".py":
            ok, msg = install_requirements(bot_id)
            if not ok:
                return False, "Dependency setup failed:\n" + msg
        elif ext in {".js", ".mjs", ".cjs"}:
            ok, msg = install_node_requirements(bot_id)
            if not ok:
                return False, "Node dependency setup failed:\n" + msg
        cmd = _command_for(bot)
        log = _log_path(bot_id)
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("ab") as fh:
            proc = subprocess.Popen(
                cmd, cwd=root, env=_base_child_env(bot),
                stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
                start_new_session=(os.name != "nt"),
                creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0),
            )
        if os.name != "nt":
            try:
                os.setpriority(os.PRIO_PROCESS, proc.pid, 10)
            except Exception:
                pass
        if psutil:
            try:
                p = psutil.Process(proc.pid)
                p.cpu_percent(interval=None)
                _PSUTIL_PROCS[proc.pid] = p
            except Exception:
                pass
        with _proc_lock:
            prev = RUNNING.get(bot_id, {})
            RUNNING[bot_id] = {"proc": proc, "started": time.time(), "tunnel": prev.get("tunnel")}
        mutate_bot(bot_id, desired_running=True, last_interval_restart=int(time.time()),
                   resource_killed=False)
        RETRY_AT.pop(bot_id, None)
        write_log(bot_id, f"Process started pid={proc.pid}")
        audit("start", _safe_int(bot.get("owner", 0)), bot_id, f"name={bot.get('name', '')}")
        return True, f"Started 🟢 (PID {proc.pid})"
    except Exception as exc:
        write_log(bot_id, f"Start failed: {exc}")
        if manual:
            mutate_bot(bot_id, desired_running=False)
        return False, str(exc)


def restart_process(bot_id: str) -> tuple[bool, str]:


    lock = _get_bot_lock(bot_id)
    with lock:
        b = get_bot(bot_id)
        if not b:
            return False, "Bot not found"
        was_running = is_running(bot_id)
        stop_process(bot_id, stop_tunnel=False)


        time.sleep(1.0 if was_running else 0.2)


        mutate_bot(bot_id, failed_state=False, failed_reason="",
                   recent_crashes=[],
                   restart_count=_safe_int(b.get("restart_count", 0)) + 1)
        ok, msg = start_process(bot_id)
        if ok:
            audit("restart", _safe_int(b.get("owner", 0)), bot_id,
                  f"name={b.get('name', '')}")
            msg = msg.replace("Started", "Restarted", 1)
        return ok, msg


def project_files(bot_id: str) -> list[Path]:
    root = project_dir(bot_id)
    if not root.is_dir():
        return []
    skip = {".venv", ".git", "__pycache__", "node_modules"}
    out: list[Path] = []
    for p in root.rglob("*"):
        if not p.is_file() or p.is_symlink():
            continue
        if any(part in skip for part in p.relative_to(root).parts):
            continue


        if p.name.startswith(".hosting.log") or p.name == ".env" or (
                p.name.startswith(".env.") and p.name != ".env.example"):
            continue
        out.append(p)
    return sorted(out, key=lambda p: str(p.relative_to(root)))


def make_backup(bot_id: str) -> bytes:
    root = project_dir(bot_id)
    bot = get_bot(bot_id) or {}
    buf = io.BytesIO()
    total = 0
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in project_files(bot_id):
            if p.relative_to(root).as_posix() == "bot_meta.json":
                continue
            total += p.stat().st_size
            if MAX_BACKUP_MEM and total > MAX_BACKUP_MEM:
                raise ValueError(
                    f"Backup bahut bada hai (>{MAX_BACKUP_MEM // (1024 * 1024)} MB). "
                    "Badi files hata kar try karo."
                )
            zf.write(p, p.relative_to(root).as_posix())
        meta = {
            "id": bot.get("id"),
            "name": bot.get("name"),
            "entry": bot.get("entry"),
            "env_enc": bot.get("env_enc", ""),
            "restart_interval": bot.get("restart_interval", 0),
            "auto_restart": bot.get("auto_restart", True),
            "daily_restart": bot.get("daily_restart", ""),
            "github_url": bot.get("github_url", ""),
            "github_branch": bot.get("github_branch", ""),
        }
        zf.writestr("bot_meta.json", json.dumps(meta, indent=2))
    raw = buf.getvalue()

    with zipfile.ZipFile(io.BytesIO(raw)) as check:
        bad = check.testzip()
        if bad:
            raise ValueError(f"Backup integrity check fail: {bad}")
    return raw


def restore_backup(bot_id: str, raw: bytes) -> int:

    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            bad = zf.testzip()
            if bad:
                raise ValueError(f"Backup ZIP corrupt hai (bad file: {bad}).")
            names = [n for n in zf.namelist() if not n.endswith("/")]
            if not names:
                raise ValueError("Backup ZIP empty hai.")
            has_code = any(n.lower().endswith((".py", ".js", ".mjs", ".cjs"))
                           for n in names)
            if not has_code:
                raise ValueError("Backup mein koi .py/.js file nahi mili — sahi backup bhejo.")
    except zipfile.BadZipFile:
        raise ValueError("Yeh valid ZIP backup nahi hai.")


    lock = _get_bot_lock(bot_id)
    if not lock.acquire(timeout=30):
        raise ValueError("Bot par ek operation chal raha hai, thodi der baad restore karo.")
    try:
        return _restore_backup_locked(bot_id, raw)
    finally:
        lock.release()


def _restore_backup_locked(bot_id: str, raw: bytes) -> int:
    mutate_bot(bot_id, desired_running=False)
    stop_process(bot_id)
    root = project_dir(bot_id)
    root.mkdir(parents=True, exist_ok=True)
    temp = Path(tempfile.mkdtemp(prefix="restore-", dir=str(PROJECTS_DIR)))
    try:
        count = safe_extract_zip(raw, temp)
        flatten_single_folder(temp)
        for p in list(root.iterdir()):
            if p.name in {".venv", ".hosting.log"}:
                continue
            if p.is_dir():
                shutil.rmtree(p, ignore_errors=True)
            else:
                p.unlink(missing_ok=True)
        for p in temp.rglob("*"):
            if p.is_file():
                dest = safe_project_path(root, p.relative_to(temp).as_posix(), allow_env=True)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dest)
        meta_path = root / "bot_meta.json"
        changes: dict[str, Any] = {"entry": detect_entry(root), "desired_running": False,
                                    "deps_signature": ""}
        if meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text())
                if isinstance(meta.get("env_enc"), str) and meta.get("env_enc"):
                    decrypt_obj(meta["env_enc"])
                    changes["env_enc"] = meta["env_enc"]
                elif isinstance(meta.get("env"), dict):
                    changes["env_enc"] = encrypt_obj(meta["env"])
                if isinstance(meta.get("name"), str):
                    changes["name"] = meta["name"][:200]
                if isinstance(meta.get("restart_interval"), int):
                    changes["restart_interval"] = max(0, meta["restart_interval"])
                if isinstance(meta.get("auto_restart"), bool):
                    changes["auto_restart"] = meta["auto_restart"]
                if isinstance(meta.get("daily_restart"), str):
                    changes["daily_restart"] = meta["daily_restart"]
                if isinstance(meta.get("github_url"), str) and parse_github_url(meta["github_url"]):
                    changes["github_url"] = meta["github_url"][:300]
                if isinstance(meta.get("github_branch"), str):
                    changes["github_branch"] = meta["github_branch"][:100]
                if isinstance(meta.get("entry"), str):
                    try:
                        entry_target = safe_project_path(root, meta["entry"])
                        if entry_target.is_file():
                            changes["entry"] = entry_target.relative_to(root).as_posix()
                    except ValueError:
                        pass
                meta_path.unlink()
            except Exception:
                pass
        _import_env_from_project(bot_id)
        mutate_bot(bot_id, **changes)
        b = get_bot(bot_id) or {}
        audit("restore", _safe_int(b.get("owner", 0)), bot_id, f"files={count}")
        return count
    finally:
        shutil.rmtree(temp, ignore_errors=True)


def clone_bot(uid: int, bot_id: str) -> Optional[dict[str, Any]]:
    b = owned_bot(uid, bot_id)
    if not b:
        return None
    if MAX_BOTS_PER_USER and len(user_bots(uid)) >= MAX_BOTS_PER_USER:
        raise ValueError(f"Bot limit ho gaya hai ({MAX_BOTS_PER_USER} bots).")
    for _ in range(20):
        new_id = os.urandom(5).hex()
        dst = project_dir(new_id)
        if not dst.exists() and get_bot(new_id) is None:
            break
    src = project_dir(bot_id)
    dst.mkdir(parents=True, mode=0o700)
    for p in project_files(bot_id):
        rel = p.relative_to(src)
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, target)
    now = int(time.time())
    new_rec = {**b,
        "id": new_id, "name": (str(b.get("name", "My Bot")) + " (copy)")[:200],
        "created": now, "desired_running": False,
        "restart_count": 0, "last_interval_restart": now,
        "last_daily_restart": 0,
        "deps_signature": "",
        "recent_crashes": [], "failed_state": False, "failed_reason": "",
    }
    data = db_load()
    data["bots"][new_id] = new_rec
    db_save(data)
    audit("clone", uid, new_id, f"from={bot_id} name={new_rec['name']}")
    return new_rec


def parse_github_url(text: str) -> Optional[tuple[str, str, Optional[str]]]:


    m = re.fullmatch(
        r"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?"
        r"(?:@([A-Za-z0-9][A-Za-z0-9._/-]*))?",
        text.strip(),
    )
    if not m:
        return None
    owner, repo, branch = m.group(1), m.group(2), m.group(3)
    if owner in {".", ".."} or repo in {".", ".."} or ".." in owner or ".." in repo:
        return None
    if branch and (".." in branch or "//" in branch or branch.endswith("/")
                   or branch.endswith(".") or branch.endswith(".lock")):
        return None
    return owner, repo, branch


def clone_public_github(url: str, dest: Path, token: Optional[str] = None) -> tuple[bool, str]:
    parsed = parse_github_url(url)
    if not parsed:
        return False, (
            "Sirf GitHub HTTPS URL chalega, jaise:\n"
            "https://github.com/user/repo\n"
            "Branch ke liye: https://github.com/user/repo@branch-name"
        )
    owner, repo, branch = parsed
    clean = f"https://github.com/{owner}/{repo}.git"
    git = shutil.which("git")
    if not git:
        return False, "Server par git installed nahi hai."


    env = {k: v for k, v in os.environ.items()
           if k in {"PATH", "HOME", "LANG", "LC_ALL", "SYSTEMROOT", "TMPDIR"}}
    env["GIT_TERMINAL_PROMPT"] = "0"
    askpass_dir = None
    try:
        if token:
            askpass_dir = Path(tempfile.mkdtemp(prefix="git-askpass-", dir=str(DATA_DIR)))
            askpass = askpass_dir / "askpass.py"
            askpass.write_text(
                "#!/usr/bin/env python3\nimport os,sys\np=sys.argv[1].lower() if len(sys.argv)>1 else ''\n"
                "print(os.environ.get('GITHUB_TOKEN','') if 'password' in p else 'x-access-token')\n",
                encoding="utf-8",
            )
            os.chmod(askpass, 0o700)
            env.update({"GIT_ASKPASS": str(askpass), "GIT_TERMINAL_PROMPT": "0", "GITHUB_TOKEN": token})
        cmd = [git, "clone", "--depth", "1"]
        if branch:
            cmd += ["--branch", branch]
        cmd += [clean, str(dest)]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800, env=env)
        if p.returncode:
            err = (p.stderr or p.stdout).replace(token or "\0", "[REDACTED]")
            low = err.lower()


            if branch and ("remote branch" in low or "not found in upstream" in low):
                return False, f"Branch '{branch}' nahi mili. Branch name check karo."
            if "repository not found" in low or "not found" in low:
                return False, (
                    f"Repo nahi mila: {owner}/{repo}\n"
                    "URL check karo. Private repo hai toh pehle /token se GitHub token set karo."
                )
            if "authentication" in low or "permission denied" in low or "403" in low:
                return False, (
                    "GitHub authentication fail. Private repo ke liye /token se "
                    "sahi personal access token set karo."
                )
            return False, err[-2000:]
        return True, "Cloned"
    except subprocess.TimeoutExpired:
        return False, "git clone timeout (repo bahut bada ya network slow)."
    except Exception as exc:
        return False, str(exc)
    finally:
        env.pop("GITHUB_TOKEN", None)
        if askpass_dir:
            shutil.rmtree(askpass_dir, ignore_errors=True)


def update_from_github(bot_id: str, uid: int = 0) -> tuple[bool, str]:


    b = get_bot(bot_id)
    if not b:
        return False, "Bot not found"
    url = str(b.get("github_url") or "").strip()
    branch = str(b.get("github_branch") or "").strip()
    if not url:
        return False, "Yeh bot GitHub se nahi aaya hai — update available nahi."
    full_url = url + (f"@{branch}" if branch else "")
    token = get_github_token(_safe_int(b.get("owner", 0))) or None
    tmp = Path(tempfile.mkdtemp(prefix="ghupdate-", dir=str(PROJECTS_DIR)))
    try:
        ok, msg = clone_public_github(full_url, tmp / "repo", token=token)
        if not ok:
            return False, msg
        repo = tmp / "repo"

        copied = 0
        copied_bytes = 0
        for p in repo.rglob("*"):
            if p.is_dir() or p.is_symlink():
                continue
            if any(x in {".git", ".venv", "__pycache__", "node_modules"}
                   for x in p.relative_to(repo).parts):
                continue
            copied += 1
            copied_bytes += p.stat().st_size
            if MAX_FILES and copied > MAX_FILES:
                return False, f"Repo mein bahut zyada files hain (>{MAX_FILES})."
            if MAX_EXTRACTED and copied_bytes > MAX_EXTRACTED:
                return False, "Repo bahut bada hai."
        if not _entry_candidates(repo):
            return False, "Repo mein koi .py/.js bot file nahi mili — update cancel."
        flatten_single_folder(repo)
        lock = _get_bot_lock(bot_id)
        if not lock.acquire(timeout=30):
            return False, "Bot par ek operation chal raha hai, thodi der baad try karo."
        try:
            was_running = is_running(bot_id)
            if was_running:
                mutate_bot(bot_id, desired_running=False)
                stop_process(bot_id, stop_tunnel=False)
            root = project_dir(bot_id)
            root.mkdir(parents=True, exist_ok=True)
            for p in list(root.iterdir()):
                if p.name in {".venv"} or p.name.startswith(".hosting.log") \
                        or p.name.startswith(".env"):
                    continue
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    p.unlink(missing_ok=True)
            count = 0
            for p in repo.rglob("*"):
                if p.is_dir() or p.is_symlink():
                    continue
                rel = p.relative_to(repo)
                if any(x in {".git", ".venv", "__pycache__", "node_modules"}
                       for x in rel.parts):
                    continue
                if rel.name.startswith(".env") or rel.name == "bot_meta.json":
                    continue
                dest = safe_project_path(root, rel.as_posix(), allow_env=True)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dest)
                count += 1
            entry = detect_entry(root)
            mutate_bot(bot_id, entry=entry, deps_signature="",
                       github_updated_at=int(time.time()))
            _invalidate_disk_cache(bot_id)
            audit("github_update", uid or _safe_int(b.get("owner", 0)),
                  bot_id, f"files={count} entry={entry}")
            restarted = ""
            if was_running:
                ok2, msg2 = start_process(bot_id, manual=False)
                restarted = ("\n🟢 Bot wapas start ho gaya." if ok2
                             else f"\n⚠️ Update ho gaya par start fail: {msg2}")
            return True, (f"{count} files update hue · Entry: {entry}"
                          f"{restarted}")
        finally:
            lock.release()
    except Exception as exc:
        return False, str(exc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _format_bytes(n: float) -> str:
    try:
        x = float(n)
    except (TypeError, ValueError):
        x = 0.0
    if x != x or x in (float("inf"), float("-inf")) or x < 0:
        x = 0.0
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if x < 1024 or unit == "TB":
            return f"{x:.1f} {unit}"
        x /= 1024
    return f"{x:.1f} TB"


def _invalidate_disk_cache(bot_id: str) -> None:
    _DISK_CACHE.pop(bot_id, None)


def _bot_disk_usage_mb(bot_id: str, use_cache: bool = True) -> float:


    now = time.time()
    if use_cache:
        hit = _DISK_CACHE.get(bot_id)
        if hit and now - hit[0] < 120:
            return hit[1]
    try:
        root = project_dir(bot_id)
        if not root.exists():
            return 0.0
        total = 0
        for p in root.rglob("*"):
            if p.is_file() and not p.is_symlink():
                try:
                    total += p.stat().st_size
                except OSError:
                    pass
        mb = total / (1024 * 1024)
        _DISK_CACHE[bot_id] = (now, mb)
        return mb
    except Exception:
        return 0.0


def esc(v: Any) -> str:
    return str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def _parse_env_file(content: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", k) and k not in BLOCKED_ENV and len(v) <= 4000:
            out[k] = v
    return out


def parse_env_bulk(text: str) -> tuple[dict[str, str], list[str]]:


    parsed: dict[str, str] = {}
    skipped: list[str] = []
    seen: set[str] = set()
    for idx, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            skipped.append(f"Line {idx}: '=' nahi hai — KEY=VALUE format chahiye")
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", k):
            skipped.append(f"Line {idx}: invalid naam '{k[:30]}' (letters/digits/_ hi chalenge)")
            continue
        if k in BLOCKED_ENV:
            skipped.append(f"Line {idx}: '{k}' reserved hai, set nahi ho sakta")
            continue
        if len(v) > 4000:
            skipped.append(f"Line {idx}: '{k}' ki value bahut lambi hai (>4000 chars)")
            continue
        if k in seen:
            skipped.append(f"Line {idx}: '{k}' duplicate tha — nayi value use hogi")
        seen.add(k)
        parsed[k] = v
    return parsed, skipped


def _import_env_from_project(bot_id: str) -> int:
    try:
        root = project_dir(bot_id)


        env_files: list[Path] = []
        for name in (".env", ".env.local", ".env.production", ".env.development"):
            p = root / name
            if p.is_file():
                env_files.append(p)
        if not env_files:
            return 0
        parsed: dict[str, str] = {}
        for p in env_files:
            try:
                content = p.read_text(errors="ignore")
                parsed.update(_parse_env_file(content))
            except Exception:
                continue
        if not parsed:
            return 0
        b = get_bot(bot_id)
        if not b:
            return 0
        envs = decrypt_obj(b.get("env_enc", ""))
        envs.update(parsed)
        mutate_bot(bot_id, env_enc=encrypt_obj(envs), env_changed_at=int(time.time()))
        for p in env_files:
            try:
                p.unlink()
            except Exception:
                pass
        write_log(bot_id, f".env auto-imported: {len(parsed)} vars from {len(env_files)} file(s)")
        return len(parsed)
    except Exception:
        return 0


def _do_auto_backup() -> None:
    if not BACKUP_CHANNEL:
        return
    target = None
    try:
        fd, name = tempfile.mkstemp(prefix="panel_backup_", suffix=".zip", dir=str(DATA_DIR))
        os.close(fd)
        target = Path(name)
        snapshot = db_load()
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            if DB_FILE.exists():
                zf.write(DB_FILE, arcname="hosting_db.json")
            if KEY_FILE.exists():
                zf.write(KEY_FILE, arcname="master.key")
            for bid, record in snapshot.get("bots", {}).items():
                if not isinstance(record, dict) or not re.fullmatch(r"[a-f0-9]{10}", str(bid)):
                    continue
                root = project_dir(bid)
                if not root.exists():
                    continue
                for src in project_files(bid):
                    rel = src.relative_to(root).as_posix()
                    zf.write(src, arcname=f"bots/{bid}/project/{rel}")
                safe_meta = {k: record.get(k) for k in (
                    "id", "owner", "name", "source", "entry", "created", "desired_running",
                    "auto_restart", "restart_interval", "restart_count", "deps_signature",
                    "daily_restart", "last_daily_restart")}
                zf.writestr(f"bots/{bid}/record.json", json.dumps(safe_meta, indent=2))
        with zipfile.ZipFile(target, "r") as check_zip:
            bad_member = check_zip.testzip()
            if bad_member:
                raise ValueError(f"Backup integrity check failed: {bad_member}")
        size = target.stat().st_size
        with target.open("rb") as fh:
            bot.send_document(BACKUP_CHANNEL, fh,
                caption=(f"💾 {premium_label('Panel Backup')} · {_format_bytes(size)} · "
                         f"{len(snapshot.get('bots', {}))} bots · "
                         f"{time.strftime('%d %b %H:%M UTC', time.gmtime())}"),
                parse_mode="HTML", visible_file_name=f"backup_{time.strftime('%Y%m%d_%H%M')}.zip")
        print(f"[auto-backup] sent {_format_bytes(size)}", flush=True)
    except Exception as exc:
        print(f"[auto-backup] failed: {exc}", flush=True)
    finally:
        if target:
            target.unlink(missing_ok=True)


def _auto_backup_loop() -> None:
    if not BACKUP_CHANNEL:
        return
    time.sleep(60)
    while True:
        try:
            _do_auto_backup()
        except Exception as exc:
            print(f"[auto-backup] loop error: {exc}", flush=True)
        time.sleep(BACKUP_INTERVAL_HOURS * 3600)


def _check_bot_health(bot_id: str) -> Optional[str]:
    try:
        log = tail_logs(bot_id, lines=200)
        if log == "No logs yet.":
            return None
        log_lower = log.lower()

        if "401" in log and "unauthorized" in log_lower:
            return "❌ <b>401 Unauthorized</b> — BOT_TOKEN galat hai. @BotFather se naya token lo, 🔐 Env Vars mein update karo."
        if "409" in log and "conflict" in log_lower:
            return "⚠️ <b>409 Conflict</b> — Same token kahin aur bhi chal raha hai. Dusri jagah band karo ya token badlo."
        if "429" in log:
            return "⚠️ <b>429 Rate Limited</b> — Telegram throttling kar raha hai. Kuch minutes wait karo."
        if "modulenotfounderror" in log_lower:
            m = re.search(r"ModuleNotFoundError: No module named '([^']+)'", log)
            mod = m.group(1) if m else "unknown"
            return f"❌ <b>Missing module</b>: <code>{esc(mod)}</code> — 📦 Pip se install karo."
        if "syntaxerror" in log_lower:
            return "❌ <b>SyntaxError</b> — Python file mein syntax galti hai. Fix karke dobara upload karo, 📜 Logs mein line number milega."
        if "importerror" in log_lower:
            return "❌ <b>ImportError</b> — Module installed hai par import nahi ho raha. 📜 Logs check karo."
        if "permissionerror" in log_lower:
            return "⚠️ <b>PermissionError</b> — File access denied. Path/permissions check karo."
        if "connectionerror" in log_lower or "timeout" in log_lower:
            return "⚠️ <b>Connection error</b> — Network issue lagta hai. Usually auto-recover ho jata hai."
        return None
    except Exception:
        return None


def _send_crash_notification(bot_id: str, exit_code: int) -> None:
    try:
        b = get_bot(bot_id)
        if not b:
            return
        owner_uid = _safe_int(b.get("owner", 0))
        if not owner_uid:
            return
        if exit_code in (0, None):
            return
        tail = tail_logs(bot_id, lines=20)
        count = _safe_int(b.get("restart_count", 0))
        delay = min(60, 2 ** min(count + 1, 6))
        will_restart = bool(b.get("desired_running") and b.get("auto_restart", True)
                            and not b.get("failed_state"))
        restart_line = (f"⏱ {premium_label('Auto-restart')} in {delay}s "
                        f"(attempt #{count + 1})..." if will_restart
                        else "⏸ Auto-restart nahi hoga (band hai ya crash-loop lock hai). "
                             "Fix karke 🟢 Start dabao.")
        health = _check_bot_health(bot_id)
        health_line = f"\n💡 <b>{premium_label('Hint')}:</b> {health}\n" if health else ""
        crashes_24h = len([t for t in (b.get("recent_crashes") or [])
                           if isinstance(t, (int, float))
                           and time.time() - t < 86400])
        bot.send_message(
            owner_uid,
            premium_title("Bot Crashed!", "🚨") + "\n"
            f"🤖 {premium_label('Bot')}: <b>{esc(str(b.get('name', 'My Bot')))}</b>\n"
            f"🆔 {premium_label('ID')}: <code>{bot_id}</code>\n"
            f"💥 {premium_label('Exit code')}: <code>{exit_code}</code>\n"
            f"📉 {premium_label('Crashes 24h')}: {crashes_24h}\n"
            f"{health_line}\n"
            f"📜 <b>{premium_label('Last logs')}:</b>\n"
            f"<pre>{esc(tail[-1000:])}</pre>\n\n"
            f"{restart_line}",
            parse_mode="HTML",
        )
    except Exception:
        pass


def _proc_stats(proc: Any) -> tuple[float, float]:

    if not psutil or not proc:
        return 0.0, 0.0
    try:
        p = _PSUTIL_PROCS.get(proc.pid)
        if p is None:
            p = psutil.Process(proc.pid)
            p.cpu_percent(interval=None)
            _PSUTIL_PROCS[proc.pid] = p
        mem_mb = p.memory_info().rss / (1024 * 1024)
        cpu_pct = p.cpu_percent(interval=None)
        for child in p.children(recursive=True):
            try:
                mem_mb += child.memory_info().rss / (1024 * 1024)
                cpu_pct += child.cpu_percent(interval=None)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return mem_mb, cpu_pct
    except Exception:
        return 0.0, 0.0


def is_running(bot_id: str) -> bool:

    with _proc_lock:
        st = RUNNING.get(bot_id)
    proc = st.get("proc") if st else None
    return bool(proc and proc.poll() is None)


def _verify_started(bot_id: str, grace_sec: float = 1.5) -> bool:


    time.sleep(grace_sec)
    return is_running(bot_id)


def bot_status(bot_id: str) -> str:
    b = get_bot(bot_id)
    if not b:
        return premium_error("Bot not found")
    with _proc_lock:
        st = RUNNING.get(bot_id)
    proc = st.get("proc") if st else None
    tunnel = st.get("tunnel") if st else None
    running = is_running(bot_id)
    L = premium_label
    disk_mb = _bot_disk_usage_mb(bot_id)
    lines = [premium_title(esc(str(b.get('name', 'My Bot'))[:80])),
             f"🆔 {L('ID')}: <code>{bot_id}</code>",
             f"📍 {L('State')}: {'🟢 ' + L('Running') if running else '🔴 ' + L('Stopped')}",
             f"🎯 {L('Entry')}: <code>{esc(b.get('entry', 'main.py'))}</code>",
             f"🔄 {L('Restarts')}: {_safe_int(b.get('restart_count', 0))}"]
    if MAX_BOT_DISK_MB:
        lines.append(f"💾 {L('Disk')}: {disk_mb:.1f}/{MAX_BOT_DISK_MB} MB "
                     f"{premium_bar(disk_mb / MAX_BOT_DISK_MB * 100)}")
    else:
        lines.append(f"💾 {L('Disk')}: {disk_mb:.1f}/∞ MB "
                     f"{premium_bar(disk_mb / 1024 * 100)}")
    if b.get("github_url"):
        branch = str(b.get("github_branch") or "default")
        lines.append(f"🐙 {L('GitHub')}: <code>{esc(str(b['github_url']))}</code> "
                     f"@ <code>{esc(branch)}</code>")
        if b.get("github_updated_at"):
            lines.append(f"🕒 {L('Updated')}: {_fmt_ts(b.get('github_updated_at'))}")
    if tunnel and tunnel.poll() is None:
        url = _extract_tunnel_url(bot_id)
        if url:
            lines.append(f"🌐 {L('Tunnel')}: <a href=\"{esc(url)}\">{esc(url)}</a>")
        else:
            lines.append(f"🌐 {L('Tunnel')}: 🟢 {L('Running')} (URL 📜 Logs mein)")
    if b.get("resource_killed"):
        lines.append("⚠️ Last stop resource limit ki wajah se hua tha")
    if running:
        started = float(st.get('started') or time.time())
        lines.append(f"⚙️ {L('PID')}: <code>{proc.pid}</code>")
        lines.append(f"⏱ {L('Uptime')}: {human_uptime(time.time() - started)}")
        if _safe_int(b.get("env_changed_at", 0)) > started + 1:
            lines.append(f"⚠️ {L('Env changed')} — apply karne ke liye 🔄 Restart dabao")
        if psutil:
            mem_mb, cpu_pct = _proc_stats(proc)
            if MAX_BOT_RAM_MB:
                lines.append(f"🧠 {L('RAM')}: {mem_mb:.0f}/{MAX_BOT_RAM_MB} MB "
                             f"{premium_bar(mem_mb / MAX_BOT_RAM_MB * 100)}")
            else:
                lines.append(f"🧠 {L('RAM')}: {mem_mb:.0f}/∞ MB "
                             f"{premium_bar(mem_mb / 512 * 100)}")
            if MAX_BOT_CPU_PCT:
                lines.append(f"🔥 {L('CPU')}: {cpu_pct:.1f}%/{MAX_BOT_CPU_PCT:g}% "
                             f"{premium_bar(cpu_pct / MAX_BOT_CPU_PCT * 100)}")
            else:
                lines.append(f"🔥 {L('CPU')}: {cpu_pct:.1f}%/∞ "
                             f"{premium_bar(cpu_pct)}")
    crashes_24h = len([t for t in (b.get("recent_crashes") or [])
                       if isinstance(t, (int, float))
                       and time.time() - t < 86400])
    if crashes_24h:
        lines.append(f"📉 {L('Crashes 24h')}: {crashes_24h}")
    if b.get("last_exit") is not None and b.get("last_exit_at"):
        lines.append(f"💥 {L('Last exit')}: <code>{esc(b.get('last_exit'))}</code> "
                     f"· {_fmt_ts(b.get('last_exit_at'))}")
    if _safe_int(b.get("restart_interval", 0)) > 0:
        lines.append(f"♻️ {L('Auto-restart')}: {_safe_int(b['restart_interval'])} sec")
    if b.get("daily_restart"):
        daily = str(b["daily_restart"])
        lines.append(f"⏰ {L('Daily restart')}: {daily} UTC = {_utc_to_ist(daily)} IST")
    if b.get("failed_state"):
        lines.append(f"\n🔴 <b>{premium_text('AUTO-RESTART DISABLED')}</b>\n<i>{esc(b.get('failed_reason', '?'))}</i>")
    health = _check_bot_health(bot_id)
    if health:
        lines.append(f"\n💡 <b>{L('Health')}:</b>\n{health}")
    return "\n\n".join(lines)


def _btn(text: str, style: str = "primary") -> types.KeyboardButton:
    try:
        return types.KeyboardButton(text=text, style=style)
    except TypeError:
        return types.KeyboardButton(text=text)


def _rkm(row_width: int = 2) -> types.ReplyKeyboardMarkup:
    return types.ReplyKeyboardMarkup(
        resize_keyboard=True, is_persistent=True, row_width=row_width
    )


def kb_main() -> types.ReplyKeyboardMarkup:
    m = _rkm(2)
    m.row(_btn("📦 My Bots", "primary"), _btn("➕ Upload Bot", "success"))
    m.row(_btn("🐙 GitHub Host", "primary"), _btn("📊 Dashboard", "primary"))
    m.row(_btn("❔ Help", "primary"))
    return m


def kb_bots(uid: int) -> types.ReplyKeyboardMarkup:
    m = _rkm(1)
    bots = BOT_INDEX.get(uid, [])
    for i, bid in enumerate(bots[:BOTS_PAGE_SIZE], 1):
        b = get_bot(bid)
        if b:
            m.row(_btn(f"{i}. {str(b.get('name', 'My Bot'))[:40]}", "primary"))
    total = len(user_bots(uid))
    pages = max(1, (total + BOTS_PAGE_SIZE - 1) // BOTS_PAGE_SIZE)
    page = BOTS_PAGE.get(uid, 0)
    if pages > 1:
        nav = []
        if page > 0:
            nav.append(_btn("⬅️ Prev Page", "primary"))
        if page < pages - 1:
            nav.append(_btn("➡️ Next Page", "primary"))
        if nav:
            m.row(*nav)
    m.row(_btn("⬅️ Main Menu", "primary"))
    return m


def kb_actions(uid: int) -> types.ReplyKeyboardMarkup:
    bid = SELECTED_BOT.get(uid)
    b = get_bot(bid) if bid else None
    if not b:
        return kb_main()
    running = is_running(bid)
    m = _rkm(2)
    if running:
        m.row(_btn("🔴 Stop", "danger"), _btn("🔄 Restart", "primary"))
    else:
        m.row(_btn("🟢 Start", "success"), _btn("🔄 Restart", "primary"))
    m.row(_btn("📊 Status", "primary"), _btn("📜 Logs", "primary"))
    m.row(_btn("📜 Logs 50", "primary"), _btn("📜 Logs 200", "primary"))
    m.row(_btn("🚨 Errors", "danger"), _btn("🔴 Live", "danger"))
    m.row(_btn("📁 Files", "primary"), _btn("🔐 Env Vars", "primary"))
    m.row(_btn("📦 Pip", "primary"), _btn("🌐 Tunnel", "primary"))
    m.row(_btn("⛔ Stop Tunnel", "danger"), _btn("🗃 Backup", "primary"))
    m.row(_btn("✏️ Edit", "primary"), _btn("📋 Clone Bot", "primary"))
    if b.get("github_url"):
        m.row(_btn("🐙 Update from GitHub", "success"))
    m.row(_btn("🗑 Delete Bot", "danger"))
    m.row(_btn("⬅️ My Bots", "primary"))
    return m


def kb_env() -> types.ReplyKeyboardMarkup:
    m = _rkm(2)
    m.row(_btn("👁 Show Vars", "primary"))
    m.row(_btn("➕ Set Variable", "success"), _btn("📥 Bulk Import", "success"))
    m.row(_btn("➖ Delete Variable", "danger"))
    m.row(_btn("⬅️ Bot Menu", "primary"))
    return m


def kb_backup() -> types.ReplyKeyboardMarkup:
    m = _rkm(2)
    m.row(_btn("⬇️ Download Backup", "primary"), _btn("♻️ Restore Backup", "primary"))
    m.row(_btn("⬅️ Bot Menu", "primary"))
    return m


def kb_edit() -> types.ReplyKeyboardMarkup:
    m = _rkm(2)
    m.row(_btn("✏️ Rename", "primary"), _btn("🎯 Set Entry", "primary"))
    m.row(_btn("⏰ Daily Restart", "primary"))
    m.row(_btn("⬅️ Bot Menu", "primary"))
    return m


def kb_files() -> types.ReplyKeyboardMarkup:
    m = _rkm(2)
    m.row(_btn("📋 List Files", "primary"), _btn("➕ Upload File", "success"))
    m.row(_btn("👀 View File", "primary"), _btn("➕ Create File", "success"))
    m.row(_btn("⬇️ Download File", "primary"), _btn("⬇️ Download Project", "primary"))
    m.row(_btn("🗑 Delete File", "danger"))
    m.row(_btn("⬅️ Bot Menu", "primary"))
    return m


def kb_pip() -> types.ReplyKeyboardMarkup:
    m = _rkm(2)
    m.row(_btn("📦 Install Packages", "success"),
          _btn("📋 Installed Packages", "primary"))
    m.row(_btn("📄 Requirements", "primary"),
          _btn("🗑 Uninstall Package", "danger"))
    m.row(_btn("⬅️ Bot Menu", "primary"))
    return m


def kb_delete_confirm() -> types.ReplyKeyboardMarkup:
    m = _rkm(1)
    m.row(_btn("🔴 YES DELETE", "danger"))
    m.row(_btn("⬅️ Cancel", "primary"))
    return m


def current_kb(uid: int) -> types.ReplyKeyboardMarkup:
    level = MENU_LEVEL.get(uid, "main")
    if level == "bots":
        return kb_bots(uid)
    if level == "actions":
        return kb_actions(uid)
    if level == "env":
        return kb_env()
    if level == "backup":
        return kb_backup()
    if level == "edit":
        return kb_edit()
    if level == "files":
        return kb_files()
    if level == "pip":
        return kb_pip()
    if level == "delete_confirm":
        return kb_delete_confirm()
    return kb_main()


bot = telebot.TeleBot(BOT_TOKEN, threaded=True, num_threads=16, parse_mode="HTML")


def send_pre_chunks(chat_id: int, title: str, content: str,
                    reply_markup: Optional[types.ReplyKeyboardMarkup] = None) -> None:


    LIMIT = 3400
    content = content or "(empty)"
    chunks: list[str] = []
    cur = ""
    for line in content.split("\n"):
        pieces = []
        rest = line
        while len(esc(rest)) > LIMIT:
            cut = LIMIT // 4
            while cut > 1 and len(esc(rest[:cut])) > LIMIT:
                cut = int(cut * 0.9)
            pieces.append(rest[:cut])
            rest = rest[cut:]
        pieces.append(rest)
        for piece in pieces:
            add = piece if not cur else "\n" + piece
            if cur and len(esc(cur + add)) > LIMIT:
                chunks.append(cur)
                cur = piece
            else:
                cur += add
    if cur or not chunks:
        chunks.append(cur)
    for i, body in enumerate(chunks):
        if i == 0:
            header = (title + "\n") if "━━" in title else f"<b>{esc(title)}</b>\n"
        else:
            header = ""
        if len(chunks) > 1:
            header += f"<i>({i + 1}/{len(chunks)})</i>\n"
        text = header + "<pre>" + esc(body) + "</pre>"
        bot.send_message(chat_id, text,
                         reply_markup=reply_markup if i == len(chunks) - 1 else None)


def set_state(uid: int, flow: str, bot_id: Optional[str] = None, **extra: Any) -> None:
    STATES[uid] = {"flow": flow, "bot_id": bot_id, **extra}


def throttled(uid: int, interval: float = 0.35) -> bool:


    now = time.time()
    if now - LAST_ACTION.get(uid, 0) < interval:
        return True
    LAST_ACTION[uid] = now
    return False


def doc_throttled(uid: int, interval: float = 2.0) -> bool:
    now = time.time()
    if now - LAST_DOC_ACTION.get(uid, 0) < interval:
        return True
    LAST_DOC_ACTION[uid] = now
    return False


def _reset_menus(uid: int) -> None:
    MENU_LEVEL.pop(uid, None)
    SELECTED_BOT.pop(uid, None)
    BOT_INDEX.pop(uid, None)
    BOTS_PAGE.pop(uid, None)
    STATES.pop(uid, None)


def send_home(chat_id: int, uid: int, celebrate: bool = False) -> None:
    MENU_LEVEL[uid] = "main"
    STATES.pop(uid, None)
    header = "<b><i>👑 Rusher King</i></b>\n\n" if celebrate else ""
    bots = user_bots(uid)
    running = sum(1 for b in bots if is_running(b["id"]))
    total_disk = sum(_bot_disk_usage_mb(b["id"]) for b in bots)
    L = premium_label
    summary = (
        f"🤖 {L('Total Bots')}: {len(bots)} · 🟢 {L('Running')}: {running} · "
        f"🔴 {L('Stopped')}: {len(bots) - running}\n"
        f"💾 {L('Total Disk')}: {total_disk:.1f} MB\n\n"
    ) if bots else f"🚀 {'Pehla bot upload karo, auto-start ho jayega'}\n\n"
    text = (
        f"{header}"
        f"{premium_title('Advanced Bot Hosting', '⚡')}\n"
        f"<i>{'Host and manage Python/Node bots'}</i>\n\n"
        f"{summary}"
        f"👇 {L('Choose')}:"
    )
    if celebrate:
        try:
            bot.send_message(chat_id, text, reply_markup=kb_main(), message_effect_id=PARTY_EFFECT_ID)
            return
        except Exception:
            pass
    bot.send_message(chat_id, text, reply_markup=kb_main())


def show_bots(chat_id: int, uid: int, page: Optional[int] = None) -> None:
    all_bots = user_bots(uid)
    bots = all_bots
    STATES.pop(uid, None)
    if not all_bots:
        MENU_LEVEL[uid] = "main"
        BOT_INDEX[uid] = []
        bot.send_message(
            chat_id,
            premium_warn("No Bots Yet",
                         "Just send me a <code>.py</code> / <code>.js</code> / "
                         "<code>.zip</code> file to get started!"),
            reply_markup=kb_main())
        return
    pages = max(1, (len(bots) + BOTS_PAGE_SIZE - 1) // BOTS_PAGE_SIZE)
    if page is None:
        page = BOTS_PAGE.get(uid, 0)
    page = min(max(0, page), pages - 1)
    BOTS_PAGE[uid] = page
    page_bots = bots[page * BOTS_PAGE_SIZE:(page + 1) * BOTS_PAGE_SIZE]
    BOT_INDEX[uid] = [b["id"] for b in page_bots]
    MENU_LEVEL[uid] = "bots"
    running_count = sum(1 for b in all_bots if is_running(b["id"]))
    limit_txt = (f"{len(all_bots)}/{MAX_BOTS_PER_USER}" if MAX_BOTS_PER_USER
                 else f"{len(all_bots)}/∞")
    L = premium_label
    lines = [premium_title("My Bots", "📦"),
             f"🤖 {L('Total')}: {limit_txt} · 🟢 {L('Running')}: {running_count} · "
             f"🔴 {L('Stopped')}: {len(all_bots) - running_count}"]
    lines += [f"<i>{L('Page')} {page + 1}/{pages}</i>", ""]
    for i, b in enumerate(page_bots, 1):
        st = RUNNING.get(b["id"])
        running = is_running(b["id"])
        icon = "🟢" if running else "🔴"
        up = (f" · ⏱ {human_uptime(time.time() - float(st.get('started') or time.time()))}"
              if running and st else "")
        disk = _bot_disk_usage_mb(b["id"])
        lines.append(f"{premium_text(str(i))}. {icon} "
                     f"<b>{esc(str(b.get('name', 'My Bot'))[:50])}</b>{up} "
                     f"· 💾 {disk:.1f} MB")
    lines.append(f"\n👇 {'Tap a bot below to manage it'}")
    bot.send_message(chat_id, "\n\n".join(lines), reply_markup=kb_bots(uid))


def show_bot_card(chat_id: int, uid: int, bot_id: str) -> None:
    b = owned_bot(uid, bot_id)
    if not b:
        MENU_LEVEL[uid] = "main"
        bot.send_message(chat_id, premium_error("Bot not found"), reply_markup=kb_main())
        return
    SELECTED_BOT[uid] = bot_id
    MENU_LEVEL[uid] = "actions"
    STATES.pop(uid, None)
    bot.send_message(chat_id, bot_status(bot_id), reply_markup=kb_actions(uid))


def show_dashboard(chat_id: int, uid: int) -> None:
    MENU_LEVEL[uid] = "main"
    STATES.pop(uid, None)
    items = user_bots(uid)
    if not items:
        bot.send_message(chat_id, premium_warn(
            "Dashboard", "No bots yet. Pehle ek bot upload karo."),
            reply_markup=kb_main())
        return
    items = sorted(items, key=lambda b: (not is_running(b["id"]),
                                         str(b.get("name", "")).lower()))
    running_count = sum(1 for b in items if is_running(b["id"]))
    L = premium_label
    lines = [premium_title("Dashboard", "📊"),
             f"🤖 {L('Total')}: {len(items)}/"
             f"{'∞' if not MAX_BOTS_PER_USER else MAX_BOTS_PER_USER} · "
             f"🟢 {L('Running')}: {running_count} · "
             f"🔴 {L('Stopped')}: {len(items) - running_count}", ""]
    total_disk_mb = 0.0
    total_ram_mb = 0.0
    for b in items[:20]:
        st = RUNNING.get(b["id"])
        proc = st.get("proc") if st else None
        running = is_running(b["id"])
        disk_mb = _bot_disk_usage_mb(b["id"])
        total_disk_mb += disk_mb
        icon = "🟢" if running else ("⚠️" if b.get("resource_killed") else "🔴")
        lines.append(f"{icon} <b>{esc(str(b.get('name', 'My Bot'))[:40])}</b> "
                     f"<code>{b['id']}</code>")
        detail = f"   💾 {disk_mb:.0f} MB"
        detail += f" {premium_bar(disk_mb / (MAX_BOT_DISK_MB or 1024) * 100, 8)}"
        if running and st:
            detail += (f" · ⏱ {human_uptime(time.time() - float(st.get('started') or time.time()))}")
            if psutil:
                mem_mb, cpu_pct = _proc_stats(proc)
                total_ram_mb += mem_mb
                detail += f" · 🧠 {mem_mb:.0f} MB · 🔥 {cpu_pct:.0f}%"
        lines.append(detail)
    if len(items) > 20:
        lines.append(f"\n... aur {len(items) - 20} bots (📦 My Bots mein pages mein dekho)")
    lines.append(f"\n💾 {L('Total Disk')}: {total_disk_mb:.0f} MB"
                 + (f" · 🧠 {L('RAM Running')}: {total_ram_mb:.0f} MB" if psutil else ""))
    bot.send_message(chat_id, "\n\n".join(lines), reply_markup=kb_main())


def show_env(chat_id: int, uid: int, bot_id: str) -> None:
    b = owned_bot(uid, bot_id)
    if not b:
        MENU_LEVEL[uid] = "main"
        bot.send_message(chat_id, premium_error("Bot not found"), reply_markup=kb_main())
        return
    SELECTED_BOT[uid] = bot_id
    MENU_LEVEL[uid] = "env"
    STATES.pop(uid, None)
    envs = decrypt_obj(b.get("env_enc", ""))
    L = premium_label
    if envs:
        lines = [premium_title("Env Vars", "🔐"),
                 f"🔢 {L('Total')}: {len(envs)} · "
                 f"<i>{'Values masked, encrypted at rest'}</i>", ""]
        for k, v in sorted(envs.items())[:50]:
            lines.append(f"<code>{esc(k)}</code> = "
                         f"<code>{esc(_mask_env_value(k, v))}</code>")
        if len(envs) > 50:
            lines.append(f"<i>... aur {len(envs) - 50} variables</i>")
        for warn in _env_warnings(envs):
            lines.append(f"⚠️ {warn}")
        if is_running(bot_id):
            st = RUNNING.get(bot_id) or {}
            started = float(st.get("started") or 0)
            if _safe_int(b.get("env_changed_at", 0)) > started + 1:
                lines.append("\n⚠️ Env change ho chuka hai — 🔄 Restart dabao apply karne ke liye.")
            else:
                lines.append("\n<i>Env change ke baad bot 🔄 Restart karna padega.</i>")
        body = "\n\n".join(lines)
    else:
        body = (premium_title("Env Vars", "🔐")
                + "\nNo custom variables yet.\n"
                + "<i>BOT_TOKEN yahin set karo, code mein hardcode mat karo.</i>")
    bot.send_message(chat_id, body, reply_markup=kb_env())


def show_files(chat_id: int, uid: int, bot_id: str) -> None:
    b = owned_bot(uid, bot_id)
    if not b:
        MENU_LEVEL[uid] = "main"
        bot.send_message(chat_id, premium_error("Bot not found"), reply_markup=kb_main())
        return
    SELECTED_BOT[uid] = bot_id
    MENU_LEVEL[uid] = "files"
    STATES.pop(uid, None)
    files = project_files(bot_id)
    L = premium_label
    if not files:
        body = premium_title("Files", "📁") + "\nNo files."
    else:
        root = project_dir(bot_id)
        sized = []
        for p in files:
            try:
                sized.append((p, p.stat().st_size))
            except OSError:
                continue
        total = sum(sz for _, sz in sized)
        lines = [premium_title("Files", "📁"),
                 f"🗂 {L('Total Files')}: {len(sized)} · "
                 f"💾 {L('Total Size')}: {_format_bytes(total)}", ""]
        for p, sz in sized[:50]:
            lines.append(f"<code>{esc(p.relative_to(root).as_posix())}</code> "
                         f"· {_format_bytes(sz)}")
        if len(sized) > 50:
            lines.append(f"\n... and {len(sized) - 50} more")
        largest = sorted(sized, key=lambda x: x[1], reverse=True)[:3]
        if largest:
            lines.append(f"\n🏆 {L('Largest')}:")
            for p, sz in largest:
                lines.append(f"• <code>{esc(p.relative_to(root).as_posix())}</code> "
                             f"· {_format_bytes(sz)}")
        body = "\n\n".join(lines)
    bot.send_message(chat_id, body, reply_markup=kb_files())


@bot.message_handler(commands=["start", "menu"])
def cmd_start(m: types.Message) -> None:
    if m.chat.type != "private":
        return
    if not guard(m):
        return
    uid = m.from_user.id
    _reset_menus(uid)
    if not get_user(uid):
        save_user(uid, id=uid,
                  name=m.from_user.first_name or "",
                  username=m.from_user.username or "",
                  joined=int(time.time()))
    send_home(m.chat.id, uid, celebrate=True)


@bot.message_handler(commands=["help"])
def cmd_help(m: types.Message) -> None:
    if not guard(m):
        return
    ram = f"{MAX_BOT_RAM_MB} MB" if MAX_BOT_RAM_MB else "∞"
    disk = f"{MAX_BOT_DISK_MB} MB" if MAX_BOT_DISK_MB else "∞"
    cpu = f"{MAX_BOT_CPU_PCT:g}%" if MAX_BOT_CPU_PCT else "∞"
    L = premium_label
    bot.reply_to(m,
        premium_title("Help — Bot Hosting Panel", "❔") + "\n"
        f"🚀 <b>{L('Host Karo')}</b>\n"
        "• <code>.py</code> / <code>.js</code> / <code>.zip</code> bhejo → auto-create + start\n"
        "• ZIP nested folder + <code>.env</code> auto-detect/import\n"
        "• 🐙 GitHub Host (<code>url@branch</code>) + 🐙 Update from GitHub\n\n"
        f"🎛 <b>{L('Manage Karo')}</b>\n"
        "• 🟢 Start · 🔴 Stop · 🔄 Restart (fresh card har baar)\n"
        "• 📊 Status mein RAM/CPU/Disk bars · 📊 Dashboard totals\n"
        "• 📜 Logs 50/200 · 🚨 Errors · 🔴 Live · <code>/grep</code> context ke saath\n"
        "• 📁 Files view/create/download · 📦 Pip install/list/uninstall\n"
        "• 🔐 Env Vars encrypted · 🌐 Tunnel public URL ke saath\n"
        "• 🗃 Backup/Restore · 📋 Clone · ⏰ Daily Restart (IST/UTC)\n"
        f"🛡 <b>{L('Limits')}</b>\n"
        f"• Upload {_MAX_MB} MB · RAM {ram} · Disk {disk} · CPU {cpu}\n\n"
        f"⌨️ <b>{L('Commands')}</b>\n"
        "<code>/start</code> <code>/bots</code> <code>/cancel</code> <code>/id</code> "
        "<code>/token</code> <code>/grep</code> <code>/version</code>\n",
        reply_markup=current_kb(m.from_user.id))


@bot.message_handler(commands=["version"])
def cmd_version(m: types.Message) -> None:
    if not guard(m):
        return
    bot.reply_to(m, premium_title("Bot Hosting Panel", "⚡")
                 + f"\n🏷 {premium_label('Version')}: <code>{PANEL_VERSION}</code>",
                 parse_mode="HTML", reply_markup=current_kb(m.from_user.id))


@bot.message_handler(commands=["audit"])
def cmd_audit(m: types.Message) -> None:
    if getattr(m.chat, "type", "private") != "private":
        return
    uid = m.from_user.id
    if not ADMIN_IDS or not is_admin(uid):
        bot.reply_to(m, premium_warn("Admin Only", "Yeh command sirf admin ke liye hai (ADMIN_IDS set karo)."))
        return
    send_pre_chunks(m.chat.id, premium_title("Audit Log (last 50)", "🧾"), audit_tail(50),
                    reply_markup=current_kb(uid))


@bot.message_handler(commands=["bots"])
def cmd_bots(m: types.Message) -> None:
    if not guard(m):
        return
    show_bots(m.chat.id, m.from_user.id, page=0)


@bot.message_handler(commands=["cancel"])
def cmd_cancel(m: types.Message) -> None:
    if not guard(m):
        return
    uid = m.from_user.id
    STATES.pop(uid, None)
    bot.reply_to(m, premium_warn("Cancelled", "Current flow band kar diya."), reply_markup=current_kb(uid))


@bot.message_handler(commands=["id"])
def cmd_id(m: types.Message) -> None:
    bot.reply_to(m, premium_title("Your ID", "🆔") + f"\n<code>{m.from_user.id}</code>", parse_mode="HTML")


@bot.message_handler(commands=["token"])
def cmd_token(m: types.Message) -> None:
    if not guard(m):
        return
    set_state(m.from_user.id, "gh_token")
    bot.reply_to(m, premium_title("GitHub Token", "🐙")
                 + "\nPrivate repo ke liye personal access token bhejo.\n"
                 + "<i>Encrypted save hoga. /cancel to abort.</i>", parse_mode="HTML")


@bot.message_handler(commands=["grep"])
def cmd_grep(m: types.Message) -> None:
    if not guard(m):
        return
    uid = m.from_user.id
    bid = SELECTED_BOT.get(uid)
    if not bid or not owned_bot(uid, bid):
        bot.reply_to(m, premium_warn("Bot Select Karo", "Pehle koi bot select karo (📦 My Bots → bot)"))
        return
    args = (m.text or "").split(maxsplit=1)
    if len(args) < 2 or not args[1].strip():
        bot.reply_to(
            m,
            premium_title("Log Search", "🔍") + "\n"
            "Usage: <code>/grep ERROR</code>\n\n"
            "Examples:\n"
            "<code>/grep ERROR</code>\n"
            "<code>/grep Traceback</code>\n"
            "<code>/grep 409</code>\n"
            "<code>/grep ModuleNotFound</code>",
            parse_mode="HTML",
        )
        return
    pattern = args[1].strip()
    log = tail_logs(bid, lines=5000)
    if log == "No logs yet.":
        bot.reply_to(m, premium_warn("No Logs", "Abhi koi log available nahi hai."))
        return
    log_lines = log.splitlines()
    match_idx = [i for i, ln in enumerate(log_lines)
                 if pattern.lower() in ln.lower()]
    if not match_idx:
        bot.reply_to(
            m,
            premium_warn("No Matches",
                         f"<code>{esc(pattern)}</code> last 5000 lines mein nahi mila."),
            parse_mode="HTML",
        )
        return
    blocks = []
    for i in match_idx[-50:]:
        start = max(0, i - 1)
        end = min(len(log_lines), i + 2)
        blocks.append("\n".join(
            (">>> " if j == i else "    ") + log_lines[j]
            for j in range(start, end)))
    stats = _log_stats(bid)
    title = premium_title(f"Grep: {pattern}", "🔍")
    header = (f"{premium_label('Matches')}: {len(match_idx)} · "
              f"{premium_label('Log Size')}: {_format_bytes(stats['size'])}\n\n")
    send_pre_chunks(m.chat.id, title + "\n" + header,
                    "\n---\n".join(blocks),
                    reply_markup=kb_actions(uid))


def _do_upload_new_bot(m: types.Message) -> None:
    uid = m.from_user.id
    doc = m.document
    if not doc:
        return
    try:
        fname = safe_name(doc.file_name or "upload.bin")
    except ValueError:
        bot.reply_to(m, premium_error("Invalid Filename",
                                      "Naam badal kar bhejo, jaise <code>main.py</code>."),
                     parse_mode="HTML")
        return
    fname_lower = fname.lower()

    if not fname_lower.endswith((".py", ".js", ".mjs", ".cjs", ".zip")):
        bot.reply_to(
            m,
            premium_error("Unsupported File",
                          f"<code>{esc(fname)}</code>\n"
                          "Allowed: <code>.py</code>, <code>.js</code>, <code>.mjs</code>, "
                          "<code>.cjs</code>, <code>.zip</code>"),
            parse_mode="HTML",
        )
        return
    if MAX_BOTS_PER_USER and len(user_bots(uid)) >= MAX_BOTS_PER_USER:
        bot.reply_to(m, premium_error("Bot Limit", f"{MAX_BOTS_PER_USER} bots ho gaye hain. Pehle ek bot delete karo."))
        return

    rec = None
    try:
        try:
            status_msg = bot.reply_to(m, premium_title("Downloading File", "📥")
                                      + f"\n<code>{esc(fname)}</code> · "
                                      + _format_bytes(doc.file_size or 0), parse_mode="HTML")
        except Exception:
            status_msg = None

        def _edit_status(text: str) -> None:
            if not status_msg:
                return
            try:
                bot.edit_message_text(text, chat_id=status_msg.chat.id,
                                      message_id=status_msg.message_id,
                                      parse_mode="HTML")
            except Exception:
                pass

        info = bot.get_file(doc.file_id)
        raw = bot.download_file(info.file_path)
        if MAX_UPLOAD and len(raw) > MAX_UPLOAD:
            raise ValueError(f"File bahut badi hai ({_format_bytes(len(raw))} > {_MAX_MB} MB limit).")

        _edit_status(premium_title("Extracting and Saving", "📦"))

        rec = _create_record(uid, Path(fname).stem)
        root = project_dir(rec["id"])
        flattened = False

        if fname_lower.endswith(".zip"):
            count = safe_extract_zip(raw, root)
            flattened = flatten_single_folder(root)
        else:
            (root / fname).write_bytes(raw)
            count = 1

        entry = detect_entry(root)
        if not (root / entry).is_file():
            raise ValueError(
                "ZIP/file mein koi .py ya .js code file nahi mili. "
                "Bot ki main file (main.py / bot.py / index.js) shamil karke dobara bhejo."
            )
        mutate_bot(rec["id"], entry=entry)
        env_imported = _import_env_from_project(rec["id"])
        req_found = find_requirements(root) is not None

        _edit_status(premium_title("Security Scan", "🔍"))

        hardcoded = _scan_hardcoded_token(rec["id"])

        STATES.pop(uid, None)
        if status_msg:
            try:
                bot.delete_message(status_msg.chat.id, status_msg.message_id)
            except Exception:
                pass

        candidates = _entry_candidates(root)
        obvious = Path(entry).name in _ENTRY_NAMES
        L = premium_label
        summary = [
            premium_title(esc(rec['name']), "✅"),
            f"📄 {L('File')}: <code>{esc(fname)}</code> · {_format_bytes(len(raw))}",
            f"🗂 {L('Files')}: {count}",
            f"🎯 {L('Entry')}: <code>{esc(entry)}</code>",
            f"📦 {L('Requirements')}: {'✅ mila — start par install hoga' if req_found else '—'}",
            f"🔐 {L('Env Imported')}: {env_imported}",
        ]
        if flattened:
            summary.append("📂 Nested folder detect hua — files root mein le aaya hoon.")
        if len(candidates) > 1 and not obvious:
            summary.append(f"🎯 {L('Entry Candidates')}:")
            summary += [f"• <code>{esc(c)}</code>" for c in candidates[:10]]
            summary.append("<i>Galat entry ho toh ✏️ Edit → 🎯 Set Entry se badal do.</i>")
        if hardcoded:
            summary.append("⚠️ Hardcoded BOT_TOKEN mila — neeche warning dekho.")
        bot.send_message(m.chat.id, "\n".join(summary), parse_mode="HTML")

        if hardcoded:
            masked = hardcoded[:12] + "..." + hardcoded[-4:]
            bot.send_message(
                m.chat.id,
                premium_warn("Security Warning — Hardcoded BOT_TOKEN") + "\n"
                f"Found in source: <code>{esc(masked)}</code>\n\n"
                f"<b>Why is this bad?</b>\n"
                f"• Token leaks if you share code, screenshot, or backup\n"
                f"• Anyone with token can control your bot\n\n"
                f"<b>How to fix (recommended):</b>\n"
                f"1. Remove token from your code\n"
                f"2. Use <code>os.getenv('BOT_TOKEN')</code> instead\n"
                f"3. Add BOT_TOKEN via 🔐 Env Vars\n\n"
                f"<b>Example:</b>\n"
                f"<pre>import os, telebot\n"
                f"bot = telebot.TeleBot(os.getenv('BOT_TOKEN'))</pre>",
                parse_mode="HTML",
            )

            dup_bot_id = _find_duplicate_token(uid, rec["id"], hardcoded)
            if dup_bot_id:
                dup_bot = get_bot(dup_bot_id)
                dup_name = dup_bot["name"] if dup_bot else dup_bot_id
                bot.send_message(
                    m.chat.id,
                    premium_error("Duplicate Token Detected") + "\n"
                    f"Token already used by: <b>{esc(dup_name)}</b>\n\n"
                    f"Telegram will throw <b>409 Conflict</b> — both bots fail.\n\n"
                    f"<b>Fix:</b> Use a different BOT_TOKEN.\n\n"
                    f"Bot created but <b>NOT auto-started</b>.",
                    parse_mode="HTML",
                )
                mutate_bot(rec["id"], failed_state=True, failed_reason="Duplicate token")
                show_bot_card(m.chat.id, uid, rec["id"])
                return

        start_msg = bot.send_message(
            m.chat.id,
            premium_title(f"Auto-starting {esc(rec['name'])}...", "🚀") + "\n"
            f"<i>Installing dependencies and starting. This may take 30-60s...</i>",
            parse_mode="HTML",
        )

        def _bg_start():


            t0 = time.time()
            try:
                ok, msg = start_process(rec["id"], manual=False)
                if ok and _verify_started(rec["id"]):
                    text = (premium_title(f"{esc(rec['name'])} — Started", "🟢")
                            + f"\n{esc(msg)} · ⏱ {time.time() - t0:.1f}s")
                elif ok:
                    text = (
                        premium_title(f"{esc(rec['name'])} — Exited", "⚠️") + "\n"
                        "Bot start hote hi band ho gaya. 📜 Logs / 🚨 Errors check karo.\n"
                        "<i>Auto-restart on hai toh panel dobara try karega.</i>"
                    )
                else:
                    text = premium_error(
                        "Start Failed",
                        f"{esc(msg)}\n\nTip: 📜 Logs check karo, ya 🔐 Env Vars mein "
                        "BOT_TOKEN set karke 🟢 Start dabao")
                try:
                    bot.edit_message_text(
                        text,
                        chat_id=start_msg.chat.id,
                        message_id=start_msg.message_id,
                        parse_mode="HTML",
                    )
                except Exception:
                    pass
            except Exception as exc:
                try:
                    bot.edit_message_text(
                        premium_error("Start Error", f"<code>{esc(exc)}</code>"),
                        chat_id=start_msg.chat.id,
                        message_id=start_msg.message_id,
                        parse_mode="HTML",
                    )
                except Exception:
                    pass
            finally:


                try:
                    show_bot_card(m.chat.id, uid, rec["id"])
                except Exception:
                    pass

        threading.Thread(target=_bg_start, daemon=True, name=f"auto-start-{rec['id']}").start()

    except Exception as exc:
        if rec:
            try:
                shutil.rmtree(project_dir(rec["id"]), ignore_errors=True)
                d = db_load()
                d["bots"].pop(rec["id"], None)
                db_save(d)
            except Exception:
                pass
        STATES.pop(uid, None)
        bot.reply_to(m, premium_error("Upload Failed", esc(exc)), reply_markup=current_kb(uid))


@bot.message_handler(content_types=["document"])
def on_document(m: types.Message) -> None:
    if not guard(m):
        return
    uid = m.from_user.id
    if doc_throttled(uid):
        bot.reply_to(m, premium_warn("Thoda Slow Bhai", "Ek file process hone do, phir dusri bhejo."))
        return
    bid_sel = SELECTED_BOT.get(uid)
    if bid_sel and bid_sel in LIVE_LOGS_STOP:
        LIVE_LOGS_STOP[bid_sel].set()
        LIVE_LOGS_ACTIVE.pop(bid_sel, None)

    st = STATES.get(uid, {})
    flow = st.get("flow")
    doc = m.document
    if not doc:
        return

    if MAX_UPLOAD and (doc.file_size or 0) > MAX_UPLOAD:
        bot.reply_to(
            m,
            premium_error("File Too Large",
                          f"{_format_bytes(doc.file_size or 0)} · Max {_format_bytes(MAX_UPLOAD)}"),
            reply_markup=current_kb(uid),
        )
        return

    raw_name = Path((doc.file_name or "upload.bin").replace("\\", "/")).name
    if raw_name in {".env", ".env.local", ".env.production",
                    ".env.development", ".env.example"}:
        fname = raw_name
    else:
        try:
            fname = safe_name(doc.file_name or "upload.bin")
        except ValueError:
            bot.reply_to(m, premium_error("Invalid Filename", "Naam badal kar bhejo."),
                         reply_markup=current_kb(uid))
            return
    fname_lower = fname.lower()

    if flow == "restore_zip":
        bid = st.get("bot_id")
        if not bid or not owned_bot(uid, bid):
            bot.reply_to(m, premium_error("Access Denied"), reply_markup=current_kb(uid))
            STATES.pop(uid, None)
            return
        if not fname_lower.endswith(".zip"):
            bot.reply_to(m, premium_warn("ZIP Bhejo", "Restore ke liye ZIP backup bhejo."), reply_markup=current_kb(uid))
            return
        try:
            info = bot.get_file(doc.file_id)
            raw = bot.download_file(info.file_path)
            count = restore_backup(bid, raw)
            STATES.pop(uid, None)
            restored = get_bot(bid) or {}
            bot.reply_to(m, premium_success(
                "Restore Complete",
                f"🗂 {premium_label('Files')}: {count}\n"
                f"🎯 {premium_label('Entry')}: <code>{esc(restored.get('entry', 'main.py'))}</code>\n"
                "Bot band hai — 🟢 Start dabao chalane ke liye."))
            show_bot_card(m.chat.id, uid, bid)
        except Exception as exc:
            STATES.pop(uid, None)
            bot.reply_to(m, premium_error("Galti Ho Gayi", esc(exc)), reply_markup=current_kb(uid))
        return

    if flow == "upload_file":
        bid = st.get("bot_id")
        if not bid or not owned_bot(uid, bid):
            bot.reply_to(m, premium_error("Access Denied"), reply_markup=current_kb(uid))
            STATES.pop(uid, None)
            return
        if fname_lower.endswith(".zip"):
            bot.reply_to(m, premium_warn("ZIP Allowed Nahi", "Naye bot ke roop mein upload karo."),
                         reply_markup=current_kb(uid))
            return
        try:
            info = bot.get_file(doc.file_id)
            raw = bot.download_file(info.file_path)
            if (fname.startswith(".hosting.log") or fname == "hosting.log"
                    or raw_name.startswith(".hosting.log") or fname == "bot_meta.json"):
                raise ValueError("Yeh panel ki reserved file hai, upload nahi ho sakti.")
            is_env = fname in {".env", ".env.local", ".env.production", ".env.development"}
            target = safe_project_path(project_dir(bid), fname, allow_env=is_env or fname == ".env.example")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
            imported = _import_env_from_project(bid) if is_env else 0
            if fname == "requirements.txt":
                mutate_bot(bid, deps_signature="")
            STATES.pop(uid, None)
            note = f"\n🔐 {imported} env vars import hue. 🔄 Restart karo apply karne ke liye." if imported else ""
            if not note and is_running(bid):
                note = "\n⚠️ Bot chal raha hai — naya code apply karne ke liye 🔄 Restart dabao."
            bot.reply_to(m, premium_success(
                "File Saved",
                f"📄 <code>{esc(fname)}</code> · {_format_bytes(len(raw))}{note}"),
                reply_markup=kb_files())
        except Exception as exc:
            STATES.pop(uid, None)
            bot.reply_to(m, premium_error("Galti Ho Gayi", esc(exc)), reply_markup=current_kb(uid))
        return

    _do_upload_new_bot(m)


def _handle_bot_action(m: types.Message, uid: int, text: str, bid: str) -> bool:
    b = owned_bot(uid, bid)
    if not b:
        bot.send_message(m.chat.id, premium_error("Bot not found"), reply_markup=kb_main())
        MENU_LEVEL[uid] = "main"
        return True
    running = is_running(bid)
    bot_name = esc(str(b.get("name", "My Bot"))[:60])

    if text in ("🟢 Start", "🔴 Stop", "🔄 Restart") and _bot_busy(bid):
        bot.send_message(m.chat.id,
                         premium_warn("Operation Chal Raha Hai",
                                      "Start/restart pehle se chal raha hai. "
                                      "Thodi der ruko, fresh card aa jayega."),
                         reply_markup=kb_actions(uid))
        return True

    if text in ("🟢 Start", "🔴 Stop"):
        if running:
            mutate_bot(bid, desired_running=False)
            t0 = time.time()
            msg = stop_process(bid)
            bot.send_message(m.chat.id, premium_title(f"{bot_name} — Stopped", "⏹")
                             + f"\n{esc(msg)} · ⏱ {time.time() - t0:.1f}s")
            show_bot_card(m.chat.id, uid, bid)
        else:
            mutate_bot(bid, failed_state=False, failed_reason="", recent_crashes=[])
            status_msg = bot.send_message(
                m.chat.id,
                premium_title(f"Starting {bot_name}", "🚀")
                + "\n<i>Dependencies install + start ho raha hai...</i>",
                reply_markup=kb_actions(uid))

            def _bg_start():
                t0 = time.time()
                try:
                    ok, msg = start_process(bid)
                    if ok and not _verify_started(bid):
                        ok = False
                        msg = "Bot start hote hi band ho gaya. 📜 Logs / 🚨 Errors check karo."
                    if ok:
                        st = RUNNING.get(bid) or {}
                        health = f"🟢 {premium_label('Running')}"
                        if psutil and st.get("proc"):
                            mem_mb, cpu_pct = _proc_stats(st["proc"])
                            health += f" · 🧠 {mem_mb:.0f} MB · 🔥 {cpu_pct:.0f}%"
                        msg = (f"{msg} · ⏱ {time.time() - t0:.1f}s\n{health}")
                    try:
                        bot.edit_message_text(
                            (premium_success("Started", esc(msg)) if ok
                             else premium_error("Start Failed", esc(msg))),
                            chat_id=status_msg.chat.id,
                            message_id=status_msg.message_id,
                        )
                    except Exception:
                        pass
                except Exception as exc:
                    try:
                        bot.edit_message_text(
                            premium_error("Start Error", esc(exc)),
                            chat_id=status_msg.chat.id,
                            message_id=status_msg.message_id,
                        )
                    except Exception:
                        pass
                finally:


                    try:
                        show_bot_card(m.chat.id, uid, bid)
                    except Exception:
                        pass
            threading.Thread(target=_bg_start, daemon=True).start()
        return True

    if text == "🔄 Restart":
        status_msg = bot.send_message(
            m.chat.id,
            premium_title(f"Restarting {bot_name}", "🔄")
            + "\n<i>Purana process band karke fresh start ho raha hai...</i>",
            reply_markup=kb_actions(uid))

        def _bg_restart():
            t0 = time.time()
            old_proc = (RUNNING.get(bid) or {}).get("proc")
            old_pid = old_proc.pid if old_proc else None
            try:
                ok, msg = restart_process(bid)
                if ok and not _verify_started(bid):
                    ok = False
                    msg = "Bot restart hote hi band ho gaya. 📜 Logs / 🚨 Errors check karo."
                if ok:
                    new_proc = (RUNNING.get(bid) or {}).get("proc")
                    new_pid = new_proc.pid if new_proc else None
                    pid_txt = (f"⚙️ PID {old_pid} → {new_pid}" if old_pid and new_pid
                               else f"⚙️ PID {new_pid}")
                    msg = f"{msg} · ⏱ {time.time() - t0:.1f}s\n{pid_txt}"
                try:
                    bot.edit_message_text(
                        (premium_success("Restarted", esc(msg)) if ok
                         else premium_error("Restart Failed", esc(msg))),
                        chat_id=status_msg.chat.id,
                        message_id=status_msg.message_id,
                    )
                except Exception:
                    pass
            except Exception as exc:
                try:
                    bot.edit_message_text(premium_error("Restart Error", esc(exc)),
                                          chat_id=status_msg.chat.id,
                                          message_id=status_msg.message_id)
                except Exception:
                    pass
            finally:
                try:
                    show_bot_card(m.chat.id, uid, bid)
                except Exception:
                    pass
        threading.Thread(target=_bg_restart, daemon=True).start()
        return True

    if text == "📊 Status":
        bot.send_message(m.chat.id, bot_status(bid), reply_markup=kb_actions(uid))
        return True

    if text in ("📜 Logs", "📜 Logs 50", "📜 Logs 200"):
        n_lines = 50 if text.endswith("50") else 200
        stats = _log_stats(bid)
        summary = (f"{premium_label('Lines')}: {stats['lines']} · "
                   f"{premium_label('Size')}: {_format_bytes(stats['size'])} · "
                   f"{premium_label('Errors')}: {stats['errors']}")
        if stats["last_error"]:
            summary += f"\n🚨 {premium_label('Last Error')}: <code>{esc(stats['last_error'][:200])}</code>"
        bot.send_message(m.chat.id, premium_title(f"Logs — Last {n_lines}", "📜")
                         + "\n" + summary, reply_markup=kb_actions(uid))
        log_content = tail_logs(bid, lines=n_lines)
        send_pre_chunks(m.chat.id, premium_title(f"Logs {n_lines}", "📜"),
                        log_content, reply_markup=kb_actions(uid))
        try:
            full_log = tail_logs(bid, lines=50000)
            raw_log = full_log.encode("utf-8")[-20 * 1024 * 1024:]
            buf = io.BytesIO(raw_log)
            b_obj = get_bot(bid)
            try:
                log_name = safe_name(str(b_obj.get("name", bid)) if b_obj else bid)
            except ValueError:
                log_name = bid
            bot.send_document(
                m.chat.id, buf,
                caption=(f"📄 {premium_label('Full Log')} · "
                         f"{len(full_log.splitlines())} lines · "
                         f"{_format_bytes(len(raw_log))}"),
                visible_file_name=f"{log_name}_logs.txt",
            )
        except Exception:
            pass
        return True

    if text == "🚨 Errors":
        stats = _log_stats(bid)
        summary = (f"{premium_label('Error Lines')}: {stats['errors']} · "
                   f"{premium_label('Log Size')}: {_format_bytes(stats['size'])}")
        if stats["last_error"]:
            summary += f"\n🚨 {premium_label('Last Error')}: <code>{esc(stats['last_error'][:200])}</code>"
        bot.send_message(m.chat.id, premium_title("Errors", "🚨") + "\n" + summary,
                         reply_markup=kb_actions(uid))
        send_pre_chunks(m.chat.id, premium_title("Error Lines", "🚨"), error_logs(bid),
                        reply_markup=kb_actions(uid))
        return True

    if text == "🔴 Live":
        if bid in LIVE_LOGS_ACTIVE:
            bot.send_message(m.chat.id, premium_warn("Live Chal Raha Hai", "Band karne ke liye koi bhi button dabao."),
                             reply_markup=kb_actions(uid))
            return True
        LIVE_LOGS_ACTIVE[bid] = m.chat.id
        stop_flag = threading.Event()
        LIVE_LOGS_STOP[bid] = stop_flag
        msg = bot.send_message(m.chat.id, premium_title("Live Streaming", "🔴")
                                + "\n<i>Tap any button to stop</i>",
                                parse_mode="HTML", reply_markup=kb_actions(uid))
        last_size = [0]

        def _stream():
            try:
                p = _log_path(bid)
                if p.exists():
                    last_size[0] = p.stat().st_size
                while not stop_flag.is_set():
                    time.sleep(2.0)
                    if not p.exists():
                        continue
                    cur_size = p.stat().st_size
                    if cur_size < last_size[0]:
                        last_size[0] = 0
                    if cur_size <= last_size[0]:
                        continue
                    read_from = max(last_size[0], cur_size - 100_000)
                    with p.open("rb") as fh:
                        fh.seek(read_from)
                        new_data = fh.read(cur_size - read_from)
                    last_size[0] = cur_size
                    new_text = new_data.decode("utf-8", "replace")[-2000:]
                    if not new_text.strip():
                        continue
                    try:
                        bot.edit_message_text(
                            premium_title(f"Live: {esc(str(b.get('name', 'My Bot')))}", "🔴")
                            + f"\n<pre>{esc(new_text)}</pre>",
                            chat_id=msg.chat.id, message_id=msg.message_id,
                            parse_mode="HTML", reply_markup=kb_actions(uid),
                        )
                    except Exception:
                        pass
            except Exception:
                pass
            finally:
                LIVE_LOGS_ACTIVE.pop(bid, None)
                LIVE_LOGS_STOP.pop(bid, None)
        threading.Thread(target=_stream, daemon=True).start()
        return True

    if text == "📁 Files":
        show_files(m.chat.id, uid, bid)
        return True

    if text == "🔐 Env Vars":
        show_env(m.chat.id, uid, bid)
        return True

    if text == "📦 Pip":
        MENU_LEVEL[uid] = "pip"
        STATES.pop(uid, None)
        req = find_requirements(project_dir(bid))
        bot.send_message(m.chat.id,
            premium_title("Pip Packages", "📦") + "\n"
            + f"📄 {premium_label('Requirements')}: "
            + ("✅ mila" if req else "— nahi mila")
            + "\n👇 Neeche se choose karo:",
            reply_markup=kb_pip())
        return True

    if text == "🐙 Update from GitHub":
        if _bot_busy(bid):
            bot.send_message(m.chat.id, premium_warn(
                "Operation Chal Raha Hai", "Thodi der baad update try karo."),
                reply_markup=kb_actions(uid))
            return True
        status_msg = bot.send_message(
            m.chat.id, premium_title("GitHub Update", "🐙")
            + "\n<i>Fresh code la raha hoon, env/venv/logs preserve rahenge...</i>",
            reply_markup=kb_actions(uid))

        def _bg_update():
            t0 = time.time()
            try:
                ok, msg = update_from_github(bid, uid)
                text_out = (premium_success("GitHub Updated",
                                            f"{esc(msg)}\n⏱ {time.time() - t0:.1f}s")
                            if ok else premium_error("GitHub Update Failed", esc(msg)))
                try:
                    bot.edit_message_text(text_out, chat_id=status_msg.chat.id,
                                          message_id=status_msg.message_id)
                except Exception:
                    pass
            except Exception as exc:
                try:
                    bot.edit_message_text(premium_error("GitHub Update Error", esc(exc)),
                                          chat_id=status_msg.chat.id,
                                          message_id=status_msg.message_id)
                except Exception:
                    pass
            finally:
                try:
                    show_bot_card(m.chat.id, uid, bid)
                except Exception:
                    pass
        threading.Thread(target=_bg_update, daemon=True).start()
        return True

    if text == "🌐 Tunnel":
        set_state(uid, "tunnel_port", bid)
        bot.send_message(m.chat.id,
            premium_title("Cloudflare Tunnel", "🌐")
            + "\nLocal port bhejo, jaise <code>8080</code>."
            + "\n<i>cloudflared server par hona chahiye. Public URL yahin milega.</i>",
            reply_markup=kb_actions(uid))
        return True

    if text == "⛔ Stop Tunnel":
        with _proc_lock:
            tunnel = RUNNING.get(bid, {}).get("tunnel")
        if tunnel and tunnel.poll() is None:
            try:
                _terminate(tunnel, grace_seconds=2.0)
                with _proc_lock:
                    if bid in RUNNING:
                        RUNNING[bid]["tunnel"] = None
                bot.send_message(m.chat.id, premium_success("Tunnel Stopped"), reply_markup=kb_actions(uid))
            except Exception as exc:
                bot.send_message(m.chat.id, premium_error("Tunnel Stop Failed", esc(exc)),
                                 reply_markup=kb_actions(uid))
        else:
            bot.send_message(m.chat.id, premium_warn("No Tunnel", "Koi tunnel chal nahi raha."), reply_markup=kb_actions(uid))
        return True

    if text == "🗃 Backup":
        MENU_LEVEL[uid] = "backup"
        STATES.pop(uid, None)
        bot.send_message(m.chat.id, premium_title("Backup", "🗃"), reply_markup=kb_backup())
        return True

    if text == "✏️ Edit":
        MENU_LEVEL[uid] = "edit"
        STATES.pop(uid, None)
        bot.send_message(m.chat.id, premium_title("Edit Bot", "✏️"), reply_markup=kb_edit())
        return True

    if text == "📋 Clone Bot":
        try:
            new_rec = clone_bot(uid, bid)
            if new_rec:
                clone_files = project_files(new_rec["id"])
                bot.send_message(m.chat.id,
                    premium_success("Bot Cloned",
                        f"🤖 {premium_label('Name')}: <b>{esc(new_rec['name'])}</b>\n"
                        f"🆔 {premium_label('ID')}: <code>{new_rec['id']}</code>\n"
                        f"🗂 {premium_label('Files')}: {len(clone_files)} · "
                        f"💾 {_bot_disk_usage_mb(new_rec['id']):.1f} MB\n\n"
                        "⚠️ Clone mein <b>same env vars (same BOT_TOKEN)</b> copy hue hain. "
                        "Clone start karne se pehle 🔐 Env Vars mein token badal do, "
                        "warna 409 Conflict aayega. Clone abhi band hai."),
                    reply_markup=kb_actions(uid))
            else:
                bot.send_message(m.chat.id, premium_error("Clone Failed"), reply_markup=kb_actions(uid))
        except Exception as exc:
            bot.send_message(m.chat.id, premium_error("Clone Failed", esc(exc)),
                             reply_markup=kb_actions(uid))
        return True

    if text == "🗑 Delete Bot":
        MENU_LEVEL[uid] = "delete_confirm"
        STATES.pop(uid, None)
        bot.send_message(m.chat.id,
            premium_warn("Delete Bot")
            + f"\n<b>{esc(str(b.get('name', 'My Bot')))}</b> aur saari files delete kar dein?\n"
            f"💾 Disk: {_bot_disk_usage_mb(bid):.1f} MB · "
            f"{'🟢 Running hai — pehle band hoga.' if running else '🔴 Stopped hai.'}\n\n"
            "⚠️ Yeh wapas nahi aayega. Pehle 🗃 Backup le lo agar chahiye.\n"
            "Tap 🔴 YES DELETE to confirm.",
            reply_markup=kb_delete_confirm())
        return True

    return False


def _handle_menu_button(m: types.Message, uid: int, text: str) -> bool:
    level = MENU_LEVEL.get(uid, "main")

    bid_sel = SELECTED_BOT.get(uid)
    if bid_sel and bid_sel in LIVE_LOGS_STOP:
        LIVE_LOGS_STOP[bid_sel].set()
        LIVE_LOGS_ACTIVE.pop(bid_sel, None)

    if text == "📦 My Bots":
        show_bots(m.chat.id, uid, page=0)
        return True
    if text == "⬅️ Prev Page":
        show_bots(m.chat.id, uid, page=BOTS_PAGE.get(uid, 0) - 1)
        return True
    if text == "➡️ Next Page":
        show_bots(m.chat.id, uid, page=BOTS_PAGE.get(uid, 0) + 1)
        return True
    if text == "➕ Upload Bot":
        set_state(uid, "upload_new")
        bot.send_message(m.chat.id,
            premium_title("Upload Bot", "➕") + "\n"
            "📤 <code>.py</code> / <code>.js</code> / <code>.zip</code> file bhejo — "
            "bot auto-create + auto-start hoga!\n"
            f"📦 {premium_label('Max Size')}: {_MAX_MB} MB\n"
            "💡 ZIP nested folder chalega, <code>.env</code> auto-import hoga.",
            parse_mode="HTML",
            reply_markup=kb_main())
        MENU_LEVEL[uid] = "main"
        return True
    if text == "🐙 GitHub Host":
        set_state(uid, "github_url")
        bot.send_message(m.chat.id,
            premium_title("GitHub Host", "🐙") + "\n"
            "Repo URL bhejo:\n"
            "• <code>https://github.com/user/repo</code>\n"
            "• Branch: <code>https://github.com/user/repo@branch-name</code>\n\n"
            "🔒 Private repo ke liye pehle <code>/token</code> set karo.",
            reply_markup=kb_main())
        MENU_LEVEL[uid] = "main"
        return True
    if text == "📊 Dashboard":
        show_dashboard(m.chat.id, uid)
        return True
    if text == "❔ Help":
        cmd_help(m)
        return True
    if text == "⬅️ Main Menu":
        _reset_menus(uid)
        MENU_LEVEL[uid] = "main"
        send_home(m.chat.id, uid)
        return True
    if text == "⬅️ My Bots":
        show_bots(m.chat.id, uid)
        return True
    if text == "⬅️ Bot Menu":
        bid = SELECTED_BOT.get(uid)
        if bid:
            show_bot_card(m.chat.id, uid, bid)
        else:
            show_bots(m.chat.id, uid)
        return True
    if text == "⬅️ Cancel":
        bid = SELECTED_BOT.get(uid)
        if bid:
            show_bot_card(m.chat.id, uid, bid)
        else:
            send_home(m.chat.id, uid)
        return True

    if level == "bots":
        mm = re.match(r"^(\d+)\.\s", text)
        if mm:
            try:
                idx = int(mm.group(1)) - 1
                bots = BOT_INDEX.get(uid, [])
                if 0 <= idx < len(bots):
                    show_bot_card(m.chat.id, uid, bots[idx])
                    return True
            except Exception:
                pass

    if level == "actions":
        bid = SELECTED_BOT.get(uid)
        if bid and _handle_bot_action(m, uid, text, bid):
            return True

    if level == "env":
        bid = SELECTED_BOT.get(uid)
        if not bid or not owned_bot(uid, bid):
            send_home(m.chat.id, uid)
            return True
        if text == "👁 Show Vars":
            show_env(m.chat.id, uid, bid)
            return True
        if text == "➕ Set Variable":
            set_state(uid, "env_set", bid)
            bot.send_message(m.chat.id, premium_title("Set Variable", "➕")
                             + "\n<code>KEY=VALUE</code> bhejo.", reply_markup=kb_env())
            return True
        if text == "📥 Bulk Import":
            set_state(uid, "env_bulk", bid)
            bot.send_message(m.chat.id,
                premium_title("Bulk Import", "📥")
                + "\nHar line mein ek var:\n<code>KEY1=val1\nKEY2=val2</code>",
                reply_markup=kb_env())
            return True
        if text == "➖ Delete Variable":
            set_state(uid, "env_delete", bid)
            bot.send_message(m.chat.id, premium_title("Delete Variable", "➖")
                             + "\nVariable ka naam bhejo.",
                             reply_markup=kb_env())
            return True

    if level == "backup":
        bid = SELECTED_BOT.get(uid)
        if not bid or not owned_bot(uid, bid):
            send_home(m.chat.id, uid)
            return True
        if text == "⬇️ Download Backup":
            try:
                b = get_bot(bid)
                raw = make_backup(bid)
                buf = io.BytesIO(raw)
                with zipfile.ZipFile(io.BytesIO(raw)) as _zf:
                    _nfiles = len([n for n in _zf.namelist() if not n.endswith("/")])
                bot.send_document(m.chat.id, buf,
                    caption=(f"🗃 {premium_label('Full Backup')} · {_nfiles} files · "
                             f"{_format_bytes(len(raw))} · "
                             f"{time.strftime('%d %b %H:%M UTC', time.gmtime())} · integrity ✅"),
                    visible_file_name=f"{safe_name(str((b or {}).get('name', bid)))}-{bid}.zip",
                    reply_markup=kb_backup())
                audit("backup", uid, bid, f"size={len(raw)}")
            except Exception as exc:
                bot.send_message(m.chat.id, premium_error("Backup Failed", esc(exc)),
                                 reply_markup=kb_backup())
            return True
        if text == "♻️ Restore Backup":
            set_state(uid, "restore_zip", bid)
            bot.send_message(m.chat.id,
                premium_warn("Restore Backup",
                             "ZIP backup bhejo. Current source files replace ho "
                             "jayengi, bot band ho jayega."),
                reply_markup=kb_backup())
            return True

    if level == "edit":
        bid = SELECTED_BOT.get(uid)
        if not bid or not owned_bot(uid, bid):
            send_home(m.chat.id, uid)
            return True
        if text == "✏️ Rename":
            set_state(uid, "rename", bid)
            bot.send_message(m.chat.id, premium_title("Rename Bot", "✏️") + "\nNaya naam bhejo (max 200 chars).",
                             reply_markup=kb_edit())
            return True
        if text == "🎯 Set Entry":
            root = project_dir(bid)
            cands = [p.relative_to(root).as_posix() for p in project_files(bid)
                     if p.suffix.lower() in {".py", ".js", ".mjs", ".cjs"}]
            set_state(uid, "entry_set", bid)
            hint = "\n".join(f"• <code>{esc(c[:120])}</code>" for c in cands[:15]) or "(none)"
            if len(cands) > 15:
                hint += f"\n• ... aur {len(cands) - 15} files"
            bot.send_message(m.chat.id,
                premium_title("Set Entry", "🎯")
                + f"\nEntry file ka path bhejo:\n{hint}", reply_markup=kb_edit())
            return True
        if text == "⏰ Daily Restart":
            b = get_bot(bid)
            current = (b.get("daily_restart") or "").strip()
            current_txt = (f"<code>{esc(current)} UTC = {_utc_to_ist(current)} IST</code>"
                           if current else "<code>(disabled)</code>")
            bot.send_message(
                m.chat.id,
                premium_title("Daily Auto-Restart", "⏰") + "\n"
                f"🕒 {premium_label('Current')}: {current_txt}\n\n"
                "Time bhejo:\n"
                "• IST mein: <code>10:00 IST</code>\n"
                "• UTC mein: <code>04:30</code> ya <code>04:30 UTC</code>\n"
                "• Band karne ke liye: <code>off</code>",
                parse_mode="HTML",
                reply_markup=kb_edit(),
            )
            set_state(uid, "daily_restart_set", bid)
            return True

    if level == "files":
        bid = SELECTED_BOT.get(uid)
        if not bid or not owned_bot(uid, bid):
            send_home(m.chat.id, uid)
            return True
        if text == "📋 List Files":
            show_files(m.chat.id, uid, bid)
            return True
        if text == "➕ Upload File":
            set_state(uid, "upload_file", bid)
            bot.send_message(m.chat.id, premium_title("Upload File", "➕") + "\nFile bhejo, add/replace ho jayegi.",
                             reply_markup=kb_files())
            return True
        if text == "⬇️ Download File":
            set_state(uid, "file_download", bid)
            bot.send_message(m.chat.id, premium_title("Download File", "⬇️") + "\nFile ka path bhejo.",
                             reply_markup=kb_files())
            return True
        if text == "⬇️ Download Project":
            try:
                b = get_bot(bid)
                raw = make_backup(bid)
                buf = io.BytesIO(raw)
                with zipfile.ZipFile(io.BytesIO(raw)) as _zf:
                    _nfiles = len([n for n in _zf.namelist() if not n.endswith("/")])
                bot.send_document(m.chat.id, buf,
                    caption=(f"🗃 {premium_label('Project Backup')} · {_nfiles} files · "
                             f"{_format_bytes(len(raw))} · integrity ✅"),
                    visible_file_name=f"{safe_name(str((b or {}).get('name', bid)))}-{bid}.zip",
                    reply_markup=kb_files())
            except Exception as exc:
                bot.send_message(m.chat.id, premium_error("Download Failed", esc(exc)),
                                 reply_markup=kb_files())
            return True
        if text == "🗑 Delete File":
            set_state(uid, "file_delete", bid)
            bot.send_message(m.chat.id, premium_title("Delete File", "🗑")
                             + "\nFile ka path bhejo.",
                             reply_markup=kb_files())
            return True
        if text == "👀 View File":
            set_state(uid, "file_view", bid)
            bot.send_message(m.chat.id, premium_title("View File", "👀")
                             + "\nFile ka path bhejo, content yahin dikha dunga.",
                             reply_markup=kb_files())
            return True
        if text == "➕ Create File":
            set_state(uid, "file_create_name", bid)
            bot.send_message(m.chat.id, premium_title("Create File", "➕")
                             + "\nNayi file ka naam/path bhejo, jaise <code>notes.txt</code>.",
                             reply_markup=kb_files())
            return True

    if level == "pip":
        bid = SELECTED_BOT.get(uid)
        if not bid or not owned_bot(uid, bid):
            send_home(m.chat.id, uid)
            return True
        if text == "📦 Install Packages":
            set_state(uid, "pip_install", bid)
            bot.send_message(m.chat.id,
                premium_title("Install Packages", "📦") + "\n"
                "Packages space se alag karke bhejo, jaise "
                "<code>requests python-dotenv</code>\n\n"
                "Ya bhejo:\n<code>requirements</code> → requirements.txt install\n"
                "<code>auto</code> → imports scan karke missing install",
                reply_markup=kb_pip())
            return True
        if text == "📋 Installed Packages":
            ok, out = pip_list_packages(bid)
            if ok:
                send_pre_chunks(m.chat.id, premium_title("Installed Packages", "📋"),
                                out, reply_markup=kb_pip())
            else:
                bot.send_message(m.chat.id, premium_error("Pip List Failed", esc(out)),
                                 reply_markup=kb_pip())
            return True
        if text == "📄 Requirements":
            req = find_requirements(project_dir(bid))
            if req is None:
                bot.send_message(m.chat.id, premium_warn(
                    "Requirements", "requirements.txt nahi mila."),
                    reply_markup=kb_pip())
            else:
                try:
                    content = req.read_text(errors="replace")[:20000]
                except Exception as exc:
                    content = f"Read error: {exc}"
                send_pre_chunks(m.chat.id, premium_title("Requirements", "📄"),
                                content or "(empty)", reply_markup=kb_pip())
            return True
        if text == "🗑 Uninstall Package":
            set_state(uid, "pip_uninstall", bid)
            bot.send_message(m.chat.id,
                premium_title("Uninstall Package", "🗑")
                + "\nPackage naam bhejo, jaise <code>requests</code>.",
                reply_markup=kb_pip())
            return True


    if level == "delete_confirm":
        bid = SELECTED_BOT.get(uid)
        if not bid or not owned_bot(uid, bid):
            send_home(m.chat.id, uid)
            return True
        if text == "🔴 YES DELETE":
            b = get_bot(bid) or {}


            with _get_bot_lock(bid):
                mutate_bot(bid, desired_running=False)
                stop_process(bid)
                d = db_load()
                d["bots"].pop(bid, None)
                db_save(d)
                shutil.rmtree(project_dir(bid), ignore_errors=True)
                shutil.rmtree(SANDBOX_DIR / bid, ignore_errors=True)
            SELECTED_BOT.pop(uid, None)
            MENU_LEVEL[uid] = "main"
            audit("delete", uid, bid, f"name={b.get('name', '')}")
            bot.send_message(m.chat.id, premium_success("Bot Deleted",
                             f"<b>{esc(str(b.get('name', 'My Bot')))}</b> aur saari files delete ho gayin."),
                             reply_markup=kb_main())
            return True

    return False


@bot.message_handler(content_types=["text"])
def on_text(m: types.Message) -> None:
    if not guard(m):
        return
    uid = m.from_user.id
    text = (m.text or "").strip()
    if not text:
        return
    if throttled(uid):
        return

    text = normalize_button_text(text)

    if _handle_menu_button(m, uid, text):
        return

    st = STATES.get(uid)
    if not st:
        return
    flow = st.get("flow")
    bid = st.get("bot_id")
    b = owned_bot(uid, bid) if bid else None

    if flow in {"upload_new", "upload_file", "restore_zip"}:
        bot.reply_to(m, premium_warn("File Bhejo", "Please send the file, or /cancel."),
                     reply_markup=current_kb(uid))
        return

    def _restart_note(bot_id: Optional[str]) -> str:
        if not bot_id:
            return ""
        stt = RUNNING.get(bot_id)
        if stt and stt.get("proc") and stt["proc"].poll() is None:
            return "\n\n⚠️ Bot chal raha hai — change apply karne ke liye 🔄 Restart dabao."
        return "\n\nBot band hai, next 🟢 Start par naya value use hoga."

    try:
        if flow == "github_url":
            if MAX_BOTS_PER_USER and len(user_bots(uid)) >= MAX_BOTS_PER_USER:
                raise ValueError(f"Bot limit ho gaya hai ({MAX_BOTS_PER_USER} bots). Pehle ek bot delete karo.")
            parsed = parse_github_url(text)
            if not parsed:
                raise ValueError(
                    "Sahi GitHub URL bhejo, jaise:\n"
                    "https://github.com/user/repo\n"
                    "Branch: https://github.com/user/repo@branch-name"
                )
            owner, repo_name, branch = parsed
            rec = _create_record(uid, repo_name, "github")
            root = project_dir(rec["id"])
            token = get_github_token(uid)
            tmp = Path(tempfile.mkdtemp(prefix="ghclone-", dir=str(PROJECTS_DIR)))
            try:
                status = bot.reply_to(m, premium_title("GitHub Clone", "🐙") + f"\nCloning <b>{esc(owner)}/{esc(repo_name)}</b>"
                                      + (f" @ <code>{esc(branch)}</code>" if branch else "") + "...",
                                      parse_mode="HTML")
                ok, msg = clone_public_github(text, tmp / "repo", token=token)
                if not ok:
                    shutil.rmtree(root, ignore_errors=True)
                    d = db_load()
                    d["bots"].pop(rec["id"], None)
                    db_save(d)
                    raise ValueError(msg)
                repo = tmp / "repo"
                copied = 0
                copied_bytes = 0
                for p in repo.rglob("*"):
                    if p.is_dir() or p.is_symlink():
                        continue
                    if any(x in {".git", ".venv", "__pycache__", "node_modules"}
                           for x in p.relative_to(repo).parts):
                        continue
                    copied += 1
                    copied_bytes += p.stat().st_size
                    if MAX_FILES and copied > MAX_FILES:
                        raise ValueError(f"Repo mein bahut zyada files hain (>{MAX_FILES}).")
                    if MAX_EXTRACTED and copied_bytes > MAX_EXTRACTED:
                        raise ValueError(
                            f"Repo bahut bada hai (>{MAX_EXTRACTED // (1024 * 1024)} MB).")
                    rel = p.relative_to(repo).as_posix()
                    dest = safe_project_path(root, rel, allow_env=True)
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(p, dest)
                if not any((root / n).is_file() for n in _ENTRY_NAMES) and not any(
                        q.is_file() and q.suffix.lower() in {".py", ".js", ".mjs", ".cjs"}
                        for q in root.rglob("*")):
                    raise ValueError("Repo mein koi .py/.js bot file nahi mili.")
                flatten_single_folder(root)
                entry = detect_entry(root)
                env_imported = _import_env_from_project(rec["id"])
                mutate_bot(rec["id"], name=repo_name, entry=entry,
                           github_url=f"https://github.com/{owner}/{repo_name}",
                           github_branch=branch or "",
                           github_updated_at=int(time.time()))
                audit("github_clone", uid, rec["id"], f"repo={owner}/{repo_name} branch={branch or 'default'}")
                try:
                    bot.edit_message_text(
                        premium_title("Cloned Successfully", "✅") + f"\n<b>{esc(owner)}/{esc(repo_name)}</b>"
                        + (f" @ <code>{esc(branch)}</code>" if branch else "")
                        + f"\n🎯 {premium_label('Entry')}: <code>{esc(entry)}</code>"
                        + f"\n🗂 {premium_label('Files')}: {copied} · {_format_bytes(copied_bytes)}"
                        + (f"\n🔐 {env_imported} env vars import hue" if env_imported else "")
                        + "\n\nAb 🔐 Env Vars mein BOT_TOKEN set karke 🟢 Start dabao.",
                        chat_id=status.chat.id, message_id=status.message_id,
                        parse_mode="HTML")
                except Exception:
                    pass
            except Exception:

                shutil.rmtree(root, ignore_errors=True)
                d = db_load()
                d["bots"].pop(rec["id"], None)
                db_save(d)
                raise
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            STATES.pop(uid, None)
            show_bot_card(m.chat.id, uid, rec["id"])
            return

        if flow == "gh_token":
            save_user(uid, gh_token_enc=encrypt_secret(text), gh_token="")
            STATES.pop(uid, None)
            bot.reply_to(m, premium_success("GitHub Token Saved",
                                            "Encrypted save ho gaya.\n"
                                            "⚠️ Upar wala token wala message chat se delete kar do."),
                         reply_markup=current_kb(uid))
            return

        if flow == "env_set":
            if not b:
                raise ValueError("Bot not found")
            if "=" not in text:
                raise ValueError("Format: KEY=VALUE")
            key, val = text.split("=", 1)
            key, val = key.strip(), val.strip()
            if key.startswith("export "):
                key = key[7:].strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
                val = val[1:-1]
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", key):
                raise ValueError("Invalid naam — sirf letters, digits aur _ chalenge, number se start nahi.")
            if key in BLOCKED_ENV:
                raise ValueError(f"'{key}' reserved hai, set nahi ho sakta.")
            if len(val) > 4000:
                raise ValueError("Value bahut lambi hai (max 4000 chars).")
            envs = decrypt_obj(b.get("env_enc", ""))
            overwritten = key in envs
            envs[key] = val
            mutate_bot(bid, env_enc=encrypt_obj(envs),
                       env_changed_at=int(time.time()))
            STATES.pop(uid, None)
            warn = ""
            if not val:
                warn = "\n⚠️ Value empty hai."
            elif val != val.strip():
                warn = "\n⚠️ Value ke aage/peeche spaces hain."
            bot.reply_to(m, premium_success(
                "Variable Saved",
                f"<code>{esc(key)}</code> = <code>{esc(_mask_env_value(key, val))}</code> (encrypted)"
                + (" — purani value replace ho gayi." if overwritten else ".")
                + warn + _restart_note(bid)),
                reply_markup=kb_env())
            return

        if flow == "env_bulk":
            if not b:
                raise ValueError("Bot not found")
            parsed, skipped = parse_env_bulk(text)
            if not parsed and not skipped:
                raise ValueError("Koi KEY=VALUE line nahi mili.")
            envs = decrypt_obj(b.get("env_enc", ""))
            overwritten = [k for k in parsed if k in envs]
            envs.update(parsed)
            mutate_bot(bid, env_enc=encrypt_obj(envs),
                       env_changed_at=int(time.time()))
            STATES.pop(uid, None)
            lines = [premium_success("Bulk Import Complete",
                                      f"{len(parsed)} variables added/updated.")]
            if overwritten:
                lines.append(f"♻️ Replace hue: {', '.join(overwritten[:10])}")
            if skipped:
                lines.append("\n⚠️ Skipped lines:")
                lines.extend(f"• {s}" for s in skipped[:15])
                if len(skipped) > 15:
                    lines.append(f"• ... aur {len(skipped) - 15} lines")
            bot.reply_to(m, "\n\n".join(lines) + _restart_note(bid),
                         reply_markup=kb_env())
            return

        if flow == "env_delete":
            if not b:
                raise ValueError("Bot not found")
            envs = decrypt_obj(b.get("env_enc", ""))
            if text not in envs:
                STATES.pop(uid, None)
                bot.reply_to(m, premium_warn("Variable Nahi Mila",
                                             f"<code>{esc(text)}</code> naam ka variable hai hi nahi."),
                             reply_markup=kb_env())
                return
            envs.pop(text, None)
            mutate_bot(bid, env_enc=encrypt_obj(envs),
                       env_changed_at=int(time.time()))
            STATES.pop(uid, None)
            bot.reply_to(m, premium_success("Variable Deleted",
                                            f"<code>{esc(text)}</code> delete ho gaya."
                                            + _restart_note(bid)),
                         reply_markup=kb_env())
            return

        if flow == "pip_install":
            if not b:
                raise ValueError("Bot not found")
            if _bot_busy(bid):
                raise ValueError("Bot par start/restart chal raha hai — pehle woh complete hone do.")
            low = text.lower()
            status = bot.reply_to(m, premium_title("Installing Packages", "📦")
                                  + "\n<i>Thoda time lagega...</i>")


            with _get_bot_lock(bid):
                if low == "requirements":
                    ok, out = install_requirements(bid)
                elif low == "auto":
                    ok, msg = ensure_venv(bid)
                    if not ok:
                        raise ValueError(msg)
                    miss = missing_imports(project_dir(bid), _venv_python(project_dir(bid)))
                    if not miss:
                        STATES.pop(uid, None)
                        bot.reply_to(m, premium_success("All Imports OK",
                                                        "Koi package missing nahi."),
                                     reply_markup=kb_pip())
                        return
                    ok, out = install_requirements(bid, miss)
                else:
                    pkgs = text.split()
                    ok, out = install_requirements(bid, pkgs)
            STATES.pop(uid, None)
            try:
                bot.edit_message_text(
                    (premium_success("Packages Installed") if ok
                     else premium_error("Install Failed"))
                    + "\n<pre>" + esc(out[-2500:]) + "</pre>"
                    + (_restart_note(bid) if ok else ""),
                    chat_id=status.chat.id, message_id=status.message_id,
                    reply_markup=kb_pip())
            except Exception:
                bot.reply_to(m, (premium_success("Packages Installed") if ok
                                 else premium_error("Install Failed"))
                             + "\n<pre>" + esc(out[-2500:]) + "</pre>",
                             reply_markup=kb_pip())
            return

        if flow == "pip_uninstall":
            if not b:
                raise ValueError("Bot not found")
            if _bot_busy(bid):
                raise ValueError("Bot par start/restart chal raha hai — pehle woh complete hone do.")
            pkgs = text.split()
            if not pkgs:
                raise ValueError("Package naam bhejo, jaise requests.")
            status = bot.reply_to(m, premium_title("Uninstalling", "🗑")
                                  + f"\n<code>{esc(' '.join(pkgs))}</code>")
            with _get_bot_lock(bid):
                ok, out = pip_uninstall(bid, pkgs)
            STATES.pop(uid, None)
            try:
                bot.edit_message_text(
                    (premium_success("Uninstalled") if ok
                     else premium_error("Uninstall Failed"))
                    + "\n<pre>" + esc(out[-2000:]) + "</pre>"
                    + (_restart_note(bid) if ok else ""),
                    chat_id=status.chat.id, message_id=status.message_id,
                    reply_markup=kb_pip())
            except Exception:
                bot.reply_to(m, premium_success("Uninstalled") if ok
                             else premium_error("Uninstall Failed", esc(out[-1000:])),
                             reply_markup=kb_pip())
            return

        if flow == "tunnel_port":
            if not b:
                raise ValueError("Bot not found")
            if not text.isdigit() or not 1 <= int(text) <= 65535:
                raise ValueError("Sahi port bhejo (1–65535), jaise 8080.")
            port = int(text)
            cf = shutil.which("cloudflared")
            if not cf:
                raise ValueError("cloudflared server par installed nahi hai.")
            with _get_bot_lock(bid):
                with _proc_lock:
                    old = RUNNING.get(bid, {}).get("tunnel")
                if old and old.poll() is None:
                    _terminate(old, grace_seconds=2.0)
                with _log_path(bid).open("ab") as log:
                    tunnel = subprocess.Popen(
                        [cf, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{port}"],
                        cwd=project_dir(bid), stdout=log, stderr=subprocess.STDOUT,
                        start_new_session=(os.name != "nt"))
                with _proc_lock:
                    RUNNING.setdefault(bid, {"proc": None, "started": time.time(),
                                             "tunnel": None})["tunnel"] = tunnel
                time.sleep(1.0)
                if tunnel.poll() is not None:
                    with _proc_lock:
                        if RUNNING.get(bid, {}).get("tunnel") is tunnel:
                            RUNNING[bid]["tunnel"] = None
                    raise ValueError(
                        "Tunnel start hote hi band ho gaya. 📜 Logs check karo — "
                        "bot us port par chal raha hai ya nahi, confirm karo.")
            STATES.pop(uid, None)
            url = ""
            for _ in range(5):
                url = _extract_tunnel_url(bid)
                if url:
                    break
                time.sleep(1.0)
            if url:
                bot.reply_to(m, premium_success(
                    "Tunnel Live",
                    f"🌐 {premium_label('Public URL')}: "
                    f"<a href=\"{esc(url)}\">{esc(url)}</a>\n"
                    f"🎯 {premium_label('Local Port')}: <code>{port}</code>"),
                    reply_markup=kb_actions(uid))
            else:
                bot.reply_to(m, premium_success(
                    "Tunnel Started",
                    f"🎯 {premium_label('Local Port')}: <code>{port}</code>\n"
                    "Public URL abhi logs mein nahi aaya — thodi der baad "
                    "📊 Status ya 📜 Logs mein milega."),
                    reply_markup=kb_actions(uid))
            return

        if flow == "daily_restart_set":
            if not b:
                raise ValueError("Bot not found")
            val = text.strip().lower()
            if val in ("off", "disable", "none", ""):
                mutate_bot(bid, daily_restart="", last_daily_restart=0)
                STATES.pop(uid, None)
                bot.reply_to(m, premium_success("Daily Restart Disabled"),
                             reply_markup=kb_edit())
                return
            parsed = parse_daily_restart_input(text)
            if not parsed:
                raise ValueError(
                    "Format: HH:MM, HH:MM UTC, HH:MM IST (e.g. 10:00 IST) or 'off'")
            normalized, display = parsed
            mutate_bot(bid, daily_restart=normalized, last_daily_restart=0)
            STATES.pop(uid, None)
            bot.reply_to(
                m,
                premium_success("Daily Restart Set",
                                f"⏰ <code>{esc(display)}</code>\n"
                                "Bot roz is time par auto-restart hoga."),
                parse_mode="HTML",
                reply_markup=kb_edit(),
            )
            return

        if flow == "rename":
            if not b:
                raise ValueError("Bot not found")
            clean_name = re.sub(r"\s+", " ", text).strip()
            if not clean_name or len(clean_name) > 200:
                raise ValueError("Name 1–200 chars")
            mutate_bot(bid, name=clean_name)
            STATES.pop(uid, None)
            bot.reply_to(m, premium_success("Renamed", f"🤖 <b>{esc(clean_name)}</b>"), reply_markup=kb_edit())
            return

        if flow == "entry_set":
            if not b:
                raise ValueError("Bot not found")
            root = project_dir(bid)
            try:
                target = safe_project_path(root, text)
            except ValueError:
                raise ValueError("Invalid entry file — list mein se exact path bhejo.")
            if not target.is_file() or target.suffix.lower() not in {".py", ".js", ".mjs", ".cjs"}:
                raise ValueError("Invalid entry file — list mein se exact path bhejo.")
            mutate_bot(bid, entry=target.relative_to(root).as_posix(), deps_signature="")
            STATES.pop(uid, None)
            bot.reply_to(m, premium_success("Entry Set",
                                            f"🎯 <code>{esc(text)}</code>"
                                            + _restart_note(bid)),
                         reply_markup=kb_edit())
            return

        if flow == "file_delete":
            if not b:
                raise ValueError("Bot not found")
            target = safe_project_path(project_dir(bid), text)
            if not target.is_file() or target.name.startswith(".hosting.log"):
                raise ValueError("Not found or protected")
            was_entry = target.relative_to(project_dir(bid)).as_posix() == str(b.get("entry", ""))
            target.unlink()
            STATES.pop(uid, None)
            warn = ("\n⚠️ Yeh entry file thi! 🎯 Set Entry se dusri file select karo, "
                    "warna bot start nahi hoga." if was_entry else "")
            _invalidate_disk_cache(bid)
            bot.reply_to(m, premium_success("File Deleted",
                                            f"<code>{esc(text)}</code>{warn}"),
                         reply_markup=kb_files())
            return

        if flow == "file_download":
            if not b:
                raise ValueError("Bot not found")
            target = safe_project_path(project_dir(bid), text)
            if not target.is_file():
                raise ValueError("Not found")
            if target.stat().st_size > 49 * 1024 * 1024:
                raise ValueError("File bahut badi hai (>49 MB, Telegram limit). Download Project use karo.")
            with target.open("rb") as fh:
                buf = io.BytesIO(fh.read())
            bot.send_document(m.chat.id, buf,
                caption=(f"📄 <code>{esc(text)}</code> · "
                         f"{_format_bytes(target.stat().st_size)}"),
                visible_file_name=target.name,
                reply_markup=kb_files())
            STATES.pop(uid, None)
            return

        if flow == "file_view":
            if not b:
                raise ValueError("Bot not found")
            target = safe_project_path(project_dir(bid), text)
            if not target.is_file():
                raise ValueError("File nahi mili — 📋 List Files se exact path dekho.")
            if target.name.startswith(".hosting.log") or target.name == "bot_meta.json":
                raise ValueError("Yeh panel ki reserved file hai.")
            if target.stat().st_size > 20000:
                raise ValueError("File badi hai (>20 KB) — ⬇️ Download File use karo.")
            content = target.read_bytes().decode("utf-8", "replace")
            STATES.pop(uid, None)
            send_pre_chunks(m.chat.id,
                            premium_title(f"View: {text}", "👀"),
                            content or "(empty file)",
                            reply_markup=kb_files())
            return

        if flow == "file_create_name":
            if not b:
                raise ValueError("Bot not found")
            target = safe_project_path(project_dir(bid), text)
            if target.name.startswith(".hosting.log") or target.name == "bot_meta.json":
                raise ValueError("Yeh naam reserved hai.")
            if target.exists():
                raise ValueError("File pehle se hai — 👀 View File ya ➕ Upload File use karo.")
            set_state(uid, "file_create_content", bid,
                      filename=target.relative_to(project_dir(bid)).as_posix())
            bot.reply_to(m, premium_title("Create File", "➕")
                         + f"\n📄 <code>{esc(text)}</code>\n"
                         + "Ab file ka content bhejo (max 50000 chars).",
                         reply_markup=kb_files())
            return

        if flow == "file_create_content":
            if not b:
                raise ValueError("Bot not found")
            filename = str(st.get("filename") or "")
            if not filename:
                raise ValueError("Pehle file ka naam bhejo.")
            if len(text) > 50000:
                raise ValueError("Content bahut bada hai (max 50000 chars).")
            target = safe_project_path(project_dir(bid), filename)
            if target.exists():
                raise ValueError("File pehle se hai.")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            _invalidate_disk_cache(bid)
            STATES.pop(uid, None)
            bot.reply_to(m, premium_success(
                "File Created",
                f"📄 <code>{esc(filename)}</code> · {_format_bytes(len(text.encode()))}"
                + _restart_note(bid)),
                reply_markup=kb_files())
            return

        STATES.pop(uid, None)
    except Exception as exc:
        STATES.pop(uid, None)
        bot.reply_to(m, premium_error("Galti Ho Gayi", esc(exc)),
                     reply_markup=current_kb(uid))


def monitor_loop() -> None:
    while True:
        try:
            data = db_load()
            now = time.time()
            for bid, b in list(data.get("bots", {}).items()):
                try:
                    with _proc_lock:
                        state = RUNNING.get(bid)
                    proc = state.get("proc") if state else None
                    alive = bool(proc and proc.poll() is None)

                    if alive and psutil and state and state.get("proc"):
                        try:
                            mem_mb, cpu_pct = _proc_stats(state["proc"])
                            for _kind, _pct, _usage in (
                                    ("RAM", (mem_mb / MAX_BOT_RAM_MB * 100) if MAX_BOT_RAM_MB else 0,
                                     f"{mem_mb:.0f} / {MAX_BOT_RAM_MB} MB"),
                                    ("CPU", (cpu_pct / MAX_BOT_CPU_PCT * 100) if MAX_BOT_CPU_PCT else 0,
                                     f"{cpu_pct:.1f}% / {MAX_BOT_CPU_PCT:.1f}%")):
                                if 80 < _pct <= 100:
                                    _wk = (bid, _kind)
                                    if now - _RESOURCE_WARN_AT.get(_wk, 0) > 3600:
                                        _RESOURCE_WARN_AT[_wk] = now
                                        try:
                                            bot.send_message(
                                                _safe_int(b.get("owner", 0)),
                                                premium_warn(
                                                    f"{_kind} High Warning",
                                                    f"🤖 {premium_label('Bot')}: "
                                                    f"<b>{esc(str(b.get('name', 'My Bot')))}</b>\n"
                                                    f"{premium_label(_kind)}: {_usage} "
                                                    f"{premium_bar(_pct)}\n"
                                                    "Limit cross hua toh bot band ho jayega."),
                                                parse_mode="HTML")
                                        except Exception:
                                            pass

                            if MAX_BOT_CPU_PCT and cpu_pct > MAX_BOT_CPU_PCT and not _bot_busy(bid):
                                write_log(bid, f"CPU overuse ({cpu_pct:.1f}% > {MAX_BOT_CPU_PCT:.1f}%) — killing")
                                mutate_bot(bid, resource_killed=True, failed_state=True,
                                           failed_reason=f"CPU limit: {cpu_pct:.1f}%")
                                stop_process(bid)
                                try:
                                    bot.send_message(_safe_int(b.get("owner", 0)),
                                        premium_error("CPU Limit Exceeded",
                                            f"🤖 {premium_label('Bot')}: <b>{esc(str(b.get('name', 'My Bot')))}</b>\n"
                                            f"🔥 {premium_label('CPU')}: {cpu_pct:.1f}% / {MAX_BOT_CPU_PCT:.1f}% "
                                            f"{premium_bar(cpu_pct / MAX_BOT_CPU_PCT * 100)}\n"
                                            "Bot stopped; code optimize karke phir Start dabao."),
                                        parse_mode="HTML")
                                except Exception:
                                    pass
                                continue
                            if MAX_BOT_RAM_MB and mem_mb > MAX_BOT_RAM_MB and not _bot_busy(bid):
                                write_log(bid, f"RAM overuse ({mem_mb:.0f}MB > {MAX_BOT_RAM_MB}MB) — killing")
                                mutate_bot(bid, resource_killed=True, failed_state=True,
                                           failed_reason=f"RAM limit: {mem_mb:.0f} MB")
                                stop_process(bid)
                                try:
                                    bot.send_message(_safe_int(b.get("owner", 0)),
                                        premium_error("RAM Limit Exceeded",
                                            f"🤖 {premium_label('Bot')}: <b>{esc(str(b.get('name', 'My Bot')))}</b>\n"
                                            f"🧠 {premium_label('RAM')}: {mem_mb:.0f} / {MAX_BOT_RAM_MB} MB "
                                            f"{premium_bar(mem_mb / MAX_BOT_RAM_MB * 100)}\n"
                                            "Bot stopped; memory leak check karke phir Start dabao."),
                                        parse_mode="HTML")
                                except Exception:
                                    pass
                                continue
                        except Exception:
                            pass

                        if MAX_BOT_DISK_MB and (now - _LAST_DISK_CHECK.get(bid, 0)) > 300 and not _bot_busy(bid):
                            _LAST_DISK_CHECK[bid] = now
                            disk_mb = _bot_disk_usage_mb(bid)
                            if disk_mb > MAX_BOT_DISK_MB:
                                write_log(bid, f"Disk overuse ({disk_mb:.0f}MB > {MAX_BOT_DISK_MB}MB) — killing")
                                mutate_bot(bid, resource_killed=True, failed_state=True,
                                           failed_reason=f"Disk quota: {disk_mb:.0f}MB")
                                stop_process(bid)
                                try:
                                    bot.send_message(
                                        _safe_int(b.get("owner", 0)),
                                        premium_error("Disk Quota Exceeded",
                                            f"🤖 {premium_label('Bot')}: <b>{esc(str(b.get('name', 'My Bot')))}</b>\n"
                                            f"💾 {premium_label('Disk')}: {disk_mb:.0f} / {MAX_BOT_DISK_MB} MB "
                                            f"{premium_bar(disk_mb / MAX_BOT_DISK_MB * 100)}\n"
                                            "Bot stopped. Badi files delete karke Start dabao."),
                                        parse_mode="HTML",
                                    )
                                except Exception:
                                    pass
                                continue

                    if alive and _safe_int(b.get("restart_interval", 0)) > 0:
                        last = _safe_int(b.get("last_interval_restart", int(now)), int(now))
                        if now - last >= _safe_int(b.get("restart_interval", 0)) and not _bot_busy(bid):
                            write_log(bid, "Periodic restart")


                            restart_process(bid)
                            mutate_bot(bid, last_interval_restart=int(time.time()))
                            continue

                    daily = str(b.get("daily_restart") or "").strip()
                    if alive and daily:
                        try:
                            gm = time.gmtime(now)
                            current_hm = f"{gm.tm_hour:02d}:{gm.tm_min:02d}"
                            last_daily = _safe_int(b.get("last_daily_restart", 0))
                            if current_hm == daily and (now - last_daily) > 3600 and not _bot_busy(bid):
                                write_log(bid, f"Daily restart triggered at {daily} UTC")
                                mutate_bot(bid, last_daily_restart=int(now))
                                restart_process(bid)
                                continue
                        except Exception:
                            pass

                    if state and proc and not alive:
                        code = proc.returncode
                        with _proc_lock:
                            tunnel = state.get("tunnel")
                            if tunnel and tunnel.poll() is None:
                                RUNNING[bid] = {"proc": None, "started": now, "tunnel": tunnel}
                            else:
                                RUNNING.pop(bid, None)
                        _PSUTIL_PROCS.pop(proc.pid, None)
                        recent = [t for t in (b.get("recent_crashes") or [])
                                  if isinstance(t, (int, float))]
                        recent.append(now)
                        recent = recent[-10:]
                        mutate_bot(bid, last_exit=code, last_exit_at=int(now), recent_crashes=recent)
                        write_log(bid, f"Exited code {code}")
                        audit("crash", _safe_int(b.get("owner", 0)), bid, f"exit={code} name={b.get('name', '')}")
                        _send_crash_notification(bid, code)
                        b = get_bot(bid) or b

                        if code and code != 0:
                            h = _check_bot_health(bid)
                            if h and "401" in h:
                                mutate_bot(bid, failed_state=True,
                                           failed_reason="Invalid BOT_TOKEN (401)")
                                try:
                                    bot.send_message(
                                        _safe_int(b.get("owner", 0)),
                                        premium_error("Auto-Restart Disabled",
                                            f"🤖 {premium_label('Bot')}: <b>{esc(str(b.get('name', 'My Bot')))}</b>\n"
                                            f"📍 {premium_label('Reason')}: <b>401 Unauthorized</b> — BOT_TOKEN invalid.\n"
                                            "🔐 Env Vars mein token fix karke 🟢 Start dabao."),
                                        parse_mode="HTML",
                                    )
                                except Exception:
                                    pass

                    if not alive and b.get("desired_running") and b.get("auto_restart", True):
                        if b.get("failed_state"):
                            continue
                        if _bot_busy(bid):


                            continue
                        crashes = [t for t in (b.get("recent_crashes") or [])
                               if isinstance(t, (int, float)) and now - t < 600]
                        if len(crashes) >= 5:
                            mutate_bot(bid, failed_state=True,
                                       failed_reason=f"Crash loop: {len(crashes)} crashes in 10 min")
                            write_log(bid, "CRASH LOOP — auto-restart disabled")
                            try:
                                bot.send_message(
                                    _safe_int(b.get("owner", 0)),
                                    premium_error("Crash Loop Detected",
                                        f"🤖 {premium_label('Bot')}: <b>{esc(str(b.get('name', 'My Bot')))}</b>\n"
                                        f"📉 {premium_label('Crashes')}: {len(crashes)} in 10 min\n"
                                        "⏸ Auto-restart <b>DISABLED</b>.\n"
                                        "Fix: 🚨 Errors / 📜 Logs dekho → code fix karo → 🟢 Start dabao"),
                                    parse_mode="HTML",
                                )
                            except Exception:
                                pass
                            continue

                        if bid not in RETRY_AT:
                            count = _safe_int(b.get("restart_count", 0)) + 1
                            mutate_bot(bid, restart_count=count)
                            delay = min(60, 2 ** min(count, 6))
                            RETRY_AT[bid] = now + delay
                            write_log(bid, f"Recovery in {delay}s (#{count})")
                        elif now >= RETRY_AT[bid]:
                            ok, msg = start_process(bid, manual=False, wait_lock=False)
                            if not ok:
                                count = _safe_int((get_bot(bid) or {}).get("restart_count", 0)) + 1
                                mutate_bot(bid, restart_count=count)
                                delay = min(60, 2 ** min(count, 6))
                                RETRY_AT[bid] = now + delay
                                write_log(bid, f"Retry in {delay}s: {msg}")
                except Exception as exc:

                    print(f"monitor bot {bid}: {exc}", flush=True)
                    continue
        except Exception as exc:
            print("monitor:", exc, flush=True)
        time.sleep(RESOURCE_CHECK_INTERVAL)


def start_health_server() -> None:
    if Flask is None:
        return
    app = Flask("hosting-health")

    @app.get("/health")
    def health():
        return jsonify({
            "status": "ok",
            "version": PANEL_VERSION,
            "time": int(time.time()),
            "running_bots": sum(1 for x in RUNNING.values()
                                if x.get("proc") and x["proc"].poll() is None),
        })

    @app.get("/")
    def home():
        return "Hosting panel is alive", 200

    port = _env_int("PORT", 8080)
    if not 1 <= port <= 65535:
        port = 8080
    threading.Thread(target=lambda: app.run(host="0.0.0.0", port=port, use_reloader=False),
                     daemon=True, name="health-http").start()


def shutdown() -> None:
    for bid in list(RUNNING):
        try:
            stop_process(bid)
        except Exception:
            pass


def main() -> None:
    if os.name != "nt":
        try:
            os.setpriority(os.PRIO_PROCESS, 0, -5)
        except Exception:
            pass
    try:
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    except Exception:
        pass

    threading.Thread(target=monitor_loop, daemon=True, name="process-monitor").start()
    threading.Thread(target=_auto_backup_loop, daemon=True, name="auto-backup").start()
    start_health_server()
    for bid, b in db_load().get("bots", {}).items():
        if isinstance(b, dict) and b.get("desired_running") and re.fullmatch(r"[a-f0-9]{10}", str(bid)):
            threading.Thread(target=lambda x=bid: start_process(x, manual=False), daemon=True).start()
    print(f"[hosting] panel v{PANEL_VERSION} started", flush=True)
    if BACKUP_CHANNEL:
        print(f"[hosting] auto-backup enabled → {BACKUP_CHANNEL}", flush=True)
    if not ADMIN_IDS and not ALLOWED_USER_IDS:
        print("[hosting] WARNING: ADMIN_IDS/ALLOWED_USER_IDS set nahi hai — "
              "koi bhi user bot upload karke code chala sakta hai!", flush=True)
    try:
        try:
            bot.remove_webhook()
        except Exception:
            pass
        try:
            bot.set_my_commands([
                types.BotCommand("start", "Hosting menu"),
                types.BotCommand("bots", "My bots"),
                types.BotCommand("help", "Help"),
                types.BotCommand("cancel", "Cancel input"),
                types.BotCommand("id", "Show my user ID"),
                types.BotCommand("token", "Set GitHub token"),
                types.BotCommand("grep", "Search bot logs"),
                types.BotCommand("version", "Panel version"),
                types.BotCommand("audit", "Audit log (admin)"),
            ])
        except Exception:
            pass
        while True:
            try:
                bot.infinity_polling(skip_pending=True, timeout=30, long_polling_timeout=25)
            except KeyboardInterrupt:
                break
            except Exception as exc:
                print("[hosting] polling:", exc, flush=True)
                time.sleep(5)
    finally:
        shutdown()


if __name__ == "__main__":
    main()
