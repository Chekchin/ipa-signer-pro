import hashlib
import hmac
import html
import json
import os
import plistlib
import re
import secrets
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from collections import deque
from flask import (
    Flask,
    Response,
    jsonify,
    render_template,
    request,
    send_from_directory,
    abort,
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

app = Flask(__name__)

# ==================== CONFIG & SECURITY ====================
MB = 1024 * 1024


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


# ទំហំ/ចំនួនកំណត់ (ប្តូរបានតាម Environment Variable) — ការពារ RAM/Disk ពេញ
MAX_IPA_MB = _env_int("CHEK_MAX_IPA_MB", 800)                 # IPA មួយអតិបរមា
MAX_IPA_SIZE_BYTES = MAX_IPA_MB * MB
MAX_UNZIPPED_BYTES = _env_int("CHEK_MAX_UNZIPPED_MB", MAX_IPA_MB * 3) * MB   # ទំហំពេលពន្លា (ការពារ zip bomb)
MAX_ZIP_ENTRIES = _env_int("CHEK_MAX_ZIP_ENTRIES", 30000)
MAX_P12_BYTES, MAX_PROV_BYTES, MAX_ICON_BYTES, MAX_TWEAK_BYTES = 5 * MB, 2 * MB, 5 * MB, 50 * MB
MAX_STORAGE_BYTES = _env_int("CHEK_MAX_STORAGE_MB", 8000) * MB  # ទំហំសរុបនៃ output+uploads+permanent
MAX_ACTIVE_JOBS = _env_int("CHEK_MAX_ACTIVE_JOBS", 4)         # Job កំពុងរង់ចាំ/ដំណើរការ សរុប
MAX_PARALLEL_SIGNS = _env_int("CHEK_MAX_PARALLEL_SIGNS", 2)   # Sign ក្នុងពេលតែមួយ (CPU/RAM)
ZSIGN_TIMEOUT = _env_int("CHEK_ZSIGN_TIMEOUT", 900)           # វិនាទី
DL_LINK_TTL = 1800                                            # Link ទាញ IPA សម្រាប់ iOS ផុតក្នុង 30 នាទី
app.config["MAX_CONTENT_LENGTH"] = MAX_IPA_SIZE_BYTES + 80 * MB
DL_SECRET = os.environ.get("CHEK_LINK_SECRET") or secrets.token_hex(32)
if os.environ.get("CHEK_TRUST_PROXY") == "1":  # ពេលនៅពីក្រោយ Cloudflare/Render/Railway (ដើម្បីដឹង IP ពិត)
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # (waitress ក៏ដោះស្រាយដែរ ពេល serve)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# CHEK_DATA_DIR = ថតដែលរក្សាទុកជាប់ជានិច្ច (Volume/Disk លើ Hosting)
DATA_DIR = (os.environ.get("CHEK_DATA_DIR") or BASE_DIR).strip() or BASE_DIR
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
OUTPUT_DIR = os.path.join(DATA_DIR, "output")
PERMANENT_DIR = (
    os.environ.get("PERMANENT_OUTPUT_DIR")
    or os.path.join(DATA_DIR, "permanent_output")
).strip() or os.path.join(DATA_DIR, "permanent_output")
PRELOAD_DIRS = [
    os.path.join(BASE_DIR, "preloaded"),
    os.path.join(BASE_DIR, "preset_ipas"),
    os.path.join(BASE_DIR, "presets"),
]
STATIC_DIR = os.path.join(BASE_DIR, "static")
TEMP_WORK_DIR = os.environ.get("CHEK_TEMP_DIR") or "/tmp/chek_signer_work"
KEYS_VAULT_FILE = os.environ.get("CHEK_KEYS_FILE") or os.path.join(DATA_DIR, "keys_vault.json")

ONE_HOUR_SECONDS = 3600
CLEANUP_INTERVAL_SECONDS = 120
ADMIN_KEY = os.environ.get("CHEK_ADMIN_KEY", "")
ADMIN_TELEGRAM_URL = os.environ.get("CHEK_ADMIN_TELEGRAM", "https://t.me/chinchek55")
KEY_SERVER_VERIFY_URL = os.environ.get(
    "KEY_SERVER_VERIFY_URL", ""
).strip()
WEB_SIGN_TARGET_NAME = (
    os.environ.get("WEB_SIGN_TARGET_NAME", "CHEK Website").strip() or "CHEK Website"
)
ZSIGN_BIN = os.environ.get("ZSIGN_BIN", shutil.which("zsign") or "zsign")
# Key Server (Fly.io…)៖ បើកំណត់ KEY_SERVER_VERIFY_URL → ជាប្រភពពិតតែមួយ។ បើ Server ដាច់ → បដិសេធ (មិនប្រើទិន្នន័យចាស់ក្នុង Server នេះទេ)
KEY_FALLBACK_LOCAL = os.environ.get("CHEK_KEY_FALLBACK_LOCAL", "0") == "1"
SIGNER_SECRET = (os.environ.get("CHEK_SIGNER_SECRET") or "").strip()  # សម្ងាត់រួមជាមួយ Key Server (ដើម្បីបញ្ជូន IP ពិតរបស់អ្នកប្រើ)
ENABLE_KEY_VAULT_PAGE = os.environ.get("CHEK_ENABLE_KEY_VAULT", "0") == "1"

for d in (UPLOAD_DIR, OUTPUT_DIR, PERMANENT_DIR, STATIC_DIR, TEMP_WORK_DIR, PRELOAD_DIRS[0], os.path.dirname(KEYS_VAULT_FILE)):
    os.makedirs(d, exist_ok=True)

jobs_lock = threading.Lock()
jobs = {}
manifest_cache = {}  # job_id -> (bundle_id, bundle_version, title)  (កំណត់ 300 ធាតុ)
SIGN_RATE_LIMIT = _env_int("CHEK_SIGN_RATE", 12)          # Sign ក្នុង 10 នាទី ក្នុងមួយ IP
MAX_JOBS_PER_IP = _env_int("CHEK_MAX_JOBS_PER_IP", 2)     # Job កំពុងដំណើរការក្នុងមួយ IP (IP ទូរស័ព្ទអាចចែករំលែកគ្នា)
CLIENT_IP_HEADER = (os.environ.get("CHEK_CLIENT_IP_HEADER") or "").strip()  # ឧ. CF-Connecting-IP បើនៅពីក្រោយ Cloudflare
PUBLIC_URL = (os.environ.get("CHEK_PUBLIC_URL") or "").strip().rstrip("/")  # ឧ. https://sign.chekstore.store

keys_lock = threading.RLock()
SIGN_SEMAPHORE = threading.BoundedSemaphore(MAX_PARALLEL_SIGNS)


class IpaRejected(Exception):
    """IPA មិនអាចទទួលយក (ធំពេក/ខូច/zip bomb) — មិនត្រូវ Sign ដោយ fallback ទេ"""


# ---------- Rate limit (ក្នុង RAM តាម IP) ----------
rate_lock = threading.Lock()
rate_hits = {}


def client_ip() -> str:
    if CLIENT_IP_HEADER:
        val = (request.headers.get(CLIENT_IP_HEADER) or "").split(",")[0].strip()
        if val:
            return val[:64]
    return request.remote_addr or "?"


def rate_limited(bucket: str, limit: int, window: int, record: bool = True) -> bool:
    """True បើ IP នេះហៅ bucket នេះលើសកំណត់ក្នុង window វិនាទី។ record=False → គ្រាន់តែពិនិត្យ មិនរាប់។"""
    now = time.time()
    key = (bucket, client_ip())
    with rate_lock:
        hits = [t for t in rate_hits.get(key, []) if now - t < window]
        if len(hits) >= limit:
            rate_hits[key] = hits
            return True
        if record:
            hits.append(now)
        rate_hits[key] = hits
        if len(rate_hits) > 5000:  # សម្អាតកុំឱ្យពេញ RAM
            for k in [k for k, v in rate_hits.items() if not v or now - v[-1] > 3600]:
                rate_hits.pop(k, None)
    return False


def rate_record(bucket: str):
    """កត់ត្រាការព្យាយាមខុសមួយ (ប្រើជាមួយ rate_limited(..., record=False))។"""
    with rate_lock:
        rate_hits.setdefault((bucket, client_ip()), []).append(time.time())


def too_many_response():
    return jsonify({"status": "error", "code": "RATE_LIMITED",
                    "message": "ព្យាយាមច្រើនពេក សូមរង់ចាំបន្តិចហើយសាកម្តងទៀត។"}), 429


def is_admin_request() -> bool:
    """Admin Key ត្រូវផ្ញើតាម Header X-Admin-Key ឬ JSON/Form (មិនទទួលតាម URL ទេ)។"""
    if not ADMIN_KEY:
        return False
    provided = _extract_admin_key_from_request()
    return bool(provided) and hmac.compare_digest(provided.encode("utf-8"), ADMIN_KEY.encode("utf-8"))


def admin_gate():
    """ត្រឡប់ None បើជា Admin, បើមិនមែនត្រឡប់ response បដិសេធ។ ព្យាយាមខុស 10 ដងក្នុង 10 នាទី → ទប់ស្កាត់។"""
    if rate_limited("admin_fail", 10, 600, record=False):
        return too_many_response()
    if is_admin_request():
        return None
    rate_record("admin_fail")
    return jsonify({"status": "error", "code": "INVALID_ADMIN_KEY",
                    "message": "ត្រូវការ Admin Key ត្រឹមត្រូវ។"}), 403


# ---------- Link ទាញ IPA ផុតកំណត់ (សម្រាប់ iOS ដំឡើងតែប៉ុណ្ណោះ) ----------
def make_dl_token(filename: str, ttl: int = DL_LINK_TTL) -> str:
    exp = int(time.time()) + ttl
    sig = hmac.new(DL_SECRET.encode(), f"{filename}|{exp}".encode(), hashlib.sha256).hexdigest()[:32]
    return f"{exp}-{sig}"


def check_dl_token(filename: str, token: str) -> bool:
    try:
        exp_s, sig = (token or "").split("-", 1)
        exp = int(exp_s)
    except ValueError:
        return False
    if exp < time.time():
        return False
    good = hmac.new(DL_SECRET.encode(), f"{filename}|{exp}".encode(), hashlib.sha256).hexdigest()[:32]
    return hmac.compare_digest(sig, good)


def dir_size(path: str) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def storage_used() -> int:
    return sum(dir_size(d) for d in (OUTPUT_DIR, UPLOAD_DIR, PERMANENT_DIR))


def save_limited(file_storage, dest_path: str, max_bytes: int, label: str) -> int:
    """រក្សាទុកឯកសារតូច (p12, profile, icon, tweak) ដោយកំណត់ទំហំ។"""
    written = 0
    with open(dest_path, "wb") as out:
        while True:
            chunk = file_storage.stream.read(1024 * 1024)
            if not chunk:
                break
            written += len(chunk)
            if written > max_bytes:
                out.close()
                try:
                    os.remove(dest_path)
                except OSError:
                    pass
                raise ValueError(f"ហ្វាល {label} ធំពេក (អតិបរមា {max_bytes // MB or 1} MB)")
            out.write(chunk)
    return written


_ZSIGN_FLAGS = None


def zsign_flags() -> dict:
    """zsign ថ្មី៖ -r = bundle version, -I = icon (ចំណែក -v = បង្ហាញ version, -i = ដំឡើងតាម USB!)
    ដូច្នេះអានពី 'zsign -h' ដើម្បីជ្រើស flag ត្រឹមត្រូវតាម binary ដែលមាន។"""
    global _ZSIGN_FLAGS
    if _ZSIGN_FLAGS:
        return _ZSIGN_FLAGS
    flags = {"version": os.environ.get("ZSIGN_VERSION_FLAG", "-v"), "icon": os.environ.get("ZSIGN_ICON_FLAG", "-i")}
    if not os.environ.get("ZSIGN_VERSION_FLAG") or not os.environ.get("ZSIGN_ICON_FLAG"):
        try:
            res = subprocess.run([resolve_zsign_binary(), "-h"], capture_output=True, text=True, timeout=10, errors="replace")
            text = (res.stdout or "") + (res.stderr or "")
            if not os.environ.get("ZSIGN_VERSION_FLAG") and "--bundle_version" in text:
                flags["version"] = "-r"
            if not os.environ.get("ZSIGN_ICON_FLAG") and "--icon" in text and "-I, --icon" in text:
                flags["icon"] = "-I"
        except Exception:
            pass
    _ZSIGN_FLAGS = flags
    return flags


def is_safe_path(base_dir: str, target_path: str) -> bool:
    base_real = os.path.realpath(base_dir)
    target_real = os.path.realpath(target_path)
    return target_real == base_real or target_real.startswith(base_real + os.sep)


def safe_name(filename: str, fallback: str = "file.bin") -> str:
    cleaned = secure_filename(os.path.basename(filename or ""))
    return cleaned if cleaned else fallback


def resolve_zsign_binary() -> str:
    env_bin = (os.environ.get("ZSIGN_BIN") or ZSIGN_BIN or "").strip()
    candidates = []
    if env_bin:
        candidates.append(env_bin)
        if not os.path.isabs(env_bin):
            candidates.append(os.path.join(BASE_DIR, env_bin))

    candidates.extend([
        os.path.join(BASE_DIR, "zsign"),
        os.path.join(BASE_DIR, "bin", "zsign"),
        "/usr/local/bin/zsign",
        "/usr/bin/zsign",
        shutil.which("zsign") or "",
    ])

    for cand in candidates:
        if not cand:
            continue
        found = shutil.which(cand) if os.path.sep not in cand else cand
        if found and os.path.isfile(found):
            if not os.access(found, os.X_OK):
                try:
                    os.chmod(found, 0o755)
                except Exception:
                    pass
            if os.access(found, os.X_OK):
                return found

    return env_bin or "zsign"


# ==================== KEY VAULT STORAGE & VERIFICATION ====================
def _normalize_key_record(raw: dict) -> dict:
    if not isinstance(raw, dict):
        return {}
    key_str = str(raw.get("key") or "").strip()
    if not key_str:
        return {}
    try:
        max_dev = max(1, int(raw.get("maxDevices", raw.get("max_devices", 1)) or 1))
    except Exception:
        max_dev = 1

    raw_devices = raw.get("boundDevices", raw.get("bound_devices", []))
    if not isinstance(raw_devices, list):
        raw_devices = []
    bound_devices = []
    for d in raw_devices:
        ds = str(d or "").strip()
        if ds and ds not in bound_devices:
            bound_devices.append(ds)
    if len(bound_devices) > max_dev:
        bound_devices = bound_devices[:max_dev]

    dur_ms_raw = raw.get("durationMs", raw.get("duration_ms"))
    duration_ms = None if dur_ms_raw is None else max(0, int(dur_ms_raw))

    activated_raw = raw.get("activatedAt", raw.get("activated_at"))
    activated_at = int(activated_raw) if activated_raw not in (None, "", 0) else None

    expires_raw = raw.get("expiresAt", raw.get("expires_at"))
    expires_at = int(expires_raw) if expires_raw not in (None, "", 0) else None

    created_raw = raw.get("createdAt", raw.get("created_at"))
    created_at = int(created_raw) if created_raw not in (None, "", 0) else int(time.time() * 1000)

    return {
        "key": key_str,
        "kind": str(raw.get("kind") or "game").strip().lower(),
        "kindLabel": str(raw.get("kindLabel") or raw.get("kind_label") or "Game").strip(),
        "targetName": str(raw.get("targetName") or raw.get("target_name") or "App").strip(),
        "owner": str(raw.get("owner") or "User").strip(),
        "durationLabel": str(raw.get("durationLabel") or raw.get("duration_label") or "Custom").strip(),
        "durationMs": duration_ms,
        "maxDevices": max_dev,
        "boundDevices": bound_devices,
        "createdAt": created_at,
        "activatedAt": activated_at,
        "expiresAt": expires_at,
        "paused": bool(raw.get("paused", False)),
    }


def load_keys_vault() -> list:
    with keys_lock:
        if not os.path.isfile(KEYS_VAULT_FILE):
            return []
        try:
            with open(KEYS_VAULT_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, list):
                return []
            cleaned = []
            for item in data:
                norm = _normalize_key_record(item)
                if norm:
                    cleaned.append(norm)
            return cleaned
        except Exception:
            return []


def save_keys_vault(keys_list: list) -> list:
    normalized = []
    seen = set()
    for item in (keys_list or []):
        norm = _normalize_key_record(item)
        if norm and norm["key"] not in seen:
            seen.add(norm["key"])
            normalized.append(norm)

    with keys_lock:
        tmp_path = KEYS_VAULT_FILE + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(normalized, f, ensure_ascii=False, indent=2)
        os.replace(tmp_path, KEYS_VAULT_FILE)
    return normalized


def _extract_admin_key_from_request() -> str:
    header_key = (request.headers.get("X-Admin-Key") or "").strip()
    if header_key:
        return header_key
    body = request.get_json(silent=True)
    if isinstance(body, dict) and body.get("admin_key"):
        return str(body.get("admin_key")).strip()
    return (request.form.get("admin_key") or "").strip()


def _fallback_web_device_id(device_id: str = "") -> str:
    clean = (device_id or "").strip()
    if clean:
        return clean[:128]
    try:
        ip = (
            request.headers.get("Fly-Client-IP")
            or request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            or request.remote_addr
            or "web-client"
        )
        ua = (request.headers.get("User-Agent") or "browser")[:48]
        return f"web-{ip}-{ua}"[:128]
    except Exception:
        return "web-default-device"


def _is_web_only_key(key_value: str, key_info: dict = None, expected_target: str = WEB_SIGN_TARGET_NAME) -> bool:
    """Allow ONLY website keys; reject game/tool/other keys."""
    clean_k = (key_value or "").strip().lower()
    expected_t = (expected_target or "CHEK Website").strip().lower()
    if isinstance(key_info, dict):
        k_kind = str(key_info.get("kind") or "").strip().lower()
        k_target = str(key_info.get("targetName") or key_info.get("target_name") or "").strip().lower()
        if k_kind:
            return k_kind in ("website", "web") and (
                not k_target or k_target == expected_t or "web" in k_target
            )
        if k_target:
            return k_target == expected_t or "web" in k_target
    return clean_k.startswith("web")


def _evaluate_and_bind_key_unlocked(
    key_value: str,
    device_id: str = "",
    target_name: str = "",
    bind_device: bool = True,
    require_web_only: bool = False,
):
    """Validate key status (paused, expired, target, device limit) and optionally bind device_id."""
    clean_key = (key_value or "").strip()
    clean_dev = _fallback_web_device_id(device_id)
    clean_target = (target_name or "").strip().lower()

    if not clean_key:
        return False, "MISSING_KEY", "សូមបញ្ចូល Key ជាមុនសិន។", None

    now_ms = int(time.time() * 1000)
    vault = load_keys_vault()
    matched_idx = None
    for idx, rec in enumerate(vault):
        if rec.get("key") == clean_key:
            matched_idx = idx
            break

    if matched_idx is None:
        return False, "INVALID_KEY", "Key មិនត្រឹមត្រូវ ឬមិនមានក្នុងប្រព័ន្ធទេ។", None

    rec = dict(vault[matched_idx])
    if require_web_only and not _is_web_only_key(clean_key, rec, clean_target or WEB_SIGN_TARGET_NAME):
        return (
            False,
            "WRONG_TARGET",
            "Key នេះមិនមែនសម្រាប់ Website Sign IPA ទេ (មិនអាចប្រើ Key Game ឬ Tool បានឡើយ)។",
            rec,
        )

    rec_target = str(rec.get("targetName") or "").strip().lower()
    if clean_target and rec_target and clean_target != rec_target and not (require_web_only and "web" in rec_target):
        return (
            False,
            "WRONG_TARGET",
            f"Key នេះសម្រាប់តែ {rec.get('targetName')} ប៉ុណ្ណោះ មិនអាចប្រើលើ {target_name} បានទេ។",
            rec,
        )

    if rec.get("paused"):
        return False, "PAUSED_KEY", "Key នេះត្រូវបានផ្អាកដំណើរការជាបណ្តោះអាសន្ន។", rec

    expires_at = rec.get("expiresAt")
    if rec.get("activatedAt") and expires_at is not None and now_ms >= int(expires_at):
        return False, "EXPIRED_KEY", "Key នេះបានផុតកំណត់រយៈពេលប្រើប្រាស់ហើយ។", rec

    max_dev = max(1, int(rec.get("maxDevices") or 1))
    bound_devs = list(rec.get("boundDevices") or [])
    changed = False

    if clean_dev:
        if clean_dev in bound_devs:
            pass
        elif len(bound_devs) < max_dev:
            if bind_device:
                bound_devs.append(clean_dev)
                rec["boundDevices"] = bound_devs
                changed = True
        else:
            return (
                False,
                "DEVICE_LIMIT_REACHED",
                f"Key នេះកំណត់បានត្រឹមតែ {max_dev} Device ប៉ុណ្ណោះ (ពេញ {len(bound_devs)}/{max_dev} Device រួចហើយ)។",
                rec,
            )

    if bind_device and not rec.get("activatedAt"):
        rec["activatedAt"] = now_ms
        dur_ms = rec.get("durationMs")
        rec["expiresAt"] = (now_ms + int(dur_ms)) if dur_ms is not None else None
        changed = True

    if changed:
        vault[matched_idx] = rec
        save_keys_vault(vault)

    rem_ms = None
    if rec.get("expiresAt") is not None:
        rem_ms = max(0, int(rec["expiresAt"]) - now_ms)

    info = {
        "key": rec["key"],
        "owner": rec.get("owner"),
        "kind": rec.get("kind"),
        "targetName": rec.get("targetName"),
        "maxDevices": max_dev,
        "boundDevices": bound_devs,
        "activatedAt": rec.get("activatedAt"),
        "expiresAt": rec.get("expiresAt"),
        "remainingMs": rem_ms,
        "paused": bool(rec.get("paused", False)),
    }
    return True, "ACTIVE", "Key ត្រឹមត្រូវ និងកំពុងដំណើរការ។", info


def evaluate_and_bind_key(*args, **kwargs):
    """អាន→កែ→រក្សាទុក Key vault ក្នុងសោតែមួយ (ការពារ device limit លើសពេល Request ជាន់គ្នា)។"""
    with keys_lock:
        return _evaluate_and_bind_key_unlocked(*args, **kwargs)


def verify_key_remote_or_local(
    key_value: str,
    device_id: str = "",
    target_name: str = "",
    bind_device: bool = True,
    require_web_only: bool = False,
):
    """ផ្ទៀងផ្ទាត់ Key ជាមួយ Key Server (KEY_SERVER_VERIFY_URL)។ បើ Server ដាច់/ឆ្លើយខុស → បដិសេធ (fail closed)
    លើកលែងតែ CHEK_KEY_FALLBACK_LOCAL=1 ឬមិនបានកំណត់ URL (ប្រើ vault ក្នុង Server នេះ)។"""
    clean_key = (key_value or "").strip()
    clean_dev = _fallback_web_device_id(device_id)
    clean_target = (target_name or WEB_SIGN_TARGET_NAME).strip()
    clean_kind = "website" if require_web_only else (
        "game" if clean_key.lower().startswith(("ff-", "pubg-", "pool8-", "carpark-", "carx-", "game-"))
        else ("tool" if clean_key.lower().startswith("tool-") else "website")
    )

    if not clean_key:
        return False, "MISSING_KEY", "សូមបញ្ចូល Key ជាមុនសិន។", None

    def _local():
        return evaluate_and_bind_key(
            key_value=clean_key,
            device_id=clean_dev,
            target_name=clean_target,
            bind_device=bind_device,
            require_web_only=require_web_only,
        )

    if not KEY_SERVER_VERIFY_URL:
        return _local()

    def _unavailable():
        if KEY_FALLBACK_LOCAL:
            return _local()
        return (False, "KEY_SERVER_UNAVAILABLE",
                "មិនអាចទាក់ទង Key Server បានទេ។ សូមសាកម្តងទៀតបន្តិចក្រោយ។", None)

    try:
        import ssl

        try:
            import certifi
            ssl_ctx = ssl.create_default_context(cafile=certifi.where())
        except Exception:
            ssl_ctx = ssl.create_default_context()

        payload = json.dumps({
            "key": clean_key,
            "device_id": clean_dev,
            "target_name": clean_target,
            "kind": clean_kind,
            "bind": bool(bind_device),
        }).encode("utf-8")

        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if SIGNER_SECRET:
            # ប្រាប់ Key Server ថា IP ពិតរបស់អ្នកប្រើជាអ្វី (ដើម្បីកុំឱ្យអ្នកម្នាក់ធ្វើឱ្យគ្រប់គ្នាជាប់ rate limit)
            headers["X-Signer-Secret"] = SIGNER_SECRET
            try:
                headers["X-Client-IP"] = client_ip()
            except Exception:
                pass

        req = urllib.request.Request(KEY_SERVER_VERIFY_URL, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=8, context=ssl_ctx) as resp:
                raw_body = resp.read(65536).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as he:
            raw_body = he.read(65536).decode("utf-8", errors="replace")
            print("KEY SERVER HTTP ERROR:", he.code)
        data = json.loads(raw_body) if raw_body else {}
    except Exception as exc:
        print("KEY SERVER VERIFY EXCEPTION:", type(exc).__name__)
        return _unavailable()

    if isinstance(data, dict) and data.get("valid") is True:
        k_info = data.get("key_info")
        if require_web_only and not _is_web_only_key(clean_key, k_info, clean_target):
            return (False, "WRONG_TARGET",
                    "Key នេះមិនមែនសម្រាប់ Website Sign IPA ទេ (មិនអាចប្រើ Key Game ឬ Tool បានឡើយ)។", k_info)
        return (True, str(data.get("code") or "ACTIVE"), str(data.get("message") or "Key ត្រឹមត្រូវ។"), k_info)
    if isinstance(data, dict) and data.get("valid") is False:
        return (False, str(data.get("code") or "INVALID_KEY"),
                str(data.get("message") or "Key មិនត្រឹមត្រូវទេ។"), data.get("key_info"))
    return _unavailable()


def sanitize_zip_member_path(member_name: str) -> str:
    """Sanitize zip member path for APFS/Linux so invalid chars never cause Errno 22."""
    normalized = (member_name or "").replace("\\", "/")
    parts = []
    for raw_part in normalized.split("/"):
        if not raw_part or raw_part in (".", ".."):
            continue
        cleaned = re.sub(r'[\x00-\x1f\x7f:"*?<>|]', "_", raw_part).strip()
        if cleaned and cleaned not in (".", ".."):
            parts.append(cleaned)
    return "/".join(parts)


def find_preload_ipa_path(requested_name: str):
    """Find matching .ipa file across preloaded / preset_ipas / presets folders safely."""
    clean_req = safe_name(requested_name, "")
    if not clean_req:
        return None
    for pdir in PRELOAD_DIRS:
        if not os.path.isdir(pdir):
            continue
        for fname in os.listdir(pdir):
            if not fname.lower().endswith(".ipa"):
                continue
            candidate = os.path.join(pdir, fname)
            if not is_safe_path(pdir, candidate) or not os.path.isfile(candidate):
                continue
            if fname == requested_name or fname == clean_req or safe_name(fname) == clean_req:
                return candidate
    return None


def list_preload_ipas():
    seen = set()
    result = []
    for pdir in PRELOAD_DIRS:
        if not os.path.isdir(pdir):
            continue
        for fname in sorted(os.listdir(pdir)):
            if not fname.lower().endswith(".ipa"):
                continue
            full = os.path.join(pdir, fname)
            if is_safe_path(pdir, full) and os.path.isfile(full) and fname not in seen:
                seen.add(fname)
                result.append(fname)
    return result


def strip_ansi(text: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m|\[[0-9;]*m", "", text or "")


def format_mb(num_bytes: int) -> str:
    return f"{max(0, num_bytes) / (1024 * 1024):.1f} MB"


def free_disk_bytes(path_to_check: str) -> int:
    try:
        target = path_to_check if os.path.exists(path_to_check) else "/"
        return shutil.disk_usage(target).free
    except Exception:
        return MAX_IPA_SIZE_BYTES



def public_error(msg) -> str:
    """លុបផ្លូវ Server ចេញពីសារកំហុស មុនបង្ហាញអ្នកប្រើ។"""
    text = strip_ansi(str(msg or ""))
    for p in sorted({BASE_DIR, DATA_DIR, TEMP_WORK_DIR, UPLOAD_DIR, OUTPUT_DIR, PERMANENT_DIR}, key=len, reverse=True):
        if p and len(p) > 3:
            text = text.replace(p, "…")
    return text[:400]


def active_job_ids() -> set:
    with jobs_lock:
        return {jid for jid, j in jobs.items() if j.get("status") in ("queued", "running")}


def sniff_image_ext(path: str):
    """ត្រឡប់ .png/.jpg តាមមាតិកាពិត (មិនទុកចិត្តឈ្មោះឯកសារ) ឬ None។"""
    try:
        with open(path, "rb") as fh:
            head = fh.read(12)
    except OSError:
        return None
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if head.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    return None


def validate_ipa_zip(ipa_path: str) -> int:
    """ពិនិត្យ IPA មុនពន្លា៖ ជា ZIP ពិត, មាន Payload/*.app, មិនមែន zip bomb។ ត្រឡប់ទំហំពន្លាសរុប។"""
    try:
        zf = zipfile.ZipFile(ipa_path, "r")
    except (zipfile.BadZipFile, OSError):
        raise IpaRejected("ហ្វាលនេះមិនមែនជា IPA (ZIP) ត្រឹមត្រូវទេ។")
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_ENTRIES:
            raise IpaRejected(f"IPA មានឯកសារច្រើនពេក (>{MAX_ZIP_ENTRIES}).")
        total = sum(i.file_size for i in infos)
        if total > MAX_UNZIPPED_BYTES:
            raise IpaRejected(f"IPA ពន្លាធំពេក (អតិបរមា {MAX_UNZIPPED_BYTES // MB} MB)។")
        comp = max(1, os.path.getsize(ipa_path))
        if total > 300 * MB and total > comp * 40:
            raise IpaRejected("IPA មានអត្រាបង្ហាប់ខុសធម្មតា (សង្ស័យ zip bomb)។")
        if not any(re.match(r"^Payload/[^/]+\.app/", i.filename) for i in infos):
            raise IpaRejected("IPA មិនមានថត Payload/*.app ទេ។")
    return total


# ==================== DEDICATED PERMANENT KEY STORAGE ====================
def permanent_job_dir(job_id: str) -> str:
    """Dedicated folder per permanent key link (stores IPA, icon, and metadata together)."""
    clean_id = safe_name(job_id, "job")
    os.makedirs(PERMANENT_DIR, exist_ok=True)
    return os.path.join(PERMANENT_DIR, clean_id)


def permanent_meta_path(job_id: str) -> str:
    clean_id = safe_name(job_id, "job")
    os.makedirs(PERMANENT_DIR, exist_ok=True)
    return os.path.join(PERMANENT_DIR, f"meta_{clean_id}.json")


def find_stored_artifact(filename: str):
    """Locate a signed IPA or icon in PERMANENT_DIR first, then OUTPUT_DIR."""
    clean_file = safe_name(filename, "")
    if not clean_file:
        return None, None

    if os.path.isdir(PERMANENT_DIR):
        for entry in os.listdir(PERMANENT_DIR):
            sub_dir = os.path.join(PERMANENT_DIR, entry)
            if os.path.isdir(sub_dir) and is_safe_path(PERMANENT_DIR, sub_dir):
                cand = os.path.join(sub_dir, clean_file)
                if is_safe_path(sub_dir, cand) and os.path.isfile(cand):
                    return sub_dir, cand
        root_cand = os.path.join(PERMANENT_DIR, clean_file)
        if is_safe_path(PERMANENT_DIR, root_cand) and os.path.isfile(root_cand):
            return PERMANENT_DIR, root_cand

    out_cand = os.path.join(OUTPUT_DIR, clean_file)
    if is_safe_path(OUTPUT_DIR, out_cand) and os.path.isfile(out_cand):
        return OUTPUT_DIR, out_cand

    return None, None


def save_permanent_job_if_needed(job_snapshot: dict):
    """Persist permanent key job artifacts & metadata in dedicated PERMANENT_DIR."""
    if not job_snapshot or job_snapshot.get("retention_mode") != "permanent":
        return
    if job_snapshot.get("status") != "done":
        return
    jid = safe_name(job_snapshot.get("job_id") or "")
    if not jid:
        return

    os.makedirs(PERMANENT_DIR, exist_ok=True)
    p_dir = permanent_job_dir(jid)
    if not is_safe_path(PERMANENT_DIR, p_dir):
        return
    os.makedirs(p_dir, exist_ok=True)

    raw_filename = safe_name(job_snapshot.get("filename") or "")
    stored_filename = raw_filename
    if raw_filename:
        src_ipa = os.path.join(OUTPUT_DIR, raw_filename)
        dst_ipa = os.path.join(p_dir, raw_filename)
        if os.path.isfile(src_ipa) and is_safe_path(OUTPUT_DIR, src_ipa) and is_safe_path(p_dir, dst_ipa):
            try:
                shutil.move(src_ipa, dst_ipa)
            except Exception:
                try:
                    shutil.copy2(src_ipa, dst_ipa)
                except Exception:
                    pass

    icon_url = job_snapshot.get("icon_url") or "/static/cheklogo.png"
    stored_icon_url = icon_url
    if isinstance(icon_url, str) and icon_url.startswith("/output/"):
        raw_icon = safe_name(icon_url[len("/output/"):])
        if raw_icon:
            src_icon = os.path.join(OUTPUT_DIR, raw_icon)
            dst_icon = os.path.join(p_dir, raw_icon)
            if os.path.isfile(src_icon) and is_safe_path(OUTPUT_DIR, src_icon) and is_safe_path(p_dir, dst_icon):
                try:
                    shutil.move(src_icon, dst_icon)
                    stored_icon_url = f"/output/{raw_icon}"
                except Exception:
                    try:
                        shutil.copy2(src_icon, dst_icon)
                        stored_icon_url = f"/output/{raw_icon}"
                    except Exception:
                        pass

    meta_file = permanent_meta_path(jid)
    if not is_safe_path(PERMANENT_DIR, meta_file):
        return

    payload = {
        "job_id": jid,
        "status": "done",
        "percent": 100,
        "message": job_snapshot.get("message") or "រួចរាល់",
        "retention_mode": "permanent",
        "created_at": job_snapshot.get("created_at") or time.time(),
        "filename": stored_filename,
        "title": job_snapshot.get("title") or job_snapshot.get("app_name") or "App",
        "app_name": job_snapshot.get("app_name") or job_snapshot.get("title") or "App",
        "icon_url": stored_icon_url,
        "bundle_id": job_snapshot.get("bundle_id") or "",
        "bundle_version": job_snapshot.get("bundle_version") or "",
    }
    try:
        tmp_meta = meta_file + ".tmp"
        with open(tmp_meta, "w", encoding="utf-8") as mf:
            json.dump(payload, mf, ensure_ascii=False, indent=2)
        os.replace(tmp_meta, meta_file)
    except Exception:
        pass


def load_permanent_job(job_id: str):
    clean_id = safe_name(job_id, "")
    if not clean_id:
        return None
    meta_file = permanent_meta_path(clean_id)
    if not is_safe_path(PERMANENT_DIR, meta_file) or not os.path.isfile(meta_file):
        return None
    try:
        with open(meta_file, "r", encoding="utf-8") as mf:
            data = json.load(mf)
        if isinstance(data, dict) and data.get("retention_mode") == "permanent":
            return data
    except Exception:
        pass
    return None


def _rm(path: str):
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path, ignore_errors=True)
        else:
            os.remove(path)
    except OSError:
        pass


def clear_active_temp_workspace(active_job_id: str = "", force_all_non_active: bool = False):
    """លុបឯកសារបណ្តោះអាសន្នដែលគ្មាន Job សកម្ម និងចាស់ជាង 30 នាទី (មិនប៉ះ Job របស់អ្នកផ្សេងដែលកំពុងដំណើរការ)។
    force_all_non_active=True (Admin ប៉ុណ្ណោះ) → លុបអ្វីៗដែលមិនមែនជា Job សកម្មភ្លាមៗ។"""
    now = time.time()
    keep = active_job_ids()
    if active_job_id:
        keep.add(active_job_id)
    min_age = 0 if force_all_non_active else 1800

    if not keep:  # /tmp/zsign_folder_* (zsign អាចបន្សល់ទុក)
        try:
            for entry in os.listdir("/tmp"):
                if entry.startswith("zsign_folder_"):
                    full = os.path.join("/tmp", entry)
                    if is_safe_path("/tmp", full) and (now - os.path.getmtime(full)) >= max(min_age, 900 if not force_all_non_active else 0):
                        _rm(full)
        except OSError:
            pass

    try:
        for entry in os.listdir(TEMP_WORK_DIR):
            jid = entry[4:] if entry.startswith("job_") else entry
            full = os.path.join(TEMP_WORK_DIR, entry)
            if jid in keep or not is_safe_path(TEMP_WORK_DIR, full):
                continue
            if (now - os.path.getmtime(full)) >= min_age:
                _rm(full)
    except OSError:
        pass

    try:
        for fname in os.listdir(UPLOAD_DIR):
            jid = fname.split("_", 1)[0]
            full = os.path.join(UPLOAD_DIR, fname)
            if jid in keep or not is_safe_path(UPLOAD_DIR, full):
                continue
            if (now - os.path.getmtime(full)) >= min_age:
                _rm(full)
    except OSError:
        pass


def purge_stale_temp_and_expired_files(active_job_id: str = ""):
    """លុប Link/ហ្វាល 1 ម៉ោង (រាប់ពីពេល Sign រួច), Job កំហុស/បោះបង់ (10 នាទី), និងឯកសារកំព្រាក្នុង output/។
    Link ដែលរក្សារហូត (permanent) មិនត្រូវបានលុបទេ។"""
    clear_active_temp_workspace(active_job_id=active_job_id, force_all_non_active=False)

    now = time.time()
    expired_snaps = []
    protected_files = set()
    with jobs_lock:
        for jid, jdata in list(jobs.items()):
            if jid == active_job_id:
                continue
            st = jdata.get("status")
            if jdata.get("retention_mode", "1h") == "permanent" and st == "done":
                protected_files.add(jdata.get("filename") or "")
                continue
            if st in ("queued", "running"):
                if now - jdata.get("updated_at", now) > 3 * 3600:  # គាំងយូរ → លុបចោល
                    expired_snaps.append({k: v for k, v in jdata.items() if k != "proc"})
                    jobs.pop(jid, None)
                continue
            ref = jdata.get("finished_at") or jdata.get("updated_at") or jdata.get("created_at", now)
            ttl = ONE_HOUR_SECONDS if st == "done" else 600
            if now - ref >= ttl:
                expired_snaps.append({k: v for k, v in jdata.items() if k != "proc"})
                jobs.pop(jid, None)
                manifest_cache.pop(jid, None)

    for snap in expired_snaps:
        cleanup_job_artifacts(snap, include_permanent=False)

    # ឯកសារកំព្រាក្នុង output/ (មិនមាន Job ក្នុង RAM ឬចាស់ជាង 1 ម៉ោង + 5 នាទី)
    try:
        for fname in os.listdir(OUTPUT_DIR):
            full = os.path.join(OUTPUT_DIR, fname)
            if not os.path.isfile(full) or fname in protected_files or not is_safe_path(OUTPUT_DIR, full):
                continue
            age = now - os.path.getmtime(full)
            limit = 1200 if fname.endswith((".tmp", ".tmp_zip")) else ONE_HOUR_SECONDS + 300
            if age >= limit:
                _rm(full)
    except OSError:
        pass


def update_job(job_id: str, **kwargs):
    snap_to_save = None
    if kwargs.get("status") == "done":
        kwargs.setdefault("finished_at", time.time())
    with jobs_lock:
        if job_id in jobs:
            jobs[job_id].update(kwargs)
            jobs[job_id]["updated_at"] = time.time()
            if jobs[job_id].get("retention_mode") == "permanent" and jobs[job_id].get("status") == "done":
                snap_to_save = {k: v for k, v in jobs[job_id].items() if k != "proc"}
    if snap_to_save:
        save_permanent_job_if_needed(snap_to_save)


def get_job(job_id: str):
    clean_id = safe_name(job_id, "")
    if not clean_id:
        return None
    with jobs_lock:
        if clean_id in jobs:
            snap = dict(jobs[clean_id])
            if snap.get("retention_mode") == "permanent" and snap.get("status") == "done":
                persisted = load_permanent_job(clean_id)
                if persisted:
                    snap.update(persisted)
            return snap
    return load_permanent_job(clean_id)


def is_job_cancelled(job_id: str) -> bool:
    j = get_job(job_id)
    return bool(j and j.get("cancel_requested"))


def stream_save_upload(file_storage, dest_path: str, job_id: str, expected_total_bytes: int = 0):
    written = 0
    chunk_size = 1024 * 1024 * 4
    last_report_t = 0.0

    with open(dest_path, "wb") as out:
        while True:
            if is_job_cancelled(job_id):
                raise RuntimeError("Job cancelled during upload")
            chunk = file_storage.stream.read(chunk_size)
            if not chunk:
                break
            written += len(chunk)
            if written > MAX_IPA_SIZE_BYTES:
                raise ValueError(f"IPA ធំពេក (អតិបរមា {MAX_IPA_MB} MB)")
            out.write(chunk)

            now = time.monotonic()
            if now - last_report_t >= 0.15:
                last_report_t = now
                if expected_total_bytes > 0:
                    pct = min(45.0, (written / expected_total_bytes) * 45.0)
                    msg = f"កំពុង Send ({format_mb(written)} / {format_mb(expected_total_bytes)})"
                else:
                    pct = min(45.0, 5.0 + (written / (1024 * 1024 * 200)) * 40.0)
                    msg = f"កំពុង Send ({format_mb(written)})"
                update_job(job_id, status="running", percent=round(pct, 2), message=msg)

    return written


def extract_ipa_metadata(ipa_path: str, job_work_dir: str, job_id: str):
    """Extract app name and icon image from IPA without failing signing if absent."""
    app_name = None
    icon_rel_url = None
    extract_dir = os.path.join(job_work_dir, "_meta_extract")
    try:
        os.makedirs(extract_dir, exist_ok=True)
        with zipfile.ZipFile(ipa_path, "r") as zf:
            payload_app = None
            for member in zf.namelist():
                if "__MACOSX/" in member:
                    continue
                m = re.match(r"^(Payload/[^/]+\.app)/Info\.plist$", member)
                if m:
                    payload_app = m.group(1)
                    if zf.getinfo(member).file_size <= 2 * MB:
                        zf.extract(member, extract_dir)
                    break

            if payload_app:
                app_name = os.path.basename(payload_app).replace(".app", "")
                plist_path = os.path.join(extract_dir, payload_app, "Info.plist")
                if os.path.exists(plist_path):
                    try:
                        xml_plist = plist_path + ".xml"
                        if shutil.which("plutil"):
                            subprocess.run(
                                ["plutil", "-convert", "xml1", "-o", xml_plist, plist_path],
                                check=False,
                                timeout=10,
                            )
                            target_plist = xml_plist if os.path.exists(xml_plist) else plist_path
                        else:
                            target_plist = plist_path

                        with open(target_plist, "rb") as pf:
                            raw_bytes = pf.read()

                        try:
                            pl = plistlib.loads(raw_bytes)
                            if isinstance(pl, dict):
                                found_name = (
                                    pl.get("CFBundleDisplayName")
                                    or pl.get("CFBundleName")
                                    or pl.get("CFBundleExecutable")
                                )
                                if isinstance(found_name, str) and found_name.strip():
                                    app_name = found_name.strip()
                        except Exception:
                            text_data = raw_bytes.decode("utf-8", errors="ignore")
                            m_disp = re.search(
                                r"<key>CFBundleDisplayName</key>\s*<string>([^<]+)</string>",
                                text_data,
                            )
                            m_name = re.search(
                                r"<key>CFBundleName</key>\s*<string>([^<]+)</string>",
                                text_data,
                            )
                            candidate = (m_disp.group(1) if m_disp else "") or (
                                m_name.group(1) if m_name else ""
                            )
                            if candidate.strip():
                                app_name = candidate.strip()
                    except Exception:
                        pass

                icon_candidates = [
                    n for n in zf.namelist()
                    if n.startswith(payload_app + "/")
                    and "__MACOSX/" not in n
                    and n.lower().endswith((".png", ".jpg", ".jpeg"))
                    and "icon" in os.path.basename(n).lower()
                ]
                if not icon_candidates:
                    icon_candidates = [
                        n for n in zf.namelist()
                        if n.startswith(payload_app + "/")
                        and "__MACOSX/" not in n
                        and n.lower().endswith((".png", ".jpg", ".jpeg"))
                    ]

                icon_candidates = [n for n in icon_candidates if zf.getinfo(n).file_size <= MAX_ICON_BYTES]
                if icon_candidates:
                    best_icon = max(icon_candidates, key=lambda name: zf.getinfo(name).file_size)
                    zf.extract(best_icon, extract_dir)
                    extracted_file = os.path.join(extract_dir, best_icon)
                    if os.path.exists(extracted_file):
                        ext = os.path.splitext(extracted_file)[1].lower() or ".png"
                        out_icon_name = f"icon_{job_id}{ext}"
                        out_icon_path = os.path.join(OUTPUT_DIR, out_icon_name)
                        shutil.copy2(extracted_file, out_icon_path)
                        icon_rel_url = f"/output/{out_icon_name}"
    except Exception:
        pass
    finally:
        shutil.rmtree(extract_dir, ignore_errors=True)

    return app_name, icon_rel_url


def _extract_ipa_install_meta(ipa_file_path: str, fallback_title: str, fallback_id: str):
    bundle_id = f"com.chek.signed.{fallback_id}"
    bundle_version = "1.0"
    app_title = fallback_title or "Signed App"

    if ipa_file_path and os.path.isfile(ipa_file_path):
        try:
            with zipfile.ZipFile(ipa_file_path, "r") as zf:
                for member in zf.namelist():
                    if "__MACOSX/" in member:
                        continue
                    if re.match(r"^Payload/[^/]+\.app/Info\.plist$", member):
                        if zf.getinfo(member).file_size > 2 * MB:
                            break
                        raw_plist = zf.read(member)
                        try:
                            pl = plistlib.loads(raw_plist)
                            if isinstance(pl, dict):
                                bid = pl.get("CFBundleIdentifier")
                                bver = pl.get("CFBundleShortVersionString") or pl.get("CFBundleVersion")
                                bname = pl.get("CFBundleDisplayName") or pl.get("CFBundleName")
                                if isinstance(bid, str) and bid.strip():
                                    bundle_id = bid.strip()
                                if bver is not None and str(bver).strip():
                                    bundle_version = str(bver).strip()
                                if isinstance(bname, str) and bname.strip() and not fallback_title:
                                    app_title = bname.strip()
                        except Exception:
                            pass
                        break
        except Exception:
            pass

    return bundle_id, bundle_version, app_title


def find_payload_dir(*search_roots):
    for root_dir in search_roots:
        if not root_dir or not os.path.exists(root_dir):
            continue
        for current, dirs, _ in os.walk(root_dir):
            dirs[:] = [d for d in dirs if d != "__MACOSX"]
            if "Payload" in dirs:
                candidate = os.path.join(current, "Payload")
                if os.path.isdir(candidate) and any(name.endswith(".app") for name in os.listdir(candidate)):
                    return candidate
    return None


def find_app_dir(payload_dir: str):
    if not payload_dir or not os.path.isdir(payload_dir):
        return None
    for name in os.listdir(payload_dir):
        if name.endswith(".app"):
            full = os.path.join(payload_dir, name)
            if os.path.isdir(full):
                return full
    return None


def patch_info_plist(app_dir: str, enable_file_sharing: bool = False, remove_device_limit: bool = False):
    """Apply Info.plist modifications for File Sharing (Files App) and Device Limit removal (iPad support)."""
    if not app_dir or (not enable_file_sharing and not remove_device_limit):
        return
    plist_path = os.path.join(app_dir, "Info.plist")
    if not os.path.isfile(plist_path):
        return
    try:
        with open(plist_path, "rb") as pf:
            pl_data = plistlib.load(pf)
        if not isinstance(pl_data, dict):
            return

        if enable_file_sharing:
            pl_data["UIFileSharingEnabled"] = True
            pl_data["LSSupportsOpeningDocumentsInPlace"] = True

        if remove_device_limit:
            pl_data.pop("UISupportedDevices", None)
            pl_data["UIDeviceFamily"] = [1, 2]

        with open(plist_path, "wb") as pf:
            plistlib.dump(pl_data, pf, fmt=plistlib.FMT_BINARY)
    except Exception as exc:
        print("PATCH INFO.PLIST WARNING:", exc)


def pre_extract_ipa(ipa_path: str, dest_extract_dir: str, job_id: str, total_bytes: int):
    """ពន្លា IPA ដោយសុវត្ថិភាព៖ កំណត់ទំហំពិតពេលសរសេរ (ការពារ zip bomb) និងពិនិត្យទំហំ Disk។"""
    os.makedirs(dest_extract_dir, exist_ok=True)
    last_t = 0.0

    try:
        zf = zipfile.ZipFile(ipa_path, "r")
    except (zipfile.BadZipFile, OSError):
        return False

    with zf:
        members = [m for m in zf.namelist() if "__MACOSX/" not in m and not m.endswith("/.DS_Store")]
        declared = sum(zf.getinfo(m).file_size for m in members)
        needed_free = int(max(declared, total_bytes) * 2.1) + 256 * MB
        avail_free = min(free_disk_bytes(dest_extract_dir), free_disk_bytes(OUTPUT_DIR))
        if avail_free < needed_free:
            raise OSError(
                f"[Errno 28] No space left on device (Free: {format_mb(avail_free)}, Needed ~{format_mb(needed_free)})."
            )

        total_m = max(1, len(members))
        written_total = 0
        try:
            for idx, member in enumerate(members, start=1):
                if is_job_cancelled(job_id):
                    return False
                info = zf.getinfo(member)
                is_dir = member.endswith("/")
                safe_rel = sanitize_zip_member_path(member)
                if safe_rel:
                    out_target = os.path.join(dest_extract_dir, *safe_rel.split("/"))
                    if not is_safe_path(dest_extract_dir, out_target):
                        continue
                    try:
                        if is_dir:
                            os.makedirs(out_target, exist_ok=True)
                        else:
                            os.makedirs(os.path.dirname(out_target), exist_ok=True)
                            with zf.open(info, "r") as src_f, open(out_target, "wb") as dst_f:
                                while True:
                                    chunk = src_f.read(2 * MB)
                                    if not chunk:
                                        break
                                    written_total += len(chunk)
                                    if written_total > MAX_UNZIPPED_BYTES:
                                        raise IpaRejected(f"IPA ពន្លាធំពេក (អតិបរមា {MAX_UNZIPPED_BYTES // MB} MB)។")
                                    dst_f.write(chunk)
                    except OSError as oe:
                        if oe.errno == 28 or "No space left" in str(oe):
                            raise OSError("[Errno 28] No space left on device")
                        if oe.errno == 22:
                            continue
                        raise

                now = time.monotonic()
                if now - last_t >= 0.25 or idx == total_m:
                    last_t = now
                    pct = 46.0 + min(1.0, idx / total_m) * 14.0
                    mb_now = min(max(declared, total_bytes), written_total)
                    update_job(
                        job_id,
                        percent=round(pct, 2),
                        message=f"កំពុងត្រៀមហ្វាល IPA ({format_mb(mb_now)} / {format_mb(max(declared, total_bytes))})",
                    )

            shutil.rmtree(os.path.join(dest_extract_dir, "__MACOSX"), ignore_errors=True)
            if find_payload_dir(dest_extract_dir):
                return True
        except IpaRejected:
            raise
        except OSError as oe:
            if oe.errno == 28 or "No space left" in str(oe):
                raise OSError("[Errno 28] No space left on device")
        except Exception:
            pass

    return False


def zip_payload_clean(final_ipa_path: str, job_id: str, total_bytes: int, *search_roots):
    """Zip signed Payload directory safely into final_ipa_path (skipping missing/transient files without failing)."""
    payload_dir = find_payload_dir(*search_roots)
    if not payload_dir or not os.path.isdir(payload_dir):
        return False

    parent_of_payload = os.path.dirname(payload_dir)
    os.makedirs(os.path.dirname(final_ipa_path), exist_ok=True)
    tmp_zip = final_ipa_path + ".tmp_zip"
    if os.path.exists(tmp_zip):
        try:
            os.remove(tmp_zip)
        except Exception:
            pass

    all_entries = []
    for root, dirs, files in os.walk(payload_dir):
        dirs[:] = [d for d in dirs if d != "__MACOSX"]
        for fname in files:
            if fname == ".DS_Store" or fname.startswith("._"):
                continue
            all_entries.append(os.path.join(root, fname))

    total_entries = max(1, len(all_entries))
    processed_bytes = 0
    last_t = 0.0

    try:
        with zipfile.ZipFile(tmp_zip, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
            for idx, full_p in enumerate(all_entries, start=1):
                if is_job_cancelled(job_id):
                    try:
                        os.remove(tmp_zip)
                    except Exception:
                        pass
                    return False

                try:
                    if not os.path.exists(full_p):
                        continue
                    if os.path.islink(full_p):
                        link_target = os.readlink(full_p)
                        rel_p = os.path.relpath(full_p, parent_of_payload)
                        zinfo = zipfile.ZipInfo(rel_p)
                        zinfo.create_system = 3
                        zinfo.external_attr = (0o120777 << 16)
                        zf.writestr(zinfo, link_target.encode("utf-8", errors="replace"))
                        continue

                    if not os.path.isfile(full_p):
                        continue

                    fsize = os.path.getsize(full_p)
                    rel_p = os.path.relpath(full_p, parent_of_payload)
                    zf.write(full_p, rel_p)
                    processed_bytes += fsize
                except FileNotFoundError:
                    continue
                except OSError as fe:
                    if fe.errno == 28 or "No space left" in str(fe):
                        raise
                    continue

                now = time.monotonic()
                if now - last_t >= 0.25 or idx == total_entries:
                    last_t = now
                    zip_ratio = min(1.0, idx / total_entries)
                    pct = 75.0 + zip_ratio * 23.0
                    mb_label = format_mb(processed_bytes if processed_bytes <= total_bytes else total_bytes)
                    update_job(
                        job_id,
                        percent=round(pct, 2),
                        message=f"កំពុងបញ្ចប់ IPA ({mb_label} / {format_mb(total_bytes)})",
                    )

        if os.path.exists(tmp_zip) and os.path.getsize(tmp_zip) > 0:
            os.replace(tmp_zip, final_ipa_path)
            return True
    except OSError as oe:
        try:
            if os.path.exists(tmp_zip):
                os.remove(tmp_zip)
        except Exception:
            pass
        if oe.errno == 28 or "No space left" in str(oe):
            raise OSError("[Errno 28] No space left on device")
        raise
    return False


def monitor_signing_progress(job_id: str, proc: subprocess.Popen, ipa_size: int):
    """Update real MB & percentage continuously while zsign is signing."""
    stop_flag = threading.Event()
    start_t = time.monotonic()

    def _poll():
        while not stop_flag.is_set() and proc.poll() is None:
            if is_job_cancelled(job_id):
                break
            elapsed = time.monotonic() - start_t
            est_ratio = min(1.0, elapsed / max(6.0, (ipa_size / (1024 * 1024 * 35.0)) + 5.0))
            pct = 60.0 + est_ratio * 28.0
            done_mb = min(ipa_size, int(ipa_size * est_ratio))
            update_job(
                job_id,
                percent=round(pct, 2),
                message=f"កំពុង Sign ({format_mb(done_mb)} / {format_mb(ipa_size)})",
            )
            stop_flag.wait(0.4)

    t = threading.Thread(target=_poll, daemon=True)
    t.start()
    return stop_flag, t


def run_zsign_cmd(job_id: str, base_args: list, target_arg: str, cwd_dir: str, ipa_size: int):
    zsign_cmd = resolve_zsign_binary()
    if not os.path.isfile(zsign_cmd) and shutil.which(zsign_cmd) is None:
        raise FileNotFoundError("រកមិនឃើញកម្មវិធី 'zsign' លើ Server (ត្រូវដំឡើង ឬដាក់ binary 'zsign')")
    cmd = [zsign_cmd] + base_args + [target_arg]
    proc = subprocess.Popen(
        cmd,
        cwd=cwd_dir,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    with jobs_lock:
        if job_id in jobs:
            jobs[job_id]["proc"] = proc

    timed_out = threading.Event()

    def _kill_on_timeout():
        timed_out.set()
        try:
            proc.kill()
        except Exception:
            pass

    watchdog = threading.Timer(ZSIGN_TIMEOUT, _kill_on_timeout)
    watchdog.daemon = True
    watchdog.start()

    stop_flag, poll_thread = monitor_signing_progress(job_id, proc, ipa_size)

    output_lines = deque(maxlen=60)  # រក្សាតែ 60 បន្ទាត់ចុងក្រោយ (កុំស៊ី RAM)
    try:
        while True:
            if is_job_cancelled(job_id):
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                return -1, []

            line = proc.stdout.readline(4096) if proc.stdout else ""
            if not line and proc.poll() is not None:
                break
            if line:
                cleaned_line = strip_ansi(line).strip()
                if cleaned_line:
                    output_lines.append(cleaned_line[:300])
    finally:
        watchdog.cancel()
        stop_flag.set()
        poll_thread.join(timeout=1.5)
        with jobs_lock:
            if job_id in jobs:
                jobs[job_id].pop("proc", None)

    if timed_out.is_set():
        raise TimeoutError(f"Sign យូរពេក (លើស {ZSIGN_TIMEOUT // 60} នាទី) ត្រូវបានបញ្ឈប់។")
    return proc.returncode, list(output_lines)


def run_sign_worker(job_id: str, params: dict):
    work_dir = os.path.join(TEMP_WORK_DIR, f"job_{job_id}")
    os.makedirs(work_dir, exist_ok=True)
    update_job(job_id, work_dir=work_dir)

    ipa_src = params.get("ipa_path")
    p12_src = params.get("p12_path")
    prov_src = params.get("prov_path")
    custom_icon_path = params.get("custom_icon_path")
    tweak_path = params.get("tweak_path")
    enable_file_sharing = bool(params.get("enable_file_sharing", False))
    remove_device_limit = bool(params.get("remove_device_limit", False))
    delete_ipa_after_extract = bool(params.get("delete_ipa_after_extract", True))
    acquired = False

    try:
        # រង់ចាំជួរ (កំណត់ចំនួន Sign ក្នុងពេលតែមួយ ដើម្បីកុំឱ្យ CPU/RAM/Disk ពេញ)
        while not SIGN_SEMAPHORE.acquire(timeout=1.0):
            if is_job_cancelled(job_id):
                update_job(job_id, status="cancelled", percent=0, message="Cancelled")
                return
            update_job(job_id, status="running", percent=46.0, message="កំពុងរង់ចាំជួរ (មានអ្នកផ្សេងកំពុង Sign)...")
        acquired = True

        if is_job_cancelled(job_id):
            update_job(job_id, status="cancelled", percent=0, message="Cancelled")
            return

        p12_password = params.get("p12_password", "")
        custom_app_name = (params.get("app_name") or "").strip()
        custom_bundle_id = (params.get("bundle_id") or "").strip()
        custom_version = (params.get("app_version") or "").strip()

        ipa_size = os.path.getsize(ipa_src) if ipa_src and os.path.exists(ipa_src) else 0
        update_job(job_id, status="running", percent=46.0,
                   message=f"កំពុងត្រួតពិនិត្យ IPA ({format_mb(ipa_size)})")

        validate_ipa_zip(ipa_src)  # ជា ZIP ពិត, មិនមែន zip bomb (បោះ IpaRejected បើមិនត្រឹមត្រូវ)

        detected_name, detected_icon = extract_ipa_metadata(ipa_src, work_dir, job_id)
        final_title = custom_app_name or detected_name or "Signed App"
        final_icon_url = detected_icon

        if custom_icon_path and os.path.exists(custom_icon_path):
            icon_ext = sniff_image_ext(custom_icon_path)
            if not icon_ext:
                raise ValueError("Icon ត្រូវតែជារូប PNG ឬ JPG ពិតប្រាកដ។")
            custom_icon_filename = f"icon_{job_id}{icon_ext}"
            shutil.copy2(custom_icon_path, os.path.join(OUTPUT_DIR, custom_icon_filename))
            final_icon_url = f"/output/{custom_icon_filename}"

        if is_job_cancelled(job_id):
            update_job(job_id, status="cancelled", percent=0, message="Cancelled")
            return

        out_filename = f"signed_{job_id}.ipa"
        out_ipa_path = os.path.join(OUTPUT_DIR, out_filename)
        zsign_work_dir = os.path.join(work_dir, "zsign_tmp")
        os.makedirs(zsign_work_dir, exist_ok=True)
        os.makedirs(os.path.dirname(out_ipa_path), exist_ok=True)
        shutil.rmtree(os.path.join(zsign_work_dir, "__MACOSX"), ignore_errors=True)

        pre_extracted = pre_extract_ipa(ipa_src, zsign_work_dir, job_id, ipa_size)
        if pre_extracted and delete_ipa_after_extract and ipa_src and os.path.exists(ipa_src) and is_safe_path(UPLOAD_DIR, ipa_src):
            try:
                os.remove(ipa_src)  # ដោះ Disk ភ្លាមៗ បន្ទាប់ពីពន្លា
                ipa_src = None
            except Exception:
                pass

        if is_job_cancelled(job_id):
            update_job(job_id, status="cancelled", percent=0, message="Cancelled")
            return

        extracted_app_dir = find_app_dir(find_payload_dir(zsign_work_dir)) if pre_extracted else None
        if extracted_app_dir:
            patch_info_plist(
                extracted_app_dir,
                enable_file_sharing=enable_file_sharing,
                remove_device_limit=remove_device_limit,
            )

        sign_target = extracted_app_dir if extracted_app_dir else ipa_src
        flags = zsign_flags()

        base_args = ["-k", p12_src, "-m", prov_src, "-z", "1"]
        if not extracted_app_dir:
            base_args.extend(["-o", out_ipa_path])
        if p12_password:
            base_args.extend(["-p", p12_password])
        if custom_app_name:
            base_args.extend(["-n", custom_app_name])
        if custom_bundle_id:
            base_args.extend(["-b", custom_bundle_id])
        if custom_version:
            base_args.extend([flags["version"], custom_version])
        if custom_icon_path and os.path.exists(custom_icon_path):
            base_args.extend([flags["icon"], custom_icon_path])
        if tweak_path and os.path.exists(tweak_path):
            base_args.extend(["-l", tweak_path])

        rc, output_lines = run_zsign_cmd(job_id, base_args, sign_target, zsign_work_dir, ipa_size)

        if is_job_cancelled(job_id):
            update_job(job_id, status="cancelled", percent=0, message="Cancelled")
            return

        combined_out = "\n".join(output_lines)
        if "No space left" in combined_out:
            raise OSError("[Errno 28] No space left on device")

        zip_ok = False
        if find_payload_dir(zsign_work_dir, work_dir) is not None:
            zip_ok = zip_payload_clean(out_ipa_path, job_id, ipa_size, zsign_work_dir, work_dir)
        elif rc == 0 and os.path.exists(out_ipa_path) and os.path.getsize(out_ipa_path) > 0:
            zip_ok = True

        shutil.rmtree(zsign_work_dir, ignore_errors=True)  # ដោះ Disk ភ្លាមៗ

        if is_job_cancelled(job_id):
            update_job(job_id, status="cancelled", percent=0, message="Cancelled")
            return

        if not zip_ok or not os.path.exists(out_ipa_path) or os.path.getsize(out_ipa_path) == 0:
            err_tail = "\n".join(output_lines[-4:]) if output_lines else f"zsign exited with code {rc}"
            update_job(job_id, status="error", percent=0, message=f"Sign Error: {public_error(err_tail)}")
            return

        # អានព័ត៌មាន bundle ម្តងគត់ (មិនបើក ZIP រាល់ពេលអ្នកណាចុច Install)
        bundle_id, bundle_version, _t = _extract_ipa_install_meta(out_ipa_path, final_title, job_id)
        final_mb = format_mb(os.path.getsize(out_ipa_path))
        update_job(
            job_id,
            status="done",
            percent=100,
            message=f"រួចរាល់ ({final_mb})",
            filename=out_filename,
            title=final_title,
            app_name=final_title,
            icon_url=final_icon_url or "/static/cheklogo.png",
            bundle_id=bundle_id,
            bundle_version=bundle_version,
        )

    except Exception as exc:
        if is_job_cancelled(job_id):
            update_job(job_id, status="cancelled", percent=0, message="Cancelled")
        else:
            update_job(job_id, status="error", percent=0, message=public_error(exc) or "Sign Error")
    finally:
        if acquired:
            SIGN_SEMAPHORE.release()
        shutil.rmtree(work_dir, ignore_errors=True)
        if delete_ipa_after_extract and ipa_src and os.path.exists(ipa_src) and is_safe_path(UPLOAD_DIR, ipa_src):
            try:
                os.remove(ipa_src)
            except Exception:
                pass
        for temp_in in (p12_src, prov_src, custom_icon_path, tweak_path):
            if temp_in and os.path.exists(temp_in) and is_safe_path(UPLOAD_DIR, temp_in):
                try:
                    os.remove(temp_in)
                except Exception:
                    pass


def cleanup_job_artifacts(job_data: dict, include_permanent: bool = False):
    job_id = job_data.get("job_id")
    is_perm = job_data.get("retention_mode") == "permanent"
    if is_perm and not include_permanent:
        return

    work_dir = job_data.get("work_dir")
    if work_dir and os.path.exists(work_dir) and is_safe_path(TEMP_WORK_DIR, work_dir):
        shutil.rmtree(work_dir, ignore_errors=True)

    filename = job_data.get("filename")
    if filename:
        out_file = os.path.join(OUTPUT_DIR, safe_name(filename))
        if os.path.exists(out_file) and is_safe_path(OUTPUT_DIR, out_file):
            try:
                os.remove(out_file)
            except Exception:
                pass

    if job_id:
        for fname in os.listdir(UPLOAD_DIR):
            if fname.startswith(f"{job_id}_"):
                fpath = os.path.join(UPLOAD_DIR, fname)
                if os.path.exists(fpath) and is_safe_path(UPLOAD_DIR, fpath):
                    try:
                        os.remove(fpath)
                    except Exception:
                        pass

        for fname in os.listdir(OUTPUT_DIR):
            if fname.startswith(f"icon_{job_id}"):
                fpath = os.path.join(OUTPUT_DIR, fname)
                if os.path.exists(fpath) and is_safe_path(OUTPUT_DIR, fpath):
                    try:
                        os.remove(fpath)
                    except Exception:
                        pass

        if include_permanent:
            p_dir = permanent_job_dir(job_id)
            if os.path.isdir(p_dir) and is_safe_path(PERMANENT_DIR, p_dir):
                shutil.rmtree(p_dir, ignore_errors=True)
            meta_file = permanent_meta_path(job_id)
            if os.path.exists(meta_file) and is_safe_path(PERMANENT_DIR, meta_file):
                try:
                    os.remove(meta_file)
                except Exception:
                    pass


def retention_cleanup_loop():
    """លុប Link/ហ្វាល 1 ម៉ោងស្វ័យប្រវត្តិ; Link ដែលរក្សារហូត (permanent) មិនត្រូវបានលុបទេ។"""
    while True:
        time.sleep(CLEANUP_INTERVAL_SECONDS)
        try:
            purge_stale_temp_and_expired_files()
        except Exception as exc:  # កុំឱ្យ Thread ស្លាប់
            print("CLEANUP WARNING:", type(exc).__name__, flush=True)


def startup_cleanup():
    """Job នៅក្នុង RAM ប៉ុណ្ណោះ → ពេល Server restart Link ចាស់ៗស្លាប់អស់ ដូច្នេះលុបហ្វាលកំព្រាចោល (កុំឱ្យ Disk ពេញ)។
    (ត្រូវដំណើរការ Server តែ 1 process។ PERMANENT_DIR និង keys_vault.json មិនត្រូវបានប៉ះទេ។)"""
    for folder in (OUTPUT_DIR, UPLOAD_DIR, TEMP_WORK_DIR):
        try:
            for entry in os.listdir(folder):
                full = os.path.join(folder, entry)
                if is_safe_path(folder, full):
                    _rm(full)
        except OSError:
            pass


startup_cleanup()
cleanup_thread = threading.Thread(target=retention_cleanup_loop, daemon=True)
cleanup_thread.start()


# ==================== ROUTES ====================
@app.route("/")
def index():
    return render_template("index.html", max_ipa_mb=MAX_IPA_MB)


@app.route("/key-vault")
def key_vault_page():
    # ទំព័រ Admin មិនគួរបើកលើដែនសាធារណៈទេ (ដាក់ CHEK_ENABLE_KEY_VAULT=1 បើចាំបាច់)
    if not ENABLE_KEY_VAULT_PAGE:
        abort(404)
    return render_template("key_generator.html")


@app.route("/api/keys/sync", methods=["POST"])
def api_keys_sync():
    if KEY_SERVER_VERIFY_URL:
        return jsonify({"status": "error",
                        "message": "ប្រើ Key Server ដាច់ដោយឡែកហើយ។ Sync តាមរយៈ key_generator ថ្មី។"}), 410
    if not ADMIN_KEY:
        return jsonify({
            "status": "error",
            "code": "SERVER_CONFIG_ERROR",
            "message": "Server មិនទាន់បានកំណត់ CHEK_ADMIN_KEY ទេ។",
        }), 500

    deny = admin_gate()
    if deny:
        return deny

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
        return jsonify({
            "status": "error",
            "message": "ទម្រង់ទិន្នន័យ keys មិនត្រឹមត្រូវទេ។",
        }), 400

    saved = save_keys_vault(payload.get("keys"))
    return jsonify({
        "status": "success",
        "message": "Sync ទៅ Server រួចរាល់",
        "count": len(saved),
        "keys": saved,
    })


@app.route("/api/keys/verify", methods=["POST", "GET"])
def api_keys_verify():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        if not isinstance(data, dict):
            data = {}
        key_val = data.get("key") or request.form.get("key") or ""
        dev_id = data.get("device_id") or data.get("deviceId") or request.form.get("device_id") or ""
        target_nm = data.get("target_name") or data.get("targetName") or request.form.get("target_name") or ""
        should_bind = data.get("bind", True)
        if isinstance(should_bind, str):
            should_bind = should_bind.lower() not in ("0", "false", "no")
    else:
        key_val = request.args.get("key") or ""
        dev_id = request.args.get("device_id") or request.args.get("deviceId") or ""
        target_nm = request.args.get("target_name") or request.args.get("targetName") or ""
        bind_arg = (request.args.get("bind") or "true").lower()
        should_bind = bind_arg not in ("0", "false", "no")

    if rate_limited("verify_fail", 20, 600, record=False):  # ទប់ស្កាត់ការស្មាន Key
        return too_many_response()
    ok, code, msg, info = verify_key_remote_or_local(
        key_value=str(key_val)[:128],
        device_id=str(dev_id)[:128],
        target_name=str(target_nm)[:64],
        bind_device=bool(should_bind),
        require_web_only=False,
    )
    if not ok:
        if code != "KEY_SERVER_UNAVAILABLE":
            rate_record("verify_fail")
        status_code = 423 if code == "PAUSED_KEY" else (503 if code == "KEY_SERVER_UNAVAILABLE" else 403)
        return jsonify({
            "status": "error",
            "valid": False,
            "code": code,
            "message": msg,
            "telegram_url": ADMIN_TELEGRAM_URL,
            "key_info": info,
        }), status_code

    return jsonify({
        "status": "success",
        "valid": True,
        "code": code,
        "message": msg,
        "key_info": info,
    })


@app.route("/preset-ipas")
def preset_ipas():
    try:
        files = list_preload_ipas()
        return jsonify({"status": "success", "ipas": files})
    except Exception as exc:
        return jsonify({"status": "error", "message": str(exc)}), 500


@app.route("/clear-temp", methods=["POST"])
def clear_temp_endpoint():
    """Admin ប៉ុណ្ណោះ៖ លុបហ្វាលបណ្តោះអាសន្ន (មិនប៉ះ Job ដែលកំពុង Sign ឬ Link រក្សារហូត)។"""
    deny = admin_gate()
    if deny:
        return deny
    clear_active_temp_workspace(active_job_id="", force_all_non_active=True)
    return jsonify({"status": "success", "message": "Temporary workspace cleared"})


@app.route("/clear-all", methods=["POST"])
def clear_all_endpoint():
    """Admin ប៉ុណ្ណោះ៖ លុបហ្វាល IPA, Upload, Temp និង Link រក្សារហូតទាំងអស់។ (keys_vault.json មិនត្រូវបានប៉ះទេ)"""
    deny = admin_gate()
    if deny:
        return deny
    with jobs_lock:
        for jid, jdata in list(jobs.items()):
            proc = jdata.get("proc")
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
        jobs.clear()
        manifest_cache.clear()

    for folder in (OUTPUT_DIR, PERMANENT_DIR, UPLOAD_DIR, TEMP_WORK_DIR):
        if not os.path.isdir(folder):
            continue
        for entry in os.listdir(folder):
            full_path = os.path.join(folder, entry)
            if is_safe_path(folder, full_path):
                _rm(full_path)

    return jsonify({"status": "success", "message": "បានលុបហ្វាល និងលីងទាំងអស់ដាច់ស្អាតហើយ។"})


BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,150}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.\-+]{0,63}$")


def _clean_text(value: str, max_len: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f]", "", value or "").strip()[:max_len]


@app.route("/sign", methods=["POST"])
def sign_endpoint():
    if rate_limited("sign", SIGN_RATE_LIMIT, 600):
        return too_many_response()

    job_id = uuid.uuid4().hex[:20]
    retention_mode = (request.form.get("retention_mode") or "1h").strip()
    user_key = (request.form.get("admin_key") or "").strip()[:128]

    if retention_mode not in ("1h", "permanent"):
        retention_mode = "1h"

    if retention_mode == "permanent":
        if not user_key:
            return jsonify({
                "status": "error",
                "code": "MISSING_ADMIN_KEY",
                "message": "មិនទាន់បានបញ្ចូល Key សម្រាប់រក្សាទុករហូតទេ។ សូម Chat ទៅ Admin ដើម្បីយក Key។",
                "telegram_url": ADMIN_TELEGRAM_URL,
            }), 401
        if rate_limited("verify_fail", 6, 600, record=False):
            return too_many_response()

        ok_user_key, key_code, key_err_msg, _ = verify_key_remote_or_local(
            key_value=user_key,
            device_id=(request.form.get("device_id") or "").strip()[:128],
            target_name=WEB_SIGN_TARGET_NAME,
            bind_device=True,
            require_web_only=True,
        )
        if not ok_user_key and key_code == "KEY_SERVER_UNAVAILABLE":
            return jsonify({"status": "error", "code": "KEY_SERVER_UNAVAILABLE", "message": key_err_msg}), 503
        if not ok_user_key:
            rate_record("verify_fail")
            return jsonify({
                "status": "error",
                "code": "INVALID_ADMIN_KEY",
                "message": key_err_msg or "ដាក់ Key ខុស ឬបរាជ័យ! សូម Chat ទៅ Admin ដើម្បីទទួលបាន Key ត្រឹមត្រូវ។",
                "telegram_url": ADMIN_TELEGRAM_URL,
            }), 403

    preset_ipa = (request.form.get("preset_ipa") or "").strip()
    ipa_file = request.files.get("ipa_file")
    p12_file = request.files.get("p12_file")
    prov_file = request.files.get("mobileprovision_file")
    custom_icon_file = request.files.get("custom_icon_file")
    tweak_file = request.files.get("tweak_file")

    enable_file_sharing = (request.form.get("enable_file_sharing") or "").lower() in ("on", "true", "1", "yes")
    remove_device_limit = (request.form.get("remove_device_limit") or "").lower() in ("on", "true", "1", "yes")

    if not p12_file or not p12_file.filename:
        return jsonify({"status": "error", "message": "Missing .p12 certificate file"}), 400
    if not prov_file or not prov_file.filename:
        return jsonify({"status": "error", "message": "Missing .mobileprovision file"}), 400

    app_name = _clean_text(request.form.get("app_name"), 100)
    bundle_id = _clean_text(request.form.get("bundle_id"), 155)
    app_version = _clean_text(request.form.get("app_version"), 64)
    p12_password = (request.form.get("p12_password") or "")[:256]
    if bundle_id and not BUNDLE_ID_RE.match(bundle_id):
        return jsonify({"status": "error", "message": "Bundle ID មិនត្រឹមត្រូវ (ប្រើតែ a-z 0-9 . -)"}), 400
    if app_version and not VERSION_RE.match(app_version):
        return jsonify({"status": "error", "message": "Version មិនត្រឹមត្រូវ (ឧ. 1.2.3)"}), 400

    content_len = request.content_length or 0

    # ត្រួតពិនិត្យសមត្ថភាព Server + បង្កើត Job ក្នុងសោតែមួយ (ការពារ Request ជាន់គ្នា)
    ip = client_ip()
    with jobs_lock:
        active = [j for j in jobs.values() if j.get("status") in ("queued", "running")]
        if len(active) >= MAX_ACTIVE_JOBS:
            return jsonify({"status": "error", "code": "BUSY",
                            "message": "Server កំពុងមមាញឹក សូមរង់ចាំ 1-2 នាទីហើយសាកម្តងទៀត។"}), 503
        if sum(1 for j in active if j.get("ip") == ip) >= MAX_JOBS_PER_IP:
            return jsonify({"status": "error", "code": "RATE_LIMITED",
                            "message": "អ្នកមាន Sign កំពុងដំណើរការហើយ សូមរង់ចាំឱ្យរួចសិន។"}), 429
        jobs[job_id] = {
            "job_id": job_id,
            "ip": ip,
            "status": "queued",
            "percent": 0,
            "message": "កំពុងត្រៀម Send...",
            "retention_mode": retention_mode,
            "created_at": time.time(),
            "updated_at": time.time(),
            "cancel_requested": False,
            "filename": "",
            "title": app_name or "App",
            "app_name": app_name or "App",
            "icon_url": "/static/cheklogo.png",
        }

    def _abort_job(message: str, code: int = 400):
        cleanup_job_artifacts({"job_id": job_id}, include_permanent=False)
        with jobs_lock:
            jobs.pop(job_id, None)
        return jsonify({"status": "error", "message": message}), code

    try:
        purge_stale_temp_and_expired_files(active_job_id=job_id)

        preset_size = 0
        found_ipa = None
        if preset_ipa:
            found_ipa = find_preload_ipa_path(preset_ipa)
            if not found_ipa:
                return _abort_job("រកមិនឃើញ IPA ដែលបានជ្រើសទេ")
            preset_size = os.path.getsize(found_ipa)

        expected = max(content_len, preset_size)
        if storage_used() + expected > MAX_STORAGE_BYTES or free_disk_bytes(UPLOAD_DIR) < expected * 3 + 512 * MB:
            return _abort_job("Server ពេញបណ្តោះអាសន្ន សូមសាកម្តងទៀតក្រោយ 1 ម៉ោង ឬទាក់ទង Admin។", 507)

        delete_ipa_after_extract = True
        if found_ipa:
            ipa_path = found_ipa
            delete_ipa_after_extract = False
            update_job(job_id, status="running", percent=45.0, message=f"បានជ្រើស ({format_mb(preset_size)})")
        else:
            if not ipa_file or not ipa_file.filename:
                return _abort_job("Missing IPA file")
            safe_ipa = safe_name(ipa_file.filename, "target.ipa")
            if not safe_ipa.lower().endswith(".ipa"):
                return _abort_job("ត្រូវជាហ្វាល .ipa ប៉ុណ្ណោះ")
            ipa_path = os.path.join(UPLOAD_DIR, f"{job_id}_{safe_ipa}")
            stream_save_upload(ipa_file, ipa_path, job_id, content_len)

        p12_path = os.path.join(UPLOAD_DIR, f"{job_id}_{safe_name(p12_file.filename, 'cert.p12')}")
        prov_path = os.path.join(UPLOAD_DIR, f"{job_id}_{safe_name(prov_file.filename, 'profile.mobileprovision')}")
        save_limited(p12_file, p12_path, MAX_P12_BYTES, ".p12")
        save_limited(prov_file, prov_path, MAX_PROV_BYTES, ".mobileprovision")

        custom_icon_path = None
        if custom_icon_file and custom_icon_file.filename:
            custom_icon_path = os.path.join(UPLOAD_DIR, f"{job_id}_{safe_name(custom_icon_file.filename, 'icon.png')}")
            save_limited(custom_icon_file, custom_icon_path, MAX_ICON_BYTES, "Icon")

        tweak_path = None
        if tweak_file and tweak_file.filename:
            tweak_path = os.path.join(UPLOAD_DIR, f"{job_id}_{safe_name(tweak_file.filename, 'tweak.dylib')}")
            save_limited(tweak_file, tweak_path, MAX_TWEAK_BYTES, "Tweak")

        params = {
            "ipa_path": ipa_path,
            "delete_ipa_after_extract": delete_ipa_after_extract,
            "p12_path": p12_path,
            "prov_path": prov_path,
            "custom_icon_path": custom_icon_path,
            "tweak_path": tweak_path,
            "enable_file_sharing": enable_file_sharing,
            "remove_device_limit": remove_device_limit,
            "p12_password": p12_password,
            "app_name": app_name,
            "bundle_id": bundle_id,
            "app_version": app_version,
        }

        threading.Thread(target=run_sign_worker, args=(job_id, params), daemon=True).start()
        return jsonify({"status": "success", "job_id": job_id})

    except (ValueError, FileNotFoundError, IpaRejected) as exc:
        return _abort_job(public_error(exc))
    except OSError as exc:
        if getattr(exc, "errno", None) == 28:
            return _abort_job("Server ពេញ (Disk) សូមសាកម្តងទៀតពេលក្រោយ។", 507)
        return _abort_job("Server error", 500)
    except Exception:
        return _abort_job("Server error", 500)


@app.route("/progress")
def progress_endpoint():
    job_id = safe_name(request.args.get("job_id") or "")
    j = get_job(job_id)
    if not j:
        return jsonify({
            "status": "cancelled",
            "percent": 0,
            "message": "Cancelled or not found",
            "job_id": job_id,
        })
    return jsonify({
        "status": j.get("status", "running"),
        "percent": j.get("percent", 0),
        "message": j.get("message", ""),
        "job_id": job_id,
        "retention_mode": j.get("retention_mode", "1h"),
        "title": j.get("title", ""),
        "app_name": j.get("app_name", ""),
        "icon_url": j.get("icon_url", "/static/cheklogo.png"),
    })


@app.route("/cancel", methods=["POST"])
def cancel_endpoint():
    data = request.get_json(silent=True) or {}
    job_id = safe_name(data.get("job_id") or request.form.get("job_id") or "", "")
    if not job_id:
        return jsonify({"status": "success", "message": "Cancelled"})

    snap = None
    with jobs_lock:
        j = jobs.get(job_id)
        if j and j.get("status") in ("queued", "running"):
            j["cancel_requested"] = True
            j["status"] = "cancelled"
            j["percent"] = 0
            j["message"] = "Cancelled"
            proc = j.get("proc")
            if proc and proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
            snap = {k: v for k, v in j.items() if k != "proc"}

    if snap:
        cleanup_job_artifacts(snap, include_permanent=False)
    return jsonify({"status": "success", "message": "Cancelled"})


@app.route("/job-info")
def job_info_endpoint():
    job_id = safe_name(request.args.get("job_id") or "")
    j = get_job(job_id)
    if not j or j.get("status") != "done":
        return jsonify({"status": "error", "message": "Job not found or expired"}), 404

    mode = j.get("retention_mode") or "1h"
    expires_in = None
    if mode != "permanent":
        ref = j.get("finished_at") or j.get("updated_at") or j.get("created_at") or time.time()
        expires_in = max(0, int(ONE_HOUR_SECONDS - (time.time() - ref)))

    return jsonify({
        "status": "success",
        "job_id": job_id,
        "title": j.get("title") or j.get("app_name") or "App",
        "app_name": j.get("app_name") or j.get("title") or "App",
        "icon_url": j.get("icon_url") or "/static/cheklogo.png",
        "retention_mode": mode,
        "expires_in": expires_in,
    })


@app.route("/manifest.plist")
def manifest_plist():
    if rate_limited("manifest", 120, 600):
        abort(429)
    job_id = safe_name(request.args.get("job_id") or "")
    j = get_job(job_id)
    if not j or j.get("status") != "done" or not j.get("filename"):
        abort(404)

    clean_ipa_name = safe_name(j["filename"])
    _, ipa_full_path = find_stored_artifact(clean_ipa_name)
    if not ipa_full_path or not os.path.isfile(ipa_full_path):
        abort(404)

    base_title = j.get("title") or j.get("app_name") or "App"
    if j.get("bundle_id"):
        bundle_id, bundle_version, app_title = j["bundle_id"], j.get("bundle_version") or "1.0", base_title
    elif job_id in manifest_cache:
        bundle_id, bundle_version, app_title = manifest_cache[job_id]
    else:
        bundle_id, bundle_version, app_title = _extract_ipa_install_meta(ipa_full_path, base_title, job_id)
        if len(manifest_cache) >= 300:
            manifest_cache.clear()
        manifest_cache[job_id] = (bundle_id, bundle_version, app_title)

    host_url = PUBLIC_URL or request.host_url.rstrip("/")
    if host_url.startswith("http://") and "127.0.0.1" not in host_url and "localhost" not in host_url:
        host_url = "https://" + host_url[len("http://"):]

    # IPA ត្រូវបានផ្តល់តាម Link ដែលមានហត្ថលេខា និងផុតកំណត់ (សម្រាប់ iOS ដំឡើងប៉ុណ្ណោះ)
    ipa_url = html.escape(f"{host_url}/dl/{make_dl_token(clean_ipa_name)}/{clean_ipa_name}", quote=True)
    safe_bundle_id = html.escape(bundle_id, quote=True)
    safe_version = html.escape(bundle_version, quote=True)
    safe_title = html.escape(app_title, quote=True)

    plist_xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>items</key>
  <array>
    <dict>
      <key>assets</key>
      <array>
        <dict>
          <key>kind</key>
          <string>software-package</string>
          <key>url</key>
          <string>{ipa_url}</string>
        </dict>
      </array>
      <key>metadata</key>
      <dict>
        <key>bundle-identifier</key>
        <string>{safe_bundle_id}</string>
        <key>bundle-version</key>
        <string>{safe_version}</string>
        <key>kind</key>
        <string>software</string>
        <key>title</key>
        <string>{safe_title}</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>"""

    return Response(plist_xml, mimetype="application/xml; charset=utf-8")


@app.route("/dl/<token>/<path:filename>")
def download_ipa_token(token, filename):
    """ផ្តល់ IPA ឱ្យ iOS ពេលដំឡើង។ ត្រូវមាន Token ហត្ថលេខា (ផុតក្នុង 30 នាទី) — មិនមានប៊ូតុង Download សម្រាប់អ្នកប្រើទេ។"""
    if rate_limited("dl", 200, 600):
        abort(429)
    clean_file = safe_name(filename, "")
    if not clean_file or not clean_file.lower().endswith(".ipa") or not check_dl_token(clean_file, token):
        abort(404)
    parent_dir, full_path = find_stored_artifact(clean_file)
    if not parent_dir or not full_path or not os.path.isfile(full_path):
        abort(404)
    resp = send_from_directory(parent_dir, clean_file, as_attachment=False,
                               mimetype="application/octet-stream", conditional=True, max_age=0)
    resp.headers["Cache-Control"] = "no-store"
    return resp


ICON_FILE_RE = re.compile(r"^icon_[A-Za-z0-9_\-]+\.(png|jpg|jpeg)$", re.IGNORECASE)


@app.route("/output/<path:filename>")
def output_file(filename):
    """ផ្តល់តែរូប Icon (png/jpg) ប៉ុណ្ណោះ — ហ្វាល .ipa មិនអាចទាញដោយផ្ទាល់ទៀតទេ។"""
    clean_file = safe_name(filename, "")
    if not clean_file or not ICON_FILE_RE.match(clean_file):
        abort(404)
    parent_dir, full_path = find_stored_artifact(clean_file)
    if not parent_dir or not full_path or not os.path.isfile(full_path):
        abort(404)
    return send_from_directory(parent_dir, clean_file, as_attachment=False, max_age=300)


# ==================== SECURITY HEADERS & ERROR HANDLERS ====================
@app.after_request
def add_security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    path = request.path
    if path in ("/progress", "/job-info", "/manifest.plist", "/sign", "/cancel") or path.startswith(("/api/", "/dl/")):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(413)
def too_large(_e):
    return jsonify({"status": "error", "message": f"ហ្វាលធំពេក (IPA អតិបរមា {MAX_IPA_MB} MB)"}), 413


@app.errorhandler(429)
def too_many(_e):
    return too_many_response()


@app.errorhandler(404)
def not_found(_e):
    if request.path.startswith(("/api/", "/progress", "/job-info", "/sign", "/cancel")):
        return jsonify({"status": "error", "message": "Not found"}), 404
    return Response("Not found", status=404, mimetype="text/plain")


@app.errorhandler(500)
def server_error(_e):
    return jsonify({"status": "error", "message": "Server error"}), 500


if __name__ == "__main__":
    _port = int(os.environ.get("PORT", 8889))
    # លើ Hosting (Railway/Render…) មាន PORT → ស្តាប់ 0.0.0.0; លើ Mac → 127.0.0.1 (ប្រើ HOST=0.0.0.0 បើចង់ឱ្យឧបករណ៍ផ្សេងចូល)
    _host = os.environ.get("HOST") or ("0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
    try:
        from waitress import serve
    except ImportError:
        print("⚠️  មិនទាន់ដំឡើង waitress → ប្រើ Flask ធម្មតា (pip install waitress)", flush=True)
        app.run(host=_host, port=_port, debug=False, threaded=True)
    else:
        _kw = dict(host=_host, port=_port, threads=_env_int("CHEK_THREADS", 8), connection_limit=100,
                   channel_timeout=300, ident="CHEK", max_request_body_size=MAX_IPA_SIZE_BYTES + 100 * MB)
        if os.environ.get("CHEK_TRUST_PROXY") == "1":
            # waitress លុប X-Forwarded-* ចោលតាមលំនាំដើម → ត្រូវប្រាប់ឱ្យជឿ Proxy របស់ Hosting
            _kw.update(trusted_proxy="*", trusted_proxy_count=1,
                       trusted_proxy_headers={"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"})
        serve(app, **_kw)
