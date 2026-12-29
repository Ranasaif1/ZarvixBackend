import hashlib
import hmac
import mimetypes
import os
import smtplib
import ssl
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from email.message import EmailMessage

import certifi
import gridfs
from bson import ObjectId
from bson.errors import InvalidId
from dotenv import load_dotenv
from flask import Flask, jsonify, make_response, request, send_from_directory
from pymongo import ASCENDING, MongoClient
from pymongo.errors import PyMongoError
from werkzeug.utils import secure_filename

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BACKEND_DIR)
load_dotenv(os.path.join(BACKEND_DIR, ".env"))

FRONTEND_CANDIDATES = [
    os.path.join(ROOT_DIR, "frontend", "src"),
    os.path.join(ROOT_DIR, "frontend"),
    ROOT_DIR,
]

DEFAULT_ALLOWED_ORIGINS = {
    "https://www.zarvixdigital.com",
    "https://zarvixdigital.com",
    "http://127.0.0.1:8080",
    "http://localhost:8080",
    "http://127.0.0.1:5500",
    "http://localhost:5500",
    "http://127.0.0.1:5000",
    "http://localhost:5000",
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:3000",
    "http://localhost:3000",
}

env_origins = {
    o.strip()
    for o in (os.getenv("CORS_ORIGINS") or "").split(",")
    if o.strip()
}
ALLOWED_ORIGINS = DEFAULT_ALLOWED_ORIGINS | env_origins

MEDIA_BASE_URL = "/api/media"
MEDIA_CACHE_CONTROL = "public, max-age=31536000, immutable"
ADMIN_EMAIL = (
    os.getenv("ALERT_EMAIL")
    or os.getenv("NOTIFY_EMAIL")
    or os.getenv("SMTP_USER")
    or "zarvixdigital@gmail.com"
).strip()
FIXED_ADMIN_PASSWORD = "".join(
    chr(c) for c in (90, 97, 114, 118, 105, 120, 64, 50, 48, 50, 54)
)

MAX_ATTACHMENT_MB = 10
MAX_ATTACHMENT_BYTES = MAX_ATTACHMENT_MB * 1024 * 1024

ALLOWED_ATTACHMENT_EXTENSIONS = {
    "pdf", "doc", "docx", "xls", "xlsx", "csv", "txt", "zip",
    "png", "jpg", "jpeg", "webp", "gif", "svg",
}
ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif", "svg"}

PASSWORD_LENGTH = len(FIXED_ADMIN_PASSWORD)
INPUT_MAX_CHARS = 32

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = MAX_ATTACHMENT_BYTES + (512 * 1024)

_CACHE = {}
_RATE_LOG = defaultdict(list)
_ACTIVE_TOKENS = {}

RATE_LIMIT_MAX = 180
RATE_LIMIT_WINDOW = 60
ADMIN_IDLE_TIMEOUT_SECONDS = 60 * 10
TOKEN_TTL_SECONDS = ADMIN_IDLE_TIMEOUT_SECONDS

_MONGO_CLIENT = None
_MONGO_DB = None
_MONGO_STATUS = "disconnected"
_GRIDFS = None


class DatabaseUnavailableError(Exception):
    pass


def init_mongodb():
    global _MONGO_CLIENT, _MONGO_DB, _MONGO_STATUS, _GRIDFS
    uri = (os.getenv("MONGODB_URI") or os.getenv("MONGO_URI") or "").strip()
    db_name = (os.getenv("MONGODB_DB_NAME") or "zarvixdigital").strip()

    if not uri:
        _MONGO_STATUS = "no-uri"
        print("[MONGO] MONGODB_URI not set.")
        return None

    try:
        client = MongoClient(
            uri,
            tlsCAFile=certifi.where(),
            serverSelectionTimeoutMS=8000,
            connectTimeoutMS=8000,
        )
        client.admin.command("ping")
        db = client[db_name]
        db["banners"].create_index([("id", ASCENDING)], unique=True)
        db["employees"].create_index([("id", ASCENDING)], unique=True)
        db["inquiries"].create_index([("id", ASCENDING)], unique=True)
        db["services"].create_index([("slug", ASCENDING)], unique=True)
        db["site_media"].create_index([("key", ASCENDING)], unique=True)

        _MONGO_CLIENT = client
        _MONGO_DB = db
        _GRIDFS = gridfs.GridFS(db, collection="media_files")
        _MONGO_STATUS = "connected"
        print(f"[MONGO] Connected to database '{db_name}'.")
        return db
    except PyMongoError as exc:
        _MONGO_DB = None
        _GRIDFS = None
        _MONGO_STATUS = "error"
        print(f"[MONGO ERROR] {exc}")
        return None


def get_mongo_db():
    if _MONGO_DB is None and _MONGO_STATUS != "no-uri":
        return init_mongodb()
    return _MONGO_DB


def get_gridfs():
    db = get_mongo_db()
    if db is None:
        return None
    return _GRIDFS


def require_db():
    db = get_mongo_db()
    if db is None or _GRIDFS is None:
        raise DatabaseUnavailableError("MongoDB Atlas / GridFS is unavailable.")
    return db, _GRIDFS


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_password(raw_password: str, salt: str) -> str:
    digest = hashlib.pbkdf2_hmac(
        "sha256", raw_password.encode("utf-8"), salt.encode("utf-8"), 120000
    )
    return digest.hex()


def _strip_mongo_id(doc: dict) -> dict:
    clean = dict(doc)
    clean.pop("_id", None)
    return clean


def _doc_key_field(collection_name: str) -> str:
    return "slug" if collection_name == "services" else "id"


def load_collection(collection_name: str) -> list:
    db, _ = require_db()
    col = db[collection_name]
    sort_spec = [("createdAt", -1)] if collection_name == "inquiries" else [("_id", 1)]
    return [_strip_mongo_id(d) for d in col.find({}).sort(sort_spec)]


def upsert_doc(collection_name: str, doc: dict):
    db, _ = require_db()
    key_field = _doc_key_field(collection_name)
    db[collection_name].update_one({key_field: doc[key_field]}, {"$set": dict(doc)}, upsert=True)


def delete_doc(collection_name: str, mongo_filter: dict) -> bool:
    db, _ = require_db()
    return db[collection_name].delete_one(mongo_filter).deleted_count > 0


def build_default_auth_state():
    salt = uuid.uuid4().hex
    return {
        "_key": "admin_auth",
        "passwordHash": hash_password(FIXED_ADMIN_PASSWORD, salt),
        "salt": salt,
        "passwordLength": PASSWORD_LENGTH,
        "maxInputChars": INPUT_MAX_CHARS,
        "clients": {},
        "updatedAt": utc_now_iso(),
    }


def load_auth_state():
    db, _ = require_db()
    col = db["auth_security"]
    doc = col.find_one({"_key": "admin_auth"})
    if not doc or not doc.get("passwordHash") or not doc.get("salt"):
        state = build_default_auth_state()
        col.update_one({"_key": "admin_auth"}, {"$set": state}, upsert=True)
        return _strip_mongo_id(state)

    expected = hash_password(FIXED_ADMIN_PASSWORD, doc["salt"])
    if not hmac.compare_digest(expected, str(doc["passwordHash"])):
        doc["passwordHash"] = expected
        doc["updatedAt"] = utc_now_iso()
        col.update_one({"_key": "admin_auth"}, {"$set": doc}, upsert=True)

    doc.setdefault("clients", {})
    return _strip_mongo_id(doc)


def save_auth_state(state):
    db, _ = require_db()
    payload = dict(state)
    payload["_key"] = "admin_auth"
    db["auth_security"].update_one({"_key": "admin_auth"}, {"$set": payload}, upsert=True)


init_mongodb()


# ---------------------------------------------------------
# AUTH, RATE LIMIT & HELPERS
# ---------------------------------------------------------
def get_client_key() -> str:
    ip = (
        request.headers.get("X-Forwarded-For", request.remote_addr or "local")
        .split(",")[0]
        .strip()
    )
    return ip or "local"


def get_client_record(auth_state: dict, client_key: str) -> dict:
    clients = auth_state.setdefault("clients", {})
    return clients.setdefault(
        client_key,
        {
            "failedAttempts": 0,
            "lockUntil": 0,
            "serverBlocked": False,
            "lastAttemptAt": None,
        },
    )


def compute_penalty_seconds(failed_attempts: int):
    if failed_attempts >= 15:
        return None, True
    if failed_attempts >= 10:
        return 3600, False
    if failed_attempts >= 5:
        return 300, False
    if failed_attempts >= 3:
        return 30, False
    return 0, False


def _extract_request_token() -> str:
    auth_header = request.headers.get("Authorization", "")
    token = ""
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    if not token:
        token = (request.headers.get("X-Admin-Token") or "").strip()
    if not token:
        body = request.get_json(silent=True)
        if isinstance(body, dict):
            token = str(body.get("token") or "").strip()
    return token


def _cleanup_expired_tokens(now: float | None = None):
    current = now if now is not None else time.time()
    expired = [
        tok
        for tok, info in _ACTIVE_TOKENS.items()
        if (current - float(info.get("lastActive", info.get("createdAt", 0))))
        > ADMIN_IDLE_TIMEOUT_SECONDS
        or current > float(info.get("expiresAt", 0))
    ]
    for tok in expired:
        _ACTIVE_TOKENS.pop(tok, None)


def issue_admin_token(client_key: str) -> str:
    now = time.time()
    _cleanup_expired_tokens(now)
    token = uuid.uuid4().hex + uuid.uuid4().hex
    _ACTIVE_TOKENS[token] = {
        "sessionId": uuid.uuid4().hex[:12],
        "clientKey": client_key,
        "createdAt": now,
        "lastActive": now,
        "expiresAt": now + ADMIN_IDLE_TIMEOUT_SECONDS,
    }
    return token


def get_token_remaining_seconds(token: str | None = None) -> int:
    tok = token if token is not None else _extract_request_token()
    if not tok:
        return 0
    now = time.time()
    _cleanup_expired_tokens(now)
    info = _ACTIVE_TOKENS.get(tok)
    if not info:
        return 0
    idle_rem = (float(info["lastActive"]) + ADMIN_IDLE_TIMEOUT_SECONDS) - now
    exp_rem = float(info["expiresAt"]) - now
    return max(0, int(min(idle_rem, exp_rem)))


def is_admin_authorized(touch: bool = True) -> bool:
    token = _extract_request_token()
    if not token:
        return False

    now = time.time()
    _cleanup_expired_tokens(now)
    info = _ACTIVE_TOKENS.get(token)
    if not info:
        return False

    if now - float(info["lastActive"]) > ADMIN_IDLE_TIMEOUT_SECONDS or now > float(
        info["expiresAt"]
    ):
        _ACTIVE_TOKENS.pop(token, None)
        return False

    if touch:
        info["lastActive"] = now
        info["expiresAt"] = now + ADMIN_IDLE_TIMEOUT_SECONDS
    return True


def require_admin_auth():
    if not is_admin_authorized(touch=True):
        return (
            jsonify(
                {
                    "ok": False,
                    "sessionExpired": True,
                    "error": "Admin session expired or password required.",
                }
            ),
            401,
        )
    return None


def _deliver_mail(subject: str, body_text: str, to_addr: str = ADMIN_EMAIL):
    smtp_host = (os.getenv("SMTP_HOST") or "smtp.gmail.com").strip()
    smtp_port = int((os.getenv("SMTP_PORT") or "587").strip())
    smtp_user = (os.getenv("SMTP_USER") or "").strip()
    smtp_pass = (os.getenv("SMTP_PASS") or "").replace(" ", "").strip()

    if not smtp_user or not smtp_pass:
        return False, "SMTP_USER or SMTP_PASS is not set."

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_user
    msg["To"] = to_addr
    msg.set_content(body_text)

    context = ssl.create_default_context()
    errors = []

    try:
        with smtplib.SMTP_SSL(smtp_host, 465, timeout=15, context=context) as server:
            server.ehlo()
            server.login(smtp_user, smtp_pass)
            server.send_message(msg)
        return True, ""
    except Exception as exc:
        errors.append(f"SSL:465 -> {exc}")

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(smtp_user, smtp_pass)
            server.send_message(msg)
        return True, ""
    except Exception as exc:
        errors.append(f"TLS:{smtp_port} -> {exc}")

    err_msg = " | ".join(errors)
    print(f"[MAIL ERROR] {err_msg}")
    return False, err_msg


def media_url(filename: str) -> str:
    clean = str(filename or "").lstrip("/")
    return f"{MEDIA_BASE_URL}/{clean}"


def find_index_dir() -> str:
    for folder in FRONTEND_CANDIDATES:
        if os.path.isfile(os.path.join(folder, "index.html")):
            return folder
    return ROOT_DIR


def cache_get(key):
    item = _CACHE.get(key)
    if not item:
        return None
    expires_at, value = item
    if time.time() > expires_at:
        _CACHE.pop(key, None)
        return None
    return value


def cache_set(key, value, ttl=300):
    _CACHE[key] = (time.time() + ttl, value)


def _has_ext(filename: str, allowed: set) -> bool:
    if "." not in filename:
        return False
    return filename.rsplit(".", 1)[1].lower().strip() in allowed


def save_uploaded_file(file_storage, subfolder: str, allowed_exts: set):
    if not file_storage or not file_storage.filename:
        return None, None

    original_name = file_storage.filename
    if not _has_ext(original_name, allowed_exts):
        return None, f"Unsupported file format for '{original_name}'."

    file_bytes = file_storage.read()
    size_bytes = len(file_bytes)
    if size_bytes > MAX_ATTACHMENT_BYTES:
        return None, f"File exceeds the {MAX_ATTACHMENT_MB} MB limit."

    db, fs = require_db()
    safe_orig = secure_filename(original_name) or "file"
    unique_name = f"{uuid.uuid4().hex[:10]}_{safe_orig}"
    rel_key = f"{subfolder}/{unique_name}"
    mime_type = (
        file_storage.mimetype
        or mimetypes.guess_type(original_name)[0]
        or "application/octet-stream"
    )

    file_id = fs.put(
        file_bytes,
        filename=unique_name,
        contentType=mime_type,
        metadata={"key": rel_key, "originalName": original_name},
    )
    db["site_media"].update_one(
        {"key": rel_key},
        {
            "$set": {
                "key": rel_key,
                "file_id": file_id,
                "contentType": mime_type,
                "updatedAt": utc_now_iso(),
            }
        },
        upsert=True,
    )
    return {
        "fileId": str(file_id),
        "fileName": unique_name,
        "originalName": original_name,
        "sizeBytes": size_bytes,
        "mimeType": mime_type,
        "storage": "gridfs",
        "url": media_url(str(file_id)),
    }, None


def send_email_notification(record: dict) -> bool:
    attachment = record.get("attachment")
    attachment_line = (
        f"Attachment: {attachment.get('originalName')} ({attachment.get('url')})\n"
        if attachment
        else ""
    )

    ok, _ = _deliver_mail(
        subject=(
            f"[Zarvix {record.get('type', 'contact').upper()}] "
            f"{record.get('subject') or record.get('service') or 'New Message'}"
        ),
        body_text=(
            f"Type: {record.get('type')}\n"
            f"Name: {record.get('name')}\n"
            f"Email: {record.get('email')}\n"
            f"Phone: {record.get('phone', '')}\n"
            f"Service / Role: {record.get('service', '')}\n"
            f"Budget: {record.get('budget', '')}\n"
            f"{attachment_line}"
            f"Time: {record.get('createdAt')}\n\n"
            f"Message:\n{record.get('message')}\n"
        ),
        to_addr=ADMIN_EMAIL,
    )
    return ok


def extract_inquiry_request():
    uploaded = request.files.get("file") or request.files.get("attachment")
    if request.content_type and "multipart/form-data" in request.content_type:
        return request.form.to_dict(), uploaded
    return request.get_json(silent=True) or {}, uploaded


def store_inquiry(body: dict, uploaded_file=None):
    name = (body.get("name") or "").strip()
    email = (body.get("email") or "").strip()
    message = (body.get("message") or "").strip()
    inquiry_type = (body.get("type") or body.get("source") or "contact").strip()
    phone = (body.get("phone") or "").strip()
    service = (body.get("service") or "").strip()
    budget = (body.get("budget") or "").strip()
    subject = (body.get("subject") or "").strip()

    if not name or not email or not message:
        return None, "Name, email, and message are required."

    attachment_info = None
    if uploaded_file and uploaded_file.filename:
        attachment_info, file_err = save_uploaded_file(
            uploaded_file, "uploads", ALLOWED_ATTACHMENT_EXTENSIONS
        )
        if file_err:
            return None, file_err

    created_at = utc_now_iso()
    email_sent = False
    try:
        email_sent = send_email_notification(
            {
                "type": inquiry_type,
                "name": name,
                "email": email,
                "phone": phone,
                "service": service,
                "budget": budget,
                "subject": subject,
                "message": message,
                "attachment": attachment_info,
                "createdAt": created_at,
            }
        )
    except Exception:
        email_sent = False

    record = {
        "id": f"inq-{uuid.uuid4().hex[:8]}",
        "type": inquiry_type,
        "name": name,
        "email": email,
        "phone": phone,
        "service": service,
        "budget": budget,
        "subject": subject,
        "message": message,
        "attachment": attachment_info,
        "alertSent": email_sent,
        "alertEmail": ADMIN_EMAIL,
        "status": "new",
        "createdAt": created_at,
    }

    upsert_doc("inquiries", record)
    return {"record": record, "emailSent": email_sent, "alertEmail": ADMIN_EMAIL}, None


def _parse_placements(raw):
    if isinstance(raw, list):
        cleaned = [str(x).strip() for x in raw if str(x).strip()]
        return cleaned or ["home", "get-quote", "contact"]
    if isinstance(raw, str):
        cleaned = [x.strip() for x in raw.split(",") if x.strip()]
        return cleaned or ["home", "get-quote", "contact"]
    return ["home", "get-quote", "contact"]


def _parse_highlights(raw):
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    if isinstance(raw, str):
        return [x.strip() for x in raw.split(",") if x.strip()]
    return []


def _parse_bool(val, default=True):
    if isinstance(val, bool):
        return val
    if isinstance(val, str):
        low = val.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
    return default


def _allow_origin(origin: str) -> bool:
    if not origin:
        return False
    if origin in ALLOWED_ORIGINS:
        return True
    return (
        origin.startswith("http://127.0.0.1:")
        or origin.startswith("http://localhost:")
        or origin.endswith(".vercel.app")
    )


@app.errorhandler(DatabaseUnavailableError)
def handle_db_unavailable(err):
    return jsonify({"ok": False, "error": str(err)}), 503


@app.errorhandler(PyMongoError)
def handle_pymongo_error(err):
    return jsonify({"ok": False, "error": "Database operation failed."}), 503


@app.errorhandler(413)
def handle_payload_too_large(err):
    return (
        jsonify({"ok": False, "error": f"File size exceeds the {MAX_ATTACHMENT_MB} MB limit."}),
        413,
    )


@app.before_request
def guard_requests():
    origin = request.headers.get("Origin", "")
    if request.method == "OPTIONS":
        resp = make_response("", 204)
        if _allow_origin(origin):
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
            resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Admin-Token"
            resp.headers["Vary"] = "Origin"
        return resp

    if request.path.startswith("/api/"):
        client_key = get_client_key()
        try:
            auth_state = load_auth_state()
            rec = get_client_record(auth_state, client_key)
            if rec.get("serverBlocked") and not request.path.startswith("/api/admin/auth/"):
                return (
                    jsonify(
                        {
                            "ok": False,
                            "serverBlocked": True,
                            "error": "Server blocked after 15 failed password attempts.",
                        }
                    ),
                    403,
                )
        except (DatabaseUnavailableError, PyMongoError):
            pass

        now = time.time()
        timestamps = [t for t in _RATE_LOG[client_key] if now - t < RATE_LIMIT_WINDOW]
        if len(timestamps) >= RATE_LIMIT_MAX:
            return jsonify({"ok": False, "error": "Too many requests. Slow down."}), 429
        timestamps.append(now)
        _RATE_LOG[client_key] = timestamps


@app.after_request
def add_headers(response):
    origin = request.headers.get("Origin", "")
    if _allow_origin(origin):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-Admin-Token"
        response.headers["Vary"] = "Origin"

    if request.path.startswith("/api/media/"):
        response.headers.setdefault("Cache-Control", MEDIA_CACHE_CONTROL)
    elif request.path.endswith(
        (".js", ".css", ".webp", ".png", ".jpg", ".jpeg", ".svg", ".ico")
    ):
        response.headers["Cache-Control"] = "public, max-age=3600"
    elif not request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "public, max-age=60"
    return response


@app.get("/")
def serve_index():
    index_dir = find_index_dir()
    return send_from_directory(index_dir, "index.html")


@app.get("/api/health")
def health_check():
    db = get_mongo_db()
    return jsonify(
        {
            "ok": True,
            "service": "zarvix-backend",
            "status": "healthy",
            "storage": "mongodb-atlas-only",
            "mongodb": "connected" if db is not None else _MONGO_STATUS,
            "gridfs": db is not None and _GRIDFS is not None,
        }
    )


@app.get("/api/media/<path:filename>")
def serve_media(filename):
    safe_path = os.path.normpath(filename).replace("\\", "/").lstrip("/")
    if safe_path.startswith("..") or os.path.isabs(safe_path):
        return jsonify({"ok": False, "error": "Invalid media path."}), 400

    db, fs = require_db()
    grid_out = None

    oid_str = safe_path.split("db/", 1)[1] if safe_path.startswith("db/") else safe_path
    try:
        grid_out = fs.get(ObjectId(oid_str))
    except (InvalidId, gridfs.NoFile):
        meta_doc = db["site_media"].find_one({"key": safe_path})
        if meta_doc and meta_doc.get("file_id"):
            try:
                grid_out = fs.get(meta_doc["file_id"])
            except gridfs.NoFile:
                grid_out = None

    if grid_out is None:
        return jsonify({"ok": False, "error": f"Media '{safe_path}' not found."}), 404

    etag = f'"{getattr(grid_out, "md5", None) or grid_out._id}"'
    if request.headers.get("If-None-Match") == etag:
        resp = make_response("", 304)
        resp.headers["ETag"] = etag
        resp.headers["Cache-Control"] = MEDIA_CACHE_CONTROL
        return resp

    resp = make_response(grid_out.read())
    resp.headers["Content-Type"] = grid_out.content_type or "application/octet-stream"
    resp.headers["ETag"] = etag
    resp.headers["Cache-Control"] = MEDIA_CACHE_CONTROL
    return resp


# ---------------------------------------------------------
# ADMIN AUTHENTICATION, LOCKOUT & LOGOUT ENDPOINTS
# ---------------------------------------------------------
@app.get("/api/admin/auth/status")
def admin_auth_status():
    client_key = get_client_key()
    auth_state = load_auth_state()
    rec = get_client_record(auth_state, client_key)
    now = time.time()
    lock_remaining = max(0, int(round(float(rec.get("lockUntil") or 0) - now)))
    authenticated = is_admin_authorized(touch=False)
    expires_in = get_token_remaining_seconds() if authenticated else 0

    return jsonify(
        {
            "ok": True,
            "authenticated": authenticated,
            "sessionTimeoutSeconds": ADMIN_IDLE_TIMEOUT_SECONDS,
            "expiresInSeconds": expires_in,
            "passwordLength": PASSWORD_LENGTH,
            "maxInputChars": INPUT_MAX_CHARS,
            "failedAttempts": int(rec.get("failedAttempts") or 0),
            "lockRemainingSeconds": lock_remaining,
            "remainingLockSeconds": lock_remaining,
            "serverBlocked": bool(rec.get("serverBlocked")),
        }
    )


@app.post("/api/admin/auth/login")
def admin_auth_login():
    body = request.get_json(silent=True) or {}
    password = str(body.get("password") or "")
    client_key = get_client_key()
    auth_state = load_auth_state()
    rec = get_client_record(auth_state, client_key)
    now = time.time()

    if rec.get("serverBlocked"):
        return (
            jsonify(
                {
                    "ok": False,
                    "serverBlocked": True,
                    "failedAttempts": int(rec.get("failedAttempts") or 15),
                    "error": "Server blocked after 15 failed attempts.",
                }
            ),
            403,
        )

    lock_until = float(rec.get("lockUntil") or 0)
    if lock_until > now:
        rem = max(1, int(round(lock_until - now)))
        return (
            jsonify(
                {
                    "ok": False,
                    "lockRemainingSeconds": rem,
                    "remainingLockSeconds": rem,
                    "failedAttempts": int(rec.get("failedAttempts") or 0),
                    "error": f"Locked. Try again in {rem}s.",
                }
            ),
            429,
        )

    if len(password) > INPUT_MAX_CHARS:
        return jsonify({"ok": False, "error": f"Maximum {INPUT_MAX_CHARS} characters allowed."}), 400

    expected_hash = hash_password(password, auth_state["salt"])
    if hmac.compare_digest(expected_hash, auth_state["passwordHash"]):
        rec["failedAttempts"] = 0
        rec["lockUntil"] = 0
        rec["lastAttemptAt"] = utc_now_iso()
        save_auth_state(auth_state)
        token = issue_admin_token(client_key)
        return jsonify(
            {
                "ok": True,
                "token": token,
                "sessionTimeoutSeconds": ADMIN_IDLE_TIMEOUT_SECONDS,
                "expiresInSeconds": ADMIN_IDLE_TIMEOUT_SECONDS,
                "passwordLength": PASSWORD_LENGTH,
                "maxInputChars": INPUT_MAX_CHARS,
            }
        )

    failed = int(rec.get("failedAttempts") or 0) + 1
    rec["failedAttempts"] = failed
    rec["lastAttemptAt"] = utc_now_iso()

    penalty_sec, server_blocked = compute_penalty_seconds(failed)
    if server_blocked:
        rec["serverBlocked"] = True
        rec["lockUntil"] = 0
        save_auth_state(auth_state)
        return (
            jsonify(
                {
                    "ok": False,
                    "serverBlocked": True,
                    "failedAttempts": failed,
                    "lockRemainingSeconds": 0,
                    "remainingLockSeconds": 0,
                    "error": "15 wrong attempts reached. Server blocked.",
                }
            ),
            403,
        )

    if penalty_sec and penalty_sec > 0:
        rec["lockUntil"] = now + penalty_sec
    save_auth_state(auth_state)

    return (
        jsonify(
            {
                "ok": False,
                "failedAttempts": failed,
                "lockRemainingSeconds": penalty_sec or 0,
                "remainingLockSeconds": penalty_sec or 0,
                "serverBlocked": False,
                "error": (
                    f"Incorrect password (Attempt {failed})."
                    + (f" Locked for {penalty_sec}s." if penalty_sec else "")
                ),
            }
        ),
        401,
    )


@app.post("/api/admin/auth/logout")
def admin_auth_logout():
    token = _extract_request_token()
    if token:
        _ACTIVE_TOKENS.pop(token, None)
    return jsonify({"ok": True, "message": "Logged out."})


# ---------------------------------------------------------
# SERVICES ENDPOINTS (/api/services)
# ---------------------------------------------------------
@app.get("/api/services")
def get_services():
    services = load_collection("services")
    return jsonify({"ok": True, "services": services})


# ---------------------------------------------------------
# BANNER ENDPOINTS (/api/banners)
# ---------------------------------------------------------
@app.get("/api/banners")
def get_banners():
    banners = load_collection("banners")
    placement = (request.args.get("placement") or "").strip()
    include_inactive = request.args.get("include_inactive") == "true"

    filtered = banners
    if not include_inactive:
        filtered = [b for b in filtered if b.get("active", True) is not False]
    if placement:
        filtered = [
            b
            for b in filtered
            if isinstance(b.get("placements"), list) and placement in b["placements"]
        ]

    return jsonify({"ok": True, "banners": filtered})


@app.post("/api/banners")
def create_banner():
    guard = require_admin_auth()
    if guard:
        return guard

    is_multipart = request.content_type and "multipart/form-data" in request.content_type
    body = request.form.to_dict() if is_multipart else (request.get_json(silent=True) or {})
    uploaded_img = request.files.get("image") or request.files.get("file")

    title = (body.get("title") or "").strip()
    if not title:
        return jsonify({"ok": False, "error": "Banner title is required."}), 400

    image_url = (body.get("imageUrl") or "").strip()
    image_name = (body.get("image") or "").strip() if not uploaded_img else ""

    if uploaded_img and uploaded_img.filename:
        saved, img_err = save_uploaded_file(uploaded_img, "banners", ALLOWED_IMAGE_EXTENSIONS)
        if img_err:
            return jsonify({"ok": False, "error": img_err}), 400
        image_name = f"banners/{saved['fileName']}"
        image_url = saved["url"]
    elif image_name and not image_url:
        image_url = image_name if image_name.startswith("http") else media_url(image_name)

    detail_val = (body.get("detail") if body.get("detail") is not None else body.get("details")) or ""

    record = {
        "id": (body.get("id") or f"banner-{uuid.uuid4().hex[:8]}").strip(),
        "active": _parse_bool(body.get("active"), True),
        "badge": (body.get("badge") or "ANNOUNCEMENT").strip(),
        "title": title,
        "subtitle": (body.get("subtitle") or "").strip(),
        "detail": str(detail_val).strip(),
        "highlights": _parse_highlights(body.get("highlights")),
        "ctaLabel": (body.get("ctaLabel") or "Contact Us").strip(),
        "ctaLink": (body.get("ctaLink") or "/contact").strip(),
        "image": image_name,
        "imageUrl": image_url,
        "placements": _parse_placements(body.get("placements")),
        "version": str(uuid.uuid4().hex[:6]),
        "updatedAt": utc_now_iso(),
    }
    upsert_doc("banners", record)
    _CACHE.clear()
    return jsonify({"ok": True, "banner": record}), 201


@app.put("/api/banners/<banner_id>")
def update_banner(banner_id):
    guard = require_admin_auth()
    if guard:
        return guard

    is_multipart = request.content_type and "multipart/form-data" in request.content_type
    body = request.form.to_dict() if is_multipart else (request.get_json(silent=True) or {})
    uploaded_img = request.files.get("image") or request.files.get("file")

    banners = load_collection("banners")
    for item in banners:
        if item.get("id") == banner_id:
            if "active" in body:
                item["active"] = _parse_bool(body["active"], item.get("active", True))
            for key in ("badge", "title", "subtitle", "ctaLabel", "ctaLink"):
                if key in body and body[key] is not None:
                    item[key] = str(body[key]).strip()
            if "detail" in body and body["detail"] is not None:
                item["detail"] = str(body["detail"]).strip()
            elif "details" in body and body["details"] is not None:
                item["detail"] = str(body["details"]).strip()
            if "highlights" in body and body["highlights"] is not None:
                item["highlights"] = _parse_highlights(body["highlights"])
            if "placements" in body:
                item["placements"] = _parse_placements(body["placements"])

            if uploaded_img and uploaded_img.filename:
                saved, img_err = save_uploaded_file(uploaded_img, "banners", ALLOWED_IMAGE_EXTENSIONS)
                if img_err:
                    return jsonify({"ok": False, "error": img_err}), 400
                item["image"] = f"banners/{saved['fileName']}"
                item["imageUrl"] = saved["url"]
            elif "imageUrl" in body:
                item["imageUrl"] = str(body["imageUrl"] or "").strip()

            item["id"] = banner_id
            item["version"] = str(uuid.uuid4().hex[:6])
            item["updatedAt"] = utc_now_iso()
            upsert_doc("banners", item)
            _CACHE.clear()
            return jsonify({"ok": True, "banner": item})

    return jsonify({"ok": False, "error": "Banner not found."}), 404


@app.delete("/api/banners/<banner_id>")
def delete_banner(banner_id):
    guard = require_admin_auth()
    if guard:
        return guard

    deleted = delete_doc("banners", {"id": banner_id})
    if not deleted:
        return jsonify({"ok": False, "error": "Banner not found."}), 404
    _CACHE.clear()
    return jsonify({"ok": True, "deleted": banner_id})


# ---------------------------------------------------------
# EMAIL & INQUIRY ENDPOINTS (/api/inquiry & /api/inquiries)
# ---------------------------------------------------------
@app.get("/api/inquiries")
def list_inquiries():
    guard = require_admin_auth()
    if guard:
        return guard

    inquiries = load_collection("inquiries")
    return jsonify({"ok": True, "inquiries": inquiries})


@app.route("/api/inquiries/<inq_id>", methods=["PUT", "PATCH"])
def update_inquiry_status(inq_id):
    guard = require_admin_auth()
    if guard:
        return guard

    body = request.get_json(silent=True) or {}
    inquiries = load_collection("inquiries")
    for item in inquiries:
        if item.get("id") == inq_id:
            if "status" in body:
                item["status"] = str(body["status"] or "new").strip()
            item["updatedAt"] = utc_now_iso()
            upsert_doc("inquiries", item)
            return jsonify({"ok": True, "inquiry": item})
    return jsonify({"ok": False, "error": "Inquiry not found."}), 404


@app.post("/api/inquiry")
def create_inquiry():
    body, uploaded = extract_inquiry_request()
    result, err = store_inquiry(body, uploaded)
    if err:
        return jsonify({"ok": False, "error": err}), 400

    rec = result["record"]
    return (
        jsonify(
            {
                "ok": True,
                "id": rec["id"],
                "type": rec["type"],
                "attachment": rec.get("attachment"),
                "emailSent": result["emailSent"],
                "alertEmail": ADMIN_EMAIL,
                "received": {"name": rec["name"], "email": rec["email"]},
                "message": "Inquiry received by Zarvix Digital.",
            }
        ),
        201,
    )


@app.post("/api/inquiries")
def create_inquiry_collection():
    body, uploaded = extract_inquiry_request()
    result, err = store_inquiry(body, uploaded)
    if err:
        return jsonify({"ok": False, "error": err}), 400
    return jsonify({"ok": True, **result}), 201


# ---------------------------------------------------------
# EMPLOYEE RECORDS ENDPOINTS (/api/employees)
# ---------------------------------------------------------
@app.get("/api/employees")
def list_employees():
    guard = require_admin_auth()
    if guard:
        return guard

    employees = load_collection("employees")
    status = (request.args.get("status") or "").strip()
    if status:
        employees = [e for e in employees if e.get("status") == status]
    return jsonify({"ok": True, "employees": employees})


@app.post("/api/employees")
def add_employee():
    guard = require_admin_auth()
    if guard:
        return guard

    body = request.get_json(silent=True) or {}
    full_name = (body.get("fullName") or body.get("name") or "").strip()
    role = (body.get("role") or body.get("designation") or "").strip()
    if not full_name or not role:
        return jsonify({"ok": False, "error": "fullName and role are required."}), 400

    employees = load_collection("employees")
    emp_code = (body.get("employeeCode") or f"ZVX-{len(employees) + 1:03d}").strip()

    record = {
        "id": f"emp-{uuid.uuid4().hex[:8]}",
        "employeeCode": emp_code,
        "fullName": full_name,
        "role": role,
        "department": (body.get("department") or "Engineering").strip(),
        "email": (body.get("email") or "").strip(),
        "phone": (body.get("phone") or "").strip(),
        "cnic": (body.get("cnic") or "").strip(),
        "joiningDate": (
            body.get("joiningDate") or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        ).strip(),
        "employmentType": (body.get("employmentType") or "Full-Time").strip(),
        "salaryPkr": body.get("salaryPkr", 0),
        "status": (body.get("status") or "active").strip(),
        "notes": (body.get("notes") or "").strip(),
        "createdAt": utc_now_iso(),
    }

    upsert_doc("employees", record)
    return jsonify({"ok": True, "employee": record}), 201


@app.route("/api/employees/<emp_id>", methods=["PUT", "PATCH"])
def update_employee(emp_id):
    guard = require_admin_auth()
    if guard:
        return guard

    body = request.get_json(silent=True) or {}
    employees = load_collection("employees")
    for emp in employees:
        if emp.get("id") == emp_id or emp.get("employeeCode") == emp_id:
            emp.update({k: v for k, v in body.items() if k != "id"})
            emp["updatedAt"] = utc_now_iso()
            upsert_doc("employees", emp)
            return jsonify({"ok": True, "employee": emp})
    return jsonify({"ok": False, "error": "Employee not found."}), 404


@app.delete("/api/employees/<emp_id>")
def delete_employee(emp_id):
    guard = require_admin_auth()
    if guard:
        return guard

    deleted = delete_doc("employees", {"$or": [{"id": emp_id}, {"employeeCode": emp_id}]})
    if not deleted:
        return jsonify({"ok": False, "error": "Employee not found."}), 404
    return jsonify({"ok": True, "deleted": emp_id})


# ---------------------------------------------------------
# SITE DATA ENDPOINT (/api/site-data)
# ---------------------------------------------------------
@app.get("/api/site-data")
def get_site_data():
    cached = cache_get("site_data_v2")
    if cached:
        return jsonify({"ok": True, "cached": True, "data": cached})

    banners = load_collection("banners")
    active_banners = [b for b in banners if b.get("active", True) is not False]
    latest_version = str(active_banners[0].get("version") or "") if active_banners else ""

    payload = {
        "brand": "Zarvix Digital",
        "version": latest_version,
        "email": ADMIN_EMAIL,
        "whatsapp": "923061247168",
        "logoImage": media_url("logo.png"),
        "heroImage": media_url("hero.webp"),
        "bannerImage": media_url("herobanner.webp"),
        "aboutImage": media_url("Aboutzarvix.webp"),
        "banners": active_banners,
    }
    cache_set("site_data_v2", payload, ttl=300)
    return jsonify({"ok": True, "cached": False, "data": payload})


if __name__ == "__main__":
    port = int((os.getenv("PORT") or "5000").strip())
    debug_mode = (os.getenv("FLASK_DEBUG") or "0").strip() == "1"
    app.run(host="0.0.0.0", port=port, debug=debug_mode)