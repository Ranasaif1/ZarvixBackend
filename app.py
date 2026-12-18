import hashlib
import hmac
import json
import os
import smtplib
import ssl
import time
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from email.message import EmailMessage

import certifi
from dotenv import load_dotenv
from flask import Flask, jsonify, make_response, request, send_from_directory
from pymongo import MongoClient
from pymongo.errors import PyMongoError
from werkzeug.utils import secure_filename

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BACKEND_DIR)
DATA_DIR = os.path.join(BACKEND_DIR, "data")
load_dotenv(os.path.join(BACKEND_DIR, ".env"))

FRONTEND_CANDIDATES = [
    os.path.join(ROOT_DIR, "frontend", "src"),
    os.path.join(ROOT_DIR, "frontend"),
    ROOT_DIR,
]

MEDIA_CANDIDATES = [
    os.path.join(BACKEND_DIR, "media"),
    os.path.join(ROOT_DIR, "frontend", "public"),
    os.path.join(ROOT_DIR, "public"),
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
ADMIN_EMAIL = (os.getenv("SMTP_USER") or "zarvixdigital@gmail.com").strip()
FIXED_ADMIN_PASSWORD = "".join(
    chr(c) for c in (90, 97, 114, 118, 105, 120, 64, 50, 48, 50, 54)
)  # Zarvix@2026

MAX_ATTACHMENT_MB = 10
MAX_ATTACHMENT_BYTES = MAX_ATTACHMENT_MB * 1024 * 1024

ALLOWED_ATTACHMENT_EXTENSIONS = {
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "csv",
    "txt",
    "zip",
    "png",
    "jpg",
    "jpeg",
    "webp",
    "gif",
    "svg",
}

ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "webp", "gif", "svg"}

PASSWORD_LENGTH = len(FIXED_ADMIN_PASSWORD)
INPUT_MAX_CHARS = 32

BANNERS_FILE = os.path.join(DATA_DIR, "banners.json")
INQUIRIES_FILE = os.path.join(DATA_DIR, "inquiries.json")
EMPLOYEES_FILE = os.path.join(DATA_DIR, "employees.json")
SERVICES_FILE = os.path.join(DATA_DIR, "services.json")
AUTH_SECURITY_FILE = os.path.join(DATA_DIR, "auth_security.json")

DEFAULT_BANNERS = [
    {
        "id": "hiring-post-1",
        "active": True,
        "badge": "WE ARE HIRING — KARACHI",
        "title": "Hiring Full-Stack Engineers & UI/UX Designers at Zarvix Digital",
        "subtitle": "Build modern web apps, mobile experiences, and AI workflows with our Karachi engineering team.",
        "detail": (
            "Roles open for React / Next.js, Python / FastAPI, Mobile Apps, and UI/UX Design "
            "in Karachi. Remote & hybrid options available with portfolio-based selection."
        ),
        "highlights": ["React & Python", "UI/UX & Web", "Karachi / Hybrid"],
        "ctaLabel": "Apply / Contact Us",
        "ctaLink": "/contact",
        "image": "",
        "imageUrl": "",
        "placements": ["home", "get-quote", "contact", "contact-us"],
        "version": "1",
    }
]

DEFAULT_EMPLOYEES = [
    {
        "id": "emp-101",
        "employeeCode": "ZVX-001",
        "fullName": "Usman Tariq",
        "role": "Co-Founder & Lead Architect",
        "department": "Engineering",
        "email": "usman@zarvixdigital.com",
        "phone": "+92 300 4189201",
        "cnic": "42301-7482915-3",
        "joiningDate": "2025-05-01",
        "employmentType": "Full-Time",
        "salaryPkr": 185000,
        "status": "active",
        "notes": "System architecture & client delivery",
        "createdAt": "2025-05-01T09:00:00+00:00",
    },
    {
        "id": "emp-102",
        "employeeCode": "ZVX-002",
        "fullName": "Rabia Siddiqui",
        "role": "Business Development Representative",
        "department": "Growth & Sales",
        "email": "rabia@zarvixdigital.com",
        "phone": "+92 321 8845120",
        "cnic": "42201-5193847-2",
        "joiningDate": "2025-07-15",
        "employmentType": "Full-Time",
        "salaryPkr": 95000,
        "status": "active",
        "notes": "Client outreach, discovery calls & proposals",
        "createdAt": "2025-07-15T09:00:00+00:00",
    },
    {
        "id": "emp-103",
        "employeeCode": "ZVX-003",
        "fullName": "Bilal Ahmed Khan",
        "role": "Senior Full-Stack Developer",
        "department": "Engineering",
        "email": "bilal.khan@zarvixdigital.com",
        "phone": "+92 333 2904718",
        "cnic": "42101-6392014-9",
        "joiningDate": "2025-08-10",
        "employmentType": "Full-Time",
        "salaryPkr": 145000,
        "status": "active",
        "notes": "React, FastAPI, MongoDB & API integrations",
        "createdAt": "2025-08-10T09:00:00+00:00",
    },
    {
        "id": "emp-104",
        "employeeCode": "ZVX-004",
        "fullName": "Hina Mahmood",
        "role": "UI/UX & Brand Designer",
        "department": "Design & Creative",
        "email": "hina.m@zarvixdigital.com",
        "phone": "+92 312 6509382",
        "cnic": "42401-8274610-4",
        "joiningDate": "2025-09-01",
        "employmentType": "Full-Time",
        "salaryPkr": 105000,
        "status": "on-leave",
        "notes": "Approved leave until end of month",
        "createdAt": "2025-09-01T09:00:00+00:00",
    },
    {
        "id": "emp-105",
        "employeeCode": "ZVX-005",
        "fullName": "Hamza Raza",
        "role": "React Native & Mobile Developer",
        "department": "Engineering",
        "email": "hamza.raza@zarvixdigital.com",
        "phone": "+92 305 9173640",
        "cnic": "36102-4918273-1",
        "joiningDate": "2025-10-12",
        "employmentType": "Full-Time",
        "salaryPkr": 120000,
        "status": "active",
        "notes": "Expo / React Native mobile apps",
        "createdAt": "2025-10-12T09:00:00+00:00",
    },
    {
        "id": "emp-106",
        "employeeCode": "ZVX-006",
        "fullName": "Zainab Farooq",
        "role": "SEO & Digital Marketing Specialist",
        "department": "Marketing",
        "email": "zainab.f@zarvixdigital.com",
        "phone": "+92 345 2048193",
        "cnic": "42301-1948572-6",
        "joiningDate": "2025-06-20",
        "employmentType": "Full-Time",
        "salaryPkr": 85000,
        "status": "resigned",
        "notes": "Resigned after notice period completion",
        "createdAt": "2025-06-20T09:00:00+00:00",
    },
]

DEFAULT_SERVICES_LIST = [
    {
        "title": "Website Development",
        "desc": "We build modern, responsive and high-performance websites that represent your brand perfectly.",
        "icon": "Website Develpoment.webp",
        "slug": "website-development",
        "neonAccent": "hover:shadow-[0_0_40px_rgba(59,130,246,0.25)] hover:border-blue-500/40",
    },
    {
        "title": "App Development",
        "desc": "We build powerful mobile apps with top-tier fluid performance and secure architecture for Android & iOS.",
        "icon": "app and game development.webp",
        "slug": "app-development",
        "neonAccent": "hover:shadow-[0_0_40px_rgba(34,197,94,0.25)] hover:border-green-500/40",
    },
    {
        "title": "UI/UX Design",
        "desc": "User-centric wireframes, modern interface designs, and smooth prototypes that guarantee amazing user experiences.",
        "icon": "web-design-ux-ui2.webp",
        "slug": "ui-ux",
        "neonAccent": "hover:shadow-[0_0_40px_rgba(168,85,247,0.25)] hover:border-purple-500/40",
    },
]

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = MAX_ATTACHMENT_BYTES + (512 * 1024)

_CACHE = {}
_RATE_LOG = defaultdict(list)
_ACTIVE_TOKENS = {}

RATE_LIMIT_MAX = 180
RATE_LIMIT_WINDOW = 60
ADMIN_IDLE_TIMEOUT_SECONDS = 60 * 10  # 10 minutes inactivity & session TTL
TOKEN_TTL_SECONDS = ADMIN_IDLE_TIMEOUT_SECONDS

# ---------------------------------------------------------
# MONGODB CONNECTION LAYER
# ---------------------------------------------------------
_MONGO_CLIENT = None
_MONGO_DB = None
_MONGO_STATUS = "disconnected"


def init_mongodb():
    global _MONGO_CLIENT, _MONGO_DB, _MONGO_STATUS
    uri = (os.getenv("MONGODB_URI") or os.getenv("MONGO_URI") or "").strip()
    db_name = (os.getenv("MONGODB_DB_NAME") or "zarvixdigital").strip()

    if not uri:
        _MONGO_STATUS = "no-uri"
        print("[MONGO] MONGODB_URI not set; using local JSON fallback.")
        return None

    try:
        client = MongoClient(
            uri,
            tlsCAFile=certifi.where(),
            serverSelectionTimeoutMS=5000,
            connectTimeoutMS=5000,
        )
        client.admin.command("ping")
        db = client[db_name]
        _MONGO_CLIENT = client
        _MONGO_DB = db
        _MONGO_STATUS = "connected"
        print(f"[MONGO] Connected to database '{db_name}'.")
        return db
    except PyMongoError as exc:
        _MONGO_DB = None
        _MONGO_STATUS = "error"
        print(f"[MONGO ERROR] {exc}; using local JSON fallback.")
        return None


def get_mongo_db():
    if _MONGO_DB is None and _MONGO_STATUS != "no-uri":
        return init_mongodb()
    return _MONGO_DB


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


def save_json_file(path: str, data):
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp_path = f"{path}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, path)


def load_json_file(path: str, default):
    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.isfile(path):
        save_json_file(path, default)
        return json.loads(json.dumps(default))
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if path == EMPLOYEES_FILE and isinstance(data, list) and len(data) == 0:
        seeded = json.loads(json.dumps(DEFAULT_EMPLOYEES))
        save_json_file(EMPLOYEES_FILE, seeded)
        return seeded
    return data


def load_collection(collection_name: str, file_path: str, default_items: list) -> list:
    db = get_mongo_db()
    if db is not None:
        try:
            col = db[collection_name]
            count = col.count_documents({})
            if count == 0 and default_items:
                seed_docs = [dict(item) for item in default_items]
                col.insert_many(seed_docs)
            docs = list(col.find({}))
            return [_strip_mongo_id(d) for d in docs]
        except PyMongoError as exc:
            print(f"[MONGO READ {collection_name}] {exc}")
    return load_json_file(file_path, default_items)


def replace_collection(collection_name: str, file_path: str, items: list):
    save_json_file(file_path, items)
    db = get_mongo_db()
    if db is not None:
        try:
            col = db[collection_name]
            col.delete_many({})
            if items:
                col.insert_many([dict(item) for item in items])
        except PyMongoError as exc:
            print(f"[MONGO WRITE {collection_name}] {exc}")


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
    db = get_mongo_db()
    if db is not None:
        try:
            col = db["auth_security"]
            doc = col.find_one({"_key": "admin_auth"})
            if not doc or not doc.get("passwordHash") or not doc.get("salt"):
                state = build_default_auth_state()
                col.replace_one({"_key": "admin_auth"}, state, upsert=True)
                return _strip_mongo_id(state)

            expected = hash_password(FIXED_ADMIN_PASSWORD, doc["salt"])
            if not hmac.compare_digest(expected, str(doc["passwordHash"])):
                doc["passwordHash"] = expected
                doc["updatedAt"] = utc_now_iso()
                col.replace_one({"_key": "admin_auth"}, doc, upsert=True)

            doc.setdefault("clients", {})
            return _strip_mongo_id(doc)
        except PyMongoError as exc:
            print(f"[MONGO AUTH READ] {exc}")

    os.makedirs(DATA_DIR, exist_ok=True)
    if not os.path.isfile(AUTH_SECURITY_FILE):
        state = build_default_auth_state()
        save_json_file(AUTH_SECURITY_FILE, state)
        return state
    try:
        with open(AUTH_SECURITY_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        data = {}

    if not isinstance(data, dict) or not data.get("passwordHash") or not data.get("salt"):
        state = build_default_auth_state()
        save_json_file(AUTH_SECURITY_FILE, state)
        return state

    expected = hash_password(FIXED_ADMIN_PASSWORD, data["salt"])
    if not hmac.compare_digest(expected, str(data["passwordHash"])):
        data["passwordHash"] = expected
        data["updatedAt"] = utc_now_iso()
        save_json_file(AUTH_SECURITY_FILE, data)

    data.setdefault("clients", {})
    return data


def save_auth_state(state):
    payload = dict(state)
    payload["_key"] = "admin_auth"
    save_json_file(AUTH_SECURITY_FILE, payload)
    db = get_mongo_db()
    if db is not None:
        try:
            db["auth_security"].replace_one({"_key": "admin_auth"}, payload, upsert=True)
        except PyMongoError as exc:
            print(f"[MONGO AUTH WRITE] {exc}")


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


def find_media_dir() -> str:
    for folder in MEDIA_CANDIDATES:
        if os.path.isdir(folder):
            return folder
    os.makedirs(MEDIA_CANDIDATES[0], exist_ok=True)
    return MEDIA_CANDIDATES[0]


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

    file_storage.stream.seek(0, os.SEEK_END)
    size_bytes = file_storage.stream.tell()
    file_storage.stream.seek(0)

    if size_bytes > MAX_ATTACHMENT_BYTES:
        return None, f"File exceeds the {MAX_ATTACHMENT_MB} MB limit."

    safe_orig = secure_filename(original_name) or "file"
    unique_name = f"{uuid.uuid4().hex[:10]}_{safe_orig}"
    rel_path = f"{subfolder}/{unique_name}"

    media_dir = find_media_dir()
    target_dir = os.path.join(media_dir, subfolder)
    os.makedirs(target_dir, exist_ok=True)

    file_storage.save(os.path.join(target_dir, unique_name))
    return {
        "fileName": unique_name,
        "originalName": original_name,
        "sizeBytes": size_bytes,
        "mimeType": file_storage.mimetype or "application/octet-stream",
        "url": media_url(rel_path),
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
                "createdAt": utc_now_iso(),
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
        "createdAt": utc_now_iso(),
    }

    inquiries = load_collection("inquiries", INQUIRIES_FILE, [])
    inquiries.insert(0, record)
    replace_collection("inquiries", INQUIRIES_FILE, inquiries)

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

    if request.path.startswith("/api/media/") or request.path.endswith(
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
            "mongodb": "connected" if db is not None else _MONGO_STATUS,
        }
    )


@app.get("/api/media/<path:filename>")
def serve_media(filename):
    safe_path = os.path.normpath(filename).replace("\\", "/")
    if safe_path.startswith("..") or os.path.isabs(safe_path):
        return jsonify({"ok": False, "error": "Invalid media path."}), 400

    media_dir = find_media_dir()
    full_path = os.path.join(media_dir, safe_path)
    if not os.path.isfile(full_path):
        return jsonify({"ok": False, "error": f"Media '{safe_path}' not found."}), 404

    return send_from_directory(media_dir, safe_path)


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
        return (
            jsonify(
                {
                    "ok": False,
                    "error": f"Maximum {INPUT_MAX_CHARS} characters allowed.",
                }
            ),
            400,
        )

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
    services = load_collection("services", SERVICES_FILE, DEFAULT_SERVICES_LIST)
    return jsonify({"ok": True, "services": services})


# ---------------------------------------------------------
# BANNER ENDPOINTS (/api/banners)
# ---------------------------------------------------------
@app.get("/api/banners")
def get_banners():
    banners = load_collection("banners", BANNERS_FILE, DEFAULT_BANNERS)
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
    highlights_raw = body.get("highlights")

    banners = load_collection("banners", BANNERS_FILE, DEFAULT_BANNERS)
    record = {
        "id": (body.get("id") or f"banner-{uuid.uuid4().hex[:8]}").strip(),
        "active": _parse_bool(body.get("active"), True),
        "badge": (body.get("badge") or "ANNOUNCEMENT").strip(),
        "title": title,
        "subtitle": (body.get("subtitle") or "").strip(),
        "detail": str(detail_val).strip(),
        "highlights": _parse_highlights(highlights_raw),
        "ctaLabel": (body.get("ctaLabel") or "Contact Us").strip(),
        "ctaLink": (body.get("ctaLink") or "/contact").strip(),
        "image": image_name,
        "imageUrl": image_url,
        "placements": _parse_placements(body.get("placements")),
        "version": str(uuid.uuid4().hex[:6]),
        "updatedAt": utc_now_iso(),
    }
    banners.insert(0, record)
    replace_collection("banners", BANNERS_FILE, banners)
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

    banners = load_collection("banners", BANNERS_FILE, DEFAULT_BANNERS)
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
                saved, img_err = save_uploaded_file(
                    uploaded_img, "banners", ALLOWED_IMAGE_EXTENSIONS
                )
                if img_err:
                    return jsonify({"ok": False, "error": img_err}), 400
                item["image"] = f"banners/{saved['fileName']}"
                item["imageUrl"] = saved["url"]
            elif "imageUrl" in body:
                item["imageUrl"] = str(body["imageUrl"] or "").strip()

            item["id"] = banner_id
            item["version"] = str(uuid.uuid4().hex[:6])
            item["updatedAt"] = utc_now_iso()
            replace_collection("banners", BANNERS_FILE, banners)
            _CACHE.clear()
            return jsonify({"ok": True, "banner": item})

    return jsonify({"ok": False, "error": "Banner not found."}), 404


@app.delete("/api/banners/<banner_id>")
def delete_banner(banner_id):
    guard = require_admin_auth()
    if guard:
        return guard

    banners = load_collection("banners", BANNERS_FILE, DEFAULT_BANNERS)
    remaining = [b for b in banners if b.get("id") != banner_id]
    if len(remaining) == len(banners):
        return jsonify({"ok": False, "error": "Banner not found."}), 404
    replace_collection("banners", BANNERS_FILE, remaining)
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

    inquiries = load_collection("inquiries", INQUIRIES_FILE, [])
    return jsonify({"ok": True, "inquiries": inquiries})


@app.route("/api/inquiries/<inq_id>", methods=["PUT", "PATCH"])
def update_inquiry_status(inq_id):
    guard = require_admin_auth()
    if guard:
        return guard

    body = request.get_json(silent=True) or {}
    inquiries = load_collection("inquiries", INQUIRIES_FILE, [])
    for item in inquiries:
        if item.get("id") == inq_id:
            if "status" in body:
                item["status"] = str(body["status"] or "new").strip()
            item["updatedAt"] = utc_now_iso()
            replace_collection("inquiries", INQUIRIES_FILE, inquiries)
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

    employees = load_collection("employees", EMPLOYEES_FILE, DEFAULT_EMPLOYEES)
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

    employees = load_collection("employees", EMPLOYEES_FILE, DEFAULT_EMPLOYEES)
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

    employees.append(record)
    replace_collection("employees", EMPLOYEES_FILE, employees)
    return jsonify({"ok": True, "employee": record}), 201


@app.route("/api/employees/<emp_id>", methods=["PUT", "PATCH"])
def update_employee(emp_id):
    guard = require_admin_auth()
    if guard:
        return guard

    body = request.get_json(silent=True) or {}
    employees = load_collection("employees", EMPLOYEES_FILE, DEFAULT_EMPLOYEES)
    for emp in employees:
        if emp.get("id") == emp_id or emp.get("employeeCode") == emp_id:
            emp.update({k: v for k, v in body.items() if k != "id"})
            emp["updatedAt"] = utc_now_iso()
            replace_collection("employees", EMPLOYEES_FILE, employees)
            return jsonify({"ok": True, "employee": emp})
    return jsonify({"ok": False, "error": "Employee not found."}), 404


@app.delete("/api/employees/<emp_id>")
def delete_employee(emp_id):
    guard = require_admin_auth()
    if guard:
        return guard

    employees = load_collection("employees", EMPLOYEES_FILE, DEFAULT_EMPLOYEES)
    remaining = [
        e for e in employees if e.get("id") != emp_id and e.get("employeeCode") != emp_id
    ]
    if len(remaining) == len(employees):
        return jsonify({"ok": False, "error": "Employee not found."}), 404
    replace_collection("employees", EMPLOYEES_FILE, remaining)
    return jsonify({"ok": True, "deleted": emp_id})


# ---------------------------------------------------------
# SITE DATA ENDPOINT (/api/site-data)
# ---------------------------------------------------------
@app.get("/api/site-data")
def get_site_data():
    cached = cache_get("site_data_v2")
    if cached:
        return jsonify({"ok": True, "cached": True, "data": cached})

    banners = load_collection("banners", BANNERS_FILE, DEFAULT_BANNERS)
    active_banners = [b for b in banners if b.get("active", True) is not False]

    payload = {
        "brand": "Zarvix Digital",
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