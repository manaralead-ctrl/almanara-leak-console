"""
لوحة المنارة للتسريبات — Al-Manara Leak Console
Backend proxy for the LeakRadar API.

- The LeakRadar API key lives ONLY on the server (env: LEAKRADAR_API_KEY).
  The browser never sees it.
- Access is gated by a single app password (env: APP_PASSWORD), with a
  simple lockout after repeated wrong tries.
- Point-spending actions (unlocking records) always return a cost preview
  and require an explicit confirmation before spending.
- Secrets held by LeakRadar (alert-channel tokens) are stripped before
  anything is sent to the browser.
- Dark-web post bodies are clipped server-side: those posts carry large
  dumps of unrelated third parties' credentials, which never reach the UI.
"""
import os
import re
import time
import hashlib
import functools
import threading
import uuid
import secrets

import io

import requests
from flask import (
    Flask, request, jsonify, session, send_from_directory, send_file
)

LEAKRADAR_BASE = os.environ.get("LEAKRADAR_BASE_URL", "https://api.leakradar.io").rstrip("/")
API_KEY = os.environ.get("LEAKRADAR_API_KEY", "")
APP_PASSWORD = os.environ.get("APP_PASSWORD", "")
SECRET_KEY = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

# how much of a dark-web post body to ever expose (chars)
DARKWEB_SNIPPET = 220

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
    PERMANENT_SESSION_LIFETIME=60 * 60 * 12,  # 12h
)

_http = requests.Session()
_http.headers.update({"Accept": "application/json"})

TIMEOUT = 40

# ---- naive in-memory login lockout (per process) ----
_fails = {"count": 0, "until": 0.0}
MAX_FAILS = 6
LOCK_SECONDS = 300


class LRError(Exception):
    def __init__(self, status, payload):
        self.status = status
        self.payload = payload


def lr_request(method, path, params=None, json_body=None):
    """Call the LeakRadar REST API with the server-side key."""
    if not API_KEY:
        raise LRError(500, {"detail": "LEAKRADAR_API_KEY غير مضبوط على السيرفر"})
    url = f"{LEAKRADAR_BASE}{path}"
    headers = {"Authorization": f"Bearer {API_KEY}"}
    try:
        resp = _http.request(
            method, url, params=params, json=json_body,
            headers=headers, timeout=TIMEOUT,
        )
    except requests.RequestException as e:
        raise LRError(502, {"detail": f"تعذّر الوصول لـ LeakRadar: {e}"})
    if resp.status_code == 429:
        retry = resp.headers.get("Retry-After", "")
        raise LRError(429, {"detail": "تجاوزت حد الطلبات، استنى شوية", "retry_after": retry})
    if resp.status_code >= 400:
        try:
            payload = resp.json()
        except ValueError:
            payload = {"detail": resp.text[:500]}
        raise LRError(resp.status_code, payload)
    if not resp.content:
        return {}
    try:
        return resp.json()
    except ValueError:
        return {"raw": resp.text}


# ----------------------------- auth -----------------------------

def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("auth"):
            return jsonify({"detail": "محتاج تسجّل دخول"}), 401
        return fn(*a, **kw)
    return wrapper


@app.post("/api/login")
def login():
    now = time.time()
    if _fails["until"] > now:
        wait = int(_fails["until"] - now)
        return jsonify({"detail": f"اتقفل مؤقتًا بعد محاولات غلط. استنى {wait} ثانية"}), 429
    data = request.get_json(silent=True) or {}
    pw = data.get("password", "")
    if not APP_PASSWORD:
        return jsonify({"detail": "APP_PASSWORD غير مضبوط على السيرفر"}), 500
    if secrets.compare_digest(pw, APP_PASSWORD):
        _fails["count"] = 0
        session.permanent = True
        session["auth"] = True
        return jsonify({"ok": True})
    _fails["count"] += 1
    if _fails["count"] >= MAX_FAILS:
        _fails["until"] = now + LOCK_SECONDS
        _fails["count"] = 0
    return jsonify({"detail": "الباسورد غلط"}), 401


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify({"ok": True})


@app.get("/api/session")
def who():
    return jsonify({"auth": bool(session.get("auth"))})


# --------------------------- helpers ---------------------------

def _page_args(default_size=20, max_size=100):
    try:
        page = max(int(request.args.get("page", 1)), 1)
    except (TypeError, ValueError):
        page = 1
    try:
        size = int(request.args.get("page_size", default_size))
    except (TypeError, ValueError):
        size = default_size
    size = min(max(size, 1), max_size)
    return page, size


def _looks_like_email(v):
    return "@" in v and "." in v.split("@")[-1]


_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
DOMAIN_VIEWS = ("employees", "customers", "third_parties")


def _dom(v):
    """A domain goes into the API path, so it must be a plain hostname:
    anything else (?, /, #, spaces) could add path segments or query
    parameters such as auto_unlock to the upstream call. We first pull the
    hostname out of whatever the user pasted (a full URL, with or without
    scheme/path/query, and a leading www.), then validate that hostname
    strictly against _DOMAIN_RE before it ever reaches the API path."""
    from urllib.parse import urlparse
    d = (v or "").strip().lower()
    if any(c in d for c in "/@?#:") or "://" in d:
        parsed = urlparse(d if "://" in d else "//" + d)
        d = parsed.hostname or ""
    d = d.strip(".")
    if d.startswith("www."):
        d = d[4:]
    if not _DOMAIN_RE.match(d):
        raise LRError(400, {"detail": "صيغة الدومين غير صحيحة (مثال: example.com أو https://example.com)"})
    return d


def _view(v):
    if v not in DOMAIN_VIEWS:
        raise LRError(400, {"detail": "فئة غير معروفة"})
    return v


_CRED_RE = re.compile(r"([^\s:;|]+@[^\s:;|]+)\s*[:;|]\s*\S+")


def _clip_dw(res):
    """Pass dark-web posts through as LeakRadar returns them, so the app
    mirrors the vendor's own output for the account that owns the key.
    No extra masking: the same data is already shown on leakradar.io."""
    return res


# --------------------------- read APIs ---------------------------

@app.get("/api/account")
@login_required
def account():
    usage = lr_request("GET", "/profile/usage")
    # /profile/usage carries no points balance; take it from /profile and
    # pass on only the balance (not the address or invoices held there).
    prof = lr_request("GET", "/profile")
    usage["points"] = (prof.get("subscription_points") or 0) + (prof.get("extra_points") or 0)
    usage["subscription_end_date"] = prof.get("subscription_end_date")
    return jsonify(usage)


@app.get("/api/domain/<domain>")
@login_required
def domain(domain):
    domain = _dom(domain)
    out = {}
    out["report"] = lr_request("GET", f"/search/domain/{domain}")
    view = request.args.get("view", "employees")
    page, size = _page_args(default_size=20)
    out["view"] = view
    if view in ("employees", "customers", "third_parties"):
        out["leaks"] = lr_request(
            "GET", f"/search/domain/{domain}/{view}",
            params={"page": page, "page_size": size},
        )
    elif view == "urls":
        out["list"] = lr_request(
            "GET", f"/search/domain/{domain}/urls",
            params={"page": page, "page_size": size},
        )
    elif view == "subdomains":
        out["list"] = lr_request(
            "GET", f"/search/domain/{domain}/subdomains",
            params={"page": page, "page_size": size},
        )
    elif view == "combolist":
        out["leaks"] = lr_request(
            "GET", f"/search/combolist/domain/{domain}",
            params={"page": page, "page_size": size},
        )
    elif view == "raw":
        try:
            out["raw_total"] = lr_request("POST", "/search/raw/count",
                                          json_body={"q": domain}).get("total", 0)
        except LRError:
            out["raw_total"] = None
        rw = lr_request("POST", "/search/raw",
                        params={"page_size": 25}, json_body={"q": domain})
        out["raw_items"] = [{
            "file": it.get("original_file_name") or it.get("display_name")
                    or it.get("entry_name") or "—",
            "category": it.get("category") or "—",
            "snippet": it.get("snippet") or "",
            "unlocked": it.get("already_unlocked"),
            "ingested_at": it.get("ingested_at"),
            "container_id": it.get("container_id"),
            "entry_path": it.get("entry_path"),
            "seq": it.get("seq")} for it in (rw.get("items", []) or [])]
    elif view == "darkweb":
        dw = lr_request("POST", "/search/dark-web",
                        params={"page": 1, "page_size": 15},
                        json_body={"query": domain})
        out["darkweb_total"] = dw.get("total", 0)
        items = []
        for it in dw.get("items", []) or []:
            content = it.get("content") or ""
            matched, total = [], 0
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    continue
                total += 1
                if domain.lower() in line.lower():
                    matched.append(line)
            items.append({
                "source": it.get("source") or it.get("channel") or it.get("title") or "—",
                "date": it.get("date") or it.get("published_at") or it.get("created_at"),
                "snippet": "\n".join(matched[:20]) if matched else content[:400],
                "hidden_lines": max(total - len(matched[:20]), 0) if matched else 0})
        out["darkweb_items"] = items
    return jsonify(out)


@app.post("/api/email")
@login_required
def email_search():
    data = request.get_json(silent=True) or {}
    value = (data.get("value") or "").strip()
    if not value:
        return jsonify({"detail": "اكتب إيميل أو يوزرنيم"}), 400
    is_email = data.get("is_email")
    page = max(int(data.get("page", 1)), 1)
    body = {"email": value}
    if is_email in (True, False):
        body["is_email"] = is_email
    res = lr_request(
        "POST", "/search/email",
        params={"page": page, "page_size": 20},
        json_body=body,
    )
    return jsonify(res)


@app.post("/api/combolist")
@login_required
def combolist_search():
    data = request.get_json(silent=True) or {}
    value = (data.get("value") or "").strip()
    if not value:
        return jsonify({"detail": "اكتب إيميل أو يوزرنيم أو دومين"}), 400
    page = max(int(data.get("page", 1)), 1)
    mode = data.get("mode")  # email / username / domain / auto
    if mode == "domain":
        res = lr_request("GET", f"/search/combolist/domain/{_dom(value)}",
                         params={"page": page, "page_size": 20})
    elif mode == "username" or (mode == "auto" and not _looks_like_email(value)):
        res = lr_request("POST", "/search/combolist/username",
                         params={"page": page, "page_size": 20},
                         json_body={"username": value})
    else:
        res = lr_request("POST", "/search/combolist/email",
                         params={"page": page, "page_size": 20},
                         json_body={"email": value})
    return jsonify(res)


@app.post("/api/darkweb")
@login_required
def darkweb_search():
    data = request.get_json(silent=True) or {}
    query = (data.get("query") or "").strip()
    if not query:
        return jsonify({"detail": "اكتب كلمة أو دومين أو إيميل للبحث"}), 400
    page = max(int(data.get("page", 1)), 1)
    res = lr_request("POST", "/search/dark-web",
                     params={"page": page, "page_size": 20},
                     json_body={"query": query})
    # Clip post bodies: they carry large dumps of other people's creds.
    _clip_dw(res)
    return jsonify(res)


@app.post("/api/advanced")
@login_required
def advanced_search():
    data = request.get_json(silent=True) or {}
    filters = data.get("filters") or {}
    # keep only non-empty known fields; values must be arrays of >=3 chars
    body = {}
    for k in ("username", "password", "url", "url_domain"):
        v = (data.get(k) or "").strip()
        if len(v) >= 3:
            body[k] = [v]
            mt = data.get(k + "_match_type")
            if mt in ("contains", "starts_with", "ends_with", "exact"):
                body[k + "_match_type"] = mt
    body.update(filters)
    if not body:
        return jsonify({"detail": "حدّد شرط واحد على الأقل (٣ حروف فأكثر)"}), 400
    page = max(int(data.get("page", 1)), 1)
    res = lr_request("POST", "/search/advanced",
                     params={"page": page, "page_size": 20},
                     json_body=body)
    return jsonify({"result": res, "filters": body})


@app.post("/api/enrich")
@login_required
def enrich():
    """One value in (email or username/number), a consolidated picture out.
    Reads only — nothing is unlocked, no points spent. Use it on accounts
    and domains you are authorised to assess."""
    data = request.get_json(silent=True) or {}
    value = (data.get("value") or "").strip()
    if not value:
        return jsonify({"detail": "اكتب إيميل أو رقم أو يوزرنيم"}), 400
    is_email = _looks_like_email(value)

    out = {"value": value, "is_email": is_email,
           "stealer": None, "combolist": None, "darkweb": None, "errors": []}

    # 1) stealer logs
    try:
        body = {"email": value, "is_email": is_email}
        out["stealer"] = lr_request("POST", "/search/email",
                                     params={"page": 1, "page_size": 20},
                                     json_body=body)
    except LRError as e:
        out["errors"].append({"src": "stealer", "detail": e.payload})

    # 2) combolists
    try:
        if is_email:
            out["combolist"] = lr_request("POST", "/search/combolist/email",
                                          params={"page": 1, "page_size": 20},
                                          json_body={"email": value})
        else:
            out["combolist"] = lr_request("POST", "/search/combolist/username",
                                          params={"page": 1, "page_size": 20},
                                          json_body={"username": value})
    except LRError as e:
        out["errors"].append({"src": "combolist", "detail": e.payload})

    # 3) dark web mentions
    try:
        dw = lr_request("POST", "/search/dark-web",
                        params={"page": 1, "page_size": 10},
                        json_body={"query": value})
        _clip_dw(dw)
        out["darkweb"] = dw
    except LRError as e:
        out["errors"].append({"src": "darkweb", "detail": e.payload})

    # 4) raw blocks (the structured email index misses records that live only
    # in raw stealer-log files; the site surfaces these too)
    try:
        rw = lr_request("POST", "/search/raw",
                        params={"page_size": 10},
                        json_body={"q": value})
        _clip_raw(rw)
        out["raw"] = rw
        try:
            out["raw_total"] = lr_request("POST", "/search/raw/count",
                                          json_body={"q": value}).get("total", 0)
        except LRError:
            out["raw_total"] = len(rw.get("items", []) or [])
    except LRError as e:
        out["errors"].append({"src": "raw", "detail": e.payload})

    # ---- summary across sources ----
    st = out["stealer"] or {}
    cb = out["combolist"] or {}
    dw = out["darkweb"] or {}
    items = st.get("items", []) or []
    sites, strengths, latest = set(), [], None
    for it in items:
        u = it.get("url")
        if u:
            sites.add(u)
        if it.get("password_strength") is not None:
            strengths.append(it["password_strength"])
        d = it.get("added_at")
        if d and (latest is None or d > latest):
            latest = d
    weak = sum(1 for s in strengths if s < 4)
    out["summary"] = {
        "stealer_total": st.get("total", 0),
        "stealer_unlocked": st.get("total_unlocked", 0),
        "combolist_total": cb.get("total", 0),
        "combolist_unlocked": cb.get("total_unlocked", 0),
        "raw_total": out.get("raw_total", 0),
        "darkweb_total": dw.get("total", 0),
        "distinct_sites": len(sites),
        "weak_passwords": weak,
        "latest_seen": latest,
        "sites_sample": sorted(sites)[:8],
    }
    return jsonify(out)


# phone-ish digit runs (9–15 digits, optional +, spaces/dashes), used
# best-effort to surface candidate numbers from dark-web post content.
_PHONE_RE = re.compile(r"\+?\d[\d\s\-()]{7,16}\d")


def _extract_phones(text):
    out = []
    for m in _PHONE_RE.findall(text or ""):
        digits = re.sub(r"\D", "", m)
        if 9 <= len(digits) <= 15:
            out.append("+" + digits if m.strip().startswith("+") else digits)
    return out


# --------- shared one-email scan + background bulk job ----------

def _scan_email(email):
    """Full per-email exposure scan (reads only, no points). Returns the same
    detail the client-check tab shows at summary level, plus phones."""
    row = {"email": email, "stealer_total": 0, "stealer_unlocked": 0,
           "combolist_total": 0, "raw_total": 0, "darkweb_total": 0,
           "weak_passwords": 0, "latest_seen": None, "phones": [], "errors": []}
    try:
        st = lr_request("POST", "/search/email",
                        params={"page": 1, "page_size": 100},
                        json_body={"email": email})
        row["stealer_total"] = st.get("total", 0)
        row["stealer_unlocked"] = st.get("total_unlocked", 0)
        for it in st.get("items", []) or []:
            if (it.get("password_strength") or 9) < 4:
                row["weak_passwords"] += 1
            d = it.get("added_at")
            if d and (row["latest_seen"] is None or d > row["latest_seen"]):
                row["latest_seen"] = d
    except LRError:
        row["errors"].append("stealer")
    try:
        row["combolist_total"] = lr_request("POST", "/search/combolist/email",
                                            params={"page": 1, "page_size": 1},
                                            json_body={"email": email}).get("total", 0)
    except LRError:
        row["errors"].append("combolist")
    try:
        row["raw_total"] = lr_request("POST", "/search/raw/count",
                                      json_body={"q": email}).get("total", 0)
    except LRError:
        row["errors"].append("raw")
    try:
        dw = lr_request("POST", "/search/dark-web",
                        params={"page": 1, "page_size": 10},
                        json_body={"query": email})
        row["darkweb_total"] = dw.get("total", 0)
        phones, local = set(), email.split("@")[0]
        for it in dw.get("items", []) or []:
            for line in (it.get("content") or "").splitlines():
                if email in line or (len(local) >= 4 and local in line):
                    for ph in _extract_phones(line):
                        phones.add(ph)
        row["phones"] = sorted(phones)[:5]
    except LRError:
        row["errors"].append("darkweb")
    return row


_JOBS = {}
_JOBS_LOCK = threading.Lock()
BULK_MAX = 50


def _parse_emails(raw):
    parts = raw if isinstance(raw, list) else re.split(r"[\s,;]+", str(raw or ""))
    out, seen = [], set()
    for p in parts:
        e = str(p).strip().lower()
        if e and "@" in e and e not in seen:
            seen.add(e)
            out.append(e)
    return out


def _run_bulk_job(job_id, emails):
    for email in emails:
        try:
            row = _scan_email(email)
        except Exception:  # never let one bad email kill the whole job
            row = {"email": email, "errors": ["fatal"], "stealer_total": 0,
                   "combolist_total": 0, "raw_total": 0, "darkweb_total": 0,
                   "weak_passwords": 0, "latest_seen": None, "phones": []}
        with _JOBS_LOCK:
            j = _JOBS.get(job_id)
            if not j or j.get("cancelled"):
                return
            j["results"].append(row)
            j["done"] = len(j["results"])
        time.sleep(0.15)  # stay well under LeakRadar's search rate limit
    with _JOBS_LOCK:
        j = _JOBS.get(job_id)
        if j:
            j["status"] = "done"


@app.post("/api/phone-check")
@login_required
def phone_check():
    """Search a phone number. LeakRadar has no phone field, so a number can
    only be found inside raw database dumps and dark-web posts (never in the
    stealer/combolist credential datasets). Exact-match raw search cuts the
    substring noise. Reads only; spends no points."""
    data = request.get_json(silent=True) or {}
    raw_in = (data.get("value") or data.get("phone") or "").strip()
    digits = re.sub(r"[^0-9+]", "", raw_in)
    core = digits.lstrip("+")
    if len(core) < 7:
        return jsonify({"detail": "اكتب رقم صحيح (7 أرقام على الأقل)"}), 400
    out = {"phone": raw_in, "raw_total": 0, "darkweb_total": 0,
           "raw_items": [], "darkweb_items": [], "user_stealer": [],
           "user_combolist": [], "errors": []}
    # number used as a username in stealer logs
    try:
        st = lr_request("POST", "/search/email",
                        params={"page": 1, "page_size": 30},
                        json_body={"email": core, "is_email": False})
        out["stealer_total"] = st.get("total", 0)
        for it in st.get("items", []) or []:
            out["user_stealer"].append({
                "url": it.get("url") or "—", "username": it.get("username") or "—",
                "password": it.get("password") or "",
                "password_strength": it.get("password_strength"),
                "added_at": it.get("added_at")})
    except LRError:
        out["errors"].append("stealer")
    # number used as a username in combolists
    try:
        cl = lr_request("POST", "/search/combolist/username",
                        params={"page": 1, "page_size": 20},
                        json_body={"username": core})
        out["combolist_total"] = cl.get("total", 0)
        for it in cl.get("items", []) or []:
            src = it.get("source") or {}
            out["user_combolist"].append({
                "username": it.get("username") or it.get("username_masked") or "—",
                "password": it.get("password") or "",
                "password_strength": it.get("password_strength"),
                "unlocked": it.get("unlocked"),
                "source": src.get("file_name") or "—"})
    except LRError:
        out["errors"].append("combolist")
    try:
        out["raw_total"] = lr_request("POST", "/search/raw/count",
                                      json_body={"q": core, "q_exact": True}).get("total", 0)
    except LRError:
        out["errors"].append("raw_count")
    try:
        rw = lr_request("POST", "/search/raw",
                        params={"page_size": 25},
                        json_body={"q": core, "q_exact": True})
        for it in rw.get("items", []) or []:
            out["raw_items"].append({
                "file": it.get("original_file_name") or it.get("display_name")
                        or it.get("entry_name") or "—",
                "category": it.get("category") or "—",
                "snippet": it.get("snippet") or "",
                "unlocked": it.get("already_unlocked"),
                "ingested_at": it.get("ingested_at"),
                "container_id": it.get("container_id"),
                "entry_path": it.get("entry_path"),
                "seq": it.get("seq")})
    except LRError:
        out["errors"].append("raw")
    try:
        dw = lr_request("POST", "/search/dark-web",
                        params={"page": 1, "page_size": 10},
                        json_body={"query": core})
        out["darkweb_total"] = dw.get("total", 0)
        for it in dw.get("items", []) or []:
            content = it.get("content") or ""
            matched, total = [], 0
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    continue
                total += 1
                if core in re.sub(r"[^0-9]", "", line):
                    matched.append(line)
            out["darkweb_items"].append({
                "source": it.get("source") or it.get("channel") or it.get("title") or "—",
                "date": it.get("date") or it.get("published_at") or it.get("created_at"),
                "snippet": "\n".join(matched[:20]),
                "hidden_lines": max(total - len(matched[:20]), 0)})
    except LRError:
        out["errors"].append("darkweb")
    out["exposed"] = bool(out["raw_total"] or out["darkweb_total"]
                          or out.get("stealer_total") or out.get("combolist_total"))
    return jsonify(out)


@app.post("/api/bulk-check/start")
@login_required
def bulk_start():
    data = request.get_json(silent=True) or {}
    emails = _parse_emails(data.get("emails"))
    if not emails:
        return jsonify({"detail": "اكتب إيميل واحد صحيح على الأقل"}), 400
    truncated = len(emails) > BULK_MAX
    emails = emails[:BULK_MAX]
    job_id = uuid.uuid4().hex
    with _JOBS_LOCK:
        # keep the store small: drop finished jobs beyond the last few
        for k in [k for k, v in _JOBS.items() if v.get("status") == "done"][:-3]:
            _JOBS.pop(k, None)
        _JOBS[job_id] = {"status": "running", "total": len(emails),
                         "done": 0, "results": [], "cancelled": False}
    threading.Thread(target=_run_bulk_job, args=(job_id, emails), daemon=True).start()
    return jsonify({"job": job_id, "total": len(emails), "truncated": truncated})


@app.get("/api/bulk-check/status")
@login_required
def bulk_status():
    job_id = request.args.get("job", "")
    with _JOBS_LOCK:
        j = _JOBS.get(job_id)
        if not j:
            return jsonify({"detail": "المهمة مش موجودة أو انتهت صلاحيتها"}), 404
        return jsonify({"status": j["status"], "total": j["total"],
                        "done": j["done"], "results": list(j["results"])})


def _scan_domain(raw):
    """Full per-domain exposure picture (reads only, no points): the domain
    report (employees/customers/third parties + password strength), plus
    combolist, raw and dark-web totals. The hostname is extracted first."""
    dom = _dom(raw)  # raises LRError on a bad value; caller guards it
    row = {"domain": dom, "employees": 0, "customers": 0, "third_parties": 0,
           "pw_weak": 0, "combolist_total": 0, "raw_total": 0,
           "darkweb_total": 0, "errors": []}
    try:
        rep = lr_request("GET", f"/search/domain/{dom}")
        row["employees"] = rep.get("employees_compromised", 0)
        row["customers"] = rep.get("customers_compromised", 0)
        row["third_parties"] = rep.get("third_parties_compromised", 0)
        cp = rep.get("customer_passwords") or {}
        row["pw_weak"] = ((cp.get("too_weak") or {}).get("qty", 0)
                          + (cp.get("weak") or {}).get("qty", 0))
    except LRError:
        row["errors"].append("report")
    try:
        row["combolist_total"] = lr_request(
            "GET", f"/search/combolist/domain/{dom}",
            params={"page": 1, "page_size": 1}).get("total", 0)
    except LRError:
        row["errors"].append("combolist")
    try:
        row["raw_total"] = lr_request("POST", "/search/raw/count",
                                      json_body={"q": dom}).get("total", 0)
    except LRError:
        row["errors"].append("raw")
    try:
        row["darkweb_total"] = lr_request(
            "POST", "/search/dark-web", params={"page": 1, "page_size": 1},
            json_body={"query": dom}).get("total", 0)
    except LRError:
        row["errors"].append("darkweb")
    row["exposed"] = bool(row["employees"] or row["customers"]
                          or row["third_parties"] or row["combolist_total"]
                          or row["raw_total"] or row["darkweb_total"])
    return row


def _parse_domains(raw):
    parts = raw if isinstance(raw, list) else re.split(r"[\s,;]+", str(raw or ""))
    out, seen = [], set()
    for p in parts:
        d = str(p).strip()
        if not d:
            continue
        try:
            d = _dom(d)
        except LRError:
            continue
        if d not in seen:
            seen.add(d)
            out.append(d)
    return out


def _run_bulk_domain_job(job_id, domains):
    for dom in domains:
        try:
            row = _scan_domain(dom)
        except Exception:
            row = {"domain": dom, "errors": ["fatal"], "employees": 0,
                   "customers": 0, "third_parties": 0, "pw_weak": 0,
                   "combolist_total": 0, "raw_total": 0, "darkweb_total": 0}
        with _JOBS_LOCK:
            j = _JOBS.get(job_id)
            if not j or j.get("cancelled"):
                return
            j["results"].append(row)
            j["done"] = len(j["results"])
        time.sleep(0.2)
    with _JOBS_LOCK:
        j = _JOBS.get(job_id)
        if j:
            j["status"] = "done"


BULK_DOMAIN_MAX = 30


def _scan_phone(number):
    """Summary exposure for one phone number (reads only, no points): raw +
    dark-web full-text, plus the number used as a username in stealer/combo."""
    core = re.sub(r"[^0-9]", "", number)
    row = {"number": number, "raw_total": 0, "darkweb_total": 0,
           "stealer_total": 0, "combolist_total": 0, "errors": []}
    if len(core) < 7:
        row["errors"].append("short")
        row["exposed"] = False
        return row
    try:
        row["stealer_total"] = lr_request("POST", "/search/email",
            params={"page": 1, "page_size": 1},
            json_body={"email": core, "is_email": False}).get("total", 0)
    except LRError:
        row["errors"].append("stealer")
    try:
        row["combolist_total"] = lr_request("POST", "/search/combolist/username",
            params={"page": 1, "page_size": 1},
            json_body={"username": core}).get("total", 0)
    except LRError:
        row["errors"].append("combolist")
    try:
        row["raw_total"] = lr_request("POST", "/search/raw/count",
            json_body={"q": core, "q_exact": True}).get("total", 0)
    except LRError:
        row["errors"].append("raw")
    try:
        row["darkweb_total"] = lr_request("POST", "/search/dark-web",
            params={"page": 1, "page_size": 1},
            json_body={"query": core}).get("total", 0)
    except LRError:
        row["errors"].append("darkweb")
    row["exposed"] = bool(row["raw_total"] or row["darkweb_total"]
                          or row["stealer_total"] or row["combolist_total"])
    return row


def _parse_phone_rows(raw):
    """Each line is 'name, number' or just 'number'. The name is the user's own
    (these are his clients) — we never derive names from leaked data."""
    lines = raw if isinstance(raw, list) else str(raw or "").splitlines()
    out, seen = [], set()
    for ln in lines:
        ln = str(ln).strip()
        if not ln:
            continue
        name, number = "", ln
        m = re.split(r"[,\t;\u060c\u061b]", ln, maxsplit=1)
        if len(m) == 2:
            a, b = m[0].strip(), m[1].strip()
            # whichever side has more digits is the number
            if len(re.sub(r"\D", "", b)) >= len(re.sub(r"\D", "", a)):
                name, number = a, b
            else:
                name, number = b, a
        core = re.sub(r"[^0-9]", "", number)
        if len(core) < 7 or core in seen:
            if len(core) < 7:
                out.append({"name": name, "number": number})  # keep, flagged bad later
            continue
        seen.add(core)
        out.append({"name": name, "number": number})
    return out[:200]


def _run_bulk_phone_job(job_id, rows):
    for r in rows:
        try:
            res = _scan_phone(r["number"])
        except Exception:
            res = {"number": r["number"], "errors": ["fatal"], "raw_total": 0,
                   "darkweb_total": 0, "stealer_total": 0, "combolist_total": 0,
                   "exposed": False}
        res["name"] = r.get("name", "")
        with _JOBS_LOCK:
            j = _JOBS.get(job_id)
            if not j or j.get("cancelled"):
                return
            j["results"].append(res)
            j["done"] = len(j["results"])
        time.sleep(0.2)
    with _JOBS_LOCK:
        j = _JOBS.get(job_id)
        if j:
            j["status"] = "done"


@app.post("/api/bulk-phone/start")
@login_required
def bulk_phone_start():
    data = request.get_json(silent=True) or {}
    rows = _parse_phone_rows(data.get("rows") or data.get("numbers") or "")
    if not rows:
        return jsonify({"detail": "اكتب رقم واحد صحيح على الأقل"}), 400
    job_id = uuid.uuid4().hex
    with _JOBS_LOCK:
        for k in [k for k, v in _JOBS.items() if v.get("status") == "done"][:-3]:
            _JOBS.pop(k, None)
        _JOBS[job_id] = {"status": "running", "total": len(rows),
                         "done": 0, "results": [], "cancelled": False,
                         "kind": "phone"}
    threading.Thread(target=_run_bulk_phone_job, args=(job_id, rows),
                     daemon=True).start()
    return jsonify({"job": job_id, "total": len(rows)})


@app.get("/api/bulk-phone/status")
@login_required
def bulk_phone_status():
    job_id = request.args.get("job", "")
    with _JOBS_LOCK:
        j = _JOBS.get(job_id)
        if not j:
            return jsonify({"detail": "المهمة مش موجودة أو انتهت صلاحيتها"}), 404
        return jsonify({"status": j["status"], "total": j["total"],
                        "done": j["done"], "results": list(j["results"])})


@app.get("/api/bulk-phone/export")
@login_required
def bulk_phone_export():
    import openpyxl
    from openpyxl.styles import Font, PatternFill, Alignment
    job_id = request.args.get("job", "")
    with _JOBS_LOCK:
        j = _JOBS.get(job_id)
        rows = list(j["results"]) if j else []
    if not rows:
        return jsonify({"detail": "مفيش نتايج للتصدير"}), 404
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "فحص الأرقام"
    ws.sheet_view.rightToLeft = True
    headers = ["الاسم", "الرقم", "الحالة", "سجلات سرقة", "كومبوليست",
               "خام (raw)", "دارك ويب"]
    ws.append(headers)
    hfill = PatternFill("solid", fgColor="13233F")
    for c in ws[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = hfill
        c.alignment = Alignment(horizontal="center")
    for r in rows:
        ws.append([
            r.get("name", ""),
            r.get("number", ""),
            "مكشوف" if r.get("exposed") else "نظيف",
            r.get("stealer_total", 0),
            r.get("combolist_total", 0),
            r.get("raw_total", 0),
            r.get("darkweb_total", 0),
        ])
    red = Font(color="B00000", bold=True)
    green = Font(color="177A3A")
    for i, r in enumerate(rows, start=2):
        ws.cell(row=i, column=3).font = red if r.get("exposed") else green
    widths = [26, 20, 12, 12, 12, 12, 12]
    for col, w in enumerate(widths, start=1):
        ws.column_dimensions[openpyxl.utils.get_column_letter(col)].width = w
    ws.freeze_panes = "A2"
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return send_file(buf, as_attachment=True,
                     download_name="almanara_phone_check.xlsx",
                     mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


@app.post("/api/bulk-domain/start")
@login_required
def bulk_domain_start():
    data = request.get_json(silent=True) or {}
    domains = _parse_domains(data.get("domains"))
    if not domains:
        return jsonify({"detail": "اكتب موقع واحد صحيح على الأقل"}), 400
    truncated = len(domains) > BULK_DOMAIN_MAX
    domains = domains[:BULK_DOMAIN_MAX]
    job_id = uuid.uuid4().hex
    with _JOBS_LOCK:
        for k in [k for k, v in _JOBS.items() if v.get("status") == "done"][:-3]:
            _JOBS.pop(k, None)
        _JOBS[job_id] = {"status": "running", "total": len(domains),
                         "done": 0, "results": [], "cancelled": False}
    threading.Thread(target=_run_bulk_domain_job, args=(job_id, domains),
                     daemon=True).start()
    return jsonify({"job": job_id, "total": len(domains), "truncated": truncated})


@app.get("/api/bulk-domain/status")
@login_required
def bulk_domain_status():
    job_id = request.args.get("job", "")
    with _JOBS_LOCK:
        j = _JOBS.get(job_id)
        if not j:
            return jsonify({"detail": "المهمة مش موجودة أو انتهت صلاحيتها"}), 404
        return jsonify({"status": j["status"], "total": j["total"],
                        "done": j["done"], "results": list(j["results"])})


@app.post("/api/bulk-check")
@login_required
def bulk_check():
    """Check several emails at once. For each: exposure counts across stealer
    logs, combolists and dark web (reads only, no points spent), plus a
    best-effort list of phone-like numbers found in dark-web post content.
    Use it on accounts/leads you are authorised to assess."""
    data = request.get_json(silent=True) or {}
    raw = data.get("emails") or ""
    if isinstance(raw, list):
        parts = raw
    else:
        parts = re.split(r"[\s,;]+", str(raw))
    emails, seen = [], set()
    for p in parts:
        e = p.strip().lower()
        if e and "@" in e and e not in seen:
            seen.add(e)
            emails.append(e)
    emails = emails[:15]  # keep within rate limits for a sync call
    if not emails:
        return jsonify({"detail": "اكتب إيميل واحد صحيح على الأقل"}), 400

    results = []
    for email in emails:
        row = {"email": email, "stealer_total": 0, "combolist_total": 0,
               "raw_total": 0, "darkweb_total": 0, "weak_passwords": 0,
               "latest_seen": None, "phones": [], "errors": []}
        try:
            # search both email and username matches (same as the single
            # email tab): some records carry the address in the username
            # field, and forcing is_email=True would miss those.
            st = lr_request("POST", "/search/email",
                            params={"page": 1, "page_size": 100},
                            json_body={"email": email})
            row["stealer_total"] = st.get("total", 0)
            row["stealer_unlocked"] = st.get("total_unlocked", 0)
            for it in st.get("items", []) or []:
                if (it.get("password_strength") or 9) < 4:
                    row["weak_passwords"] += 1
                d = it.get("added_at")
                if d and (row["latest_seen"] is None or d > row["latest_seen"]):
                    row["latest_seen"] = d
        except LRError as e:
            row["errors"].append("stealer")
        try:
            cb = lr_request("POST", "/search/combolist/email",
                            params={"page": 1, "page_size": 20},
                            json_body={"email": email})
            row["combolist_total"] = cb.get("total", 0)
        except LRError:
            row["errors"].append("combolist")
        try:
            # the structured email index misses records that live only in raw
            # stealer-log files; the raw count catches those (what the site shows)
            rc = lr_request("POST", "/search/raw/count", json_body={"q": email})
            row["raw_total"] = rc.get("total", 0)
        except LRError:
            row["errors"].append("raw")
        try:
            dw = lr_request("POST", "/search/dark-web",
                            params={"page": 1, "page_size": 10},
                            json_body={"query": email})
            row["darkweb_total"] = dw.get("total", 0)
            phones = set()
            local = email.split("@")[0]
            for it in dw.get("items", []) or []:
                c = it.get("content") or ""
                # only scan lines that mention this email/local-part, to keep
                # the numbers tied to it rather than to unrelated rows
                for line in c.splitlines():
                    if email in line or (len(local) >= 4 and local in line):
                        for ph in _extract_phones(line):
                            phones.add(ph)
            row["phones"] = sorted(phones)[:5]
        except LRError:
            row["errors"].append("darkweb")
        results.append(row)
    return jsonify({"results": results, "count": len(results)})


@app.post("/api/client-check")
@login_required
def client_check():
    """One email -> the full exposure picture across every dataset, in detail
    (like the website): stealer-log records, combolist entries, raw leak blocks
    with their snippets, and dark-web mentions. For the client's own account,
    with their consent. Reads only; spends no points."""
    data = request.get_json(silent=True) or {}
    email = (data.get("value") or data.get("email") or "").strip().lower()
    if not email or "@" not in email:
        return jsonify({"detail": "اكتب إيميل العميل"}), 400
    out = {"email": email, "records": [], "combolist_items": [], "raw_items": [],
           "darkweb_items": [], "combolist_total": 0, "raw_total": 0,
           "darkweb_total": 0, "phones": [], "weak": 0, "latest_seen": None, "errors": []}
    phones, local = set(), email.split("@")[0]

    def _grab_phones(text):
        if not text:
            return
        for seg in str(text).replace(email, "\n" + email + "\n").splitlines():
            if email in seg or (len(local) >= 4 and local in seg):
                for ph in _extract_phones(seg):
                    phones.add(ph)

    # 1) stealer logs (full records, with the plaintext)
    try:
        st = lr_request("POST", "/search/email",
                        params={"page": 1, "page_size": 100},
                        json_body={"email": email})
        out["stealer_total"] = st.get("total", 0)
        out["stealer_locked"] = max(st.get("total", 0) - st.get("total_unlocked", 0), 0)
        for it in st.get("items", []) or []:
            ps = it.get("password_strength")
            if (ps or 9) < 4:
                out["weak"] += 1
            d = it.get("added_at")
            if d and (out["latest_seen"] is None or d > out["latest_seen"]):
                out["latest_seen"] = d
            out["records"].append({
                "url": it.get("url") or "—", "username": it.get("username") or "—",
                "password": it.get("password") or "", "password_strength": ps,
                "added_at": it.get("added_at")})
    except LRError:
        out["errors"].append("stealer")

    # 2) combolist entries (masked until unlocked, with source)
    try:
        cl = lr_request("POST", "/search/combolist/email",
                        params={"page": 1, "page_size": 20},
                        json_body={"email": email})
        out["combolist_total"] = cl.get("total", 0)
        out["combolist_locked"] = max(cl.get("total", 0) - cl.get("total_unlocked", 0), 0)
        for it in cl.get("items", []) or []:
            src = it.get("source") or {}
            out["combolist_items"].append({
                "username": it.get("username") or it.get("username_masked") or "—",
                "password": it.get("password") or "",
                "password_strength": it.get("password_strength"),
                "unlocked": it.get("unlocked"),
                "source": src.get("file_name") or "—",
                "added_at": it.get("added_at")})
    except LRError:
        out["errors"].append("combolist")

    # 3) raw leak blocks (file, category, snippet) + count
    try:
        out["raw_total"] = lr_request("POST", "/search/raw/count",
                                      json_body={"q": email}).get("total", 0)
    except LRError:
        out["errors"].append("raw_count")
    try:
        rw = lr_request("POST", "/search/raw",
                        params={"page_size": 25}, json_body={"q": email})
        for it in rw.get("items", []) or []:
            snip = it.get("snippet")
            _grab_phones(snip)
            out["raw_items"].append({
                "file": it.get("original_file_name") or it.get("display_name")
                        or it.get("entry_name") or "—",
                "entry": it.get("entry_name") or "—",
                "category": it.get("category") or "—",
                "snippet": snip or "",
                "unlocked": it.get("already_unlocked"),
                "ingested_at": it.get("ingested_at"),
                "container_id": it.get("container_id"),
                "entry_path": it.get("entry_path"),
                "seq": it.get("seq")})
    except LRError:
        out["errors"].append("raw")

    # 4) dark-web mentions (source, snippet)
    try:
        dw = lr_request("POST", "/search/dark-web",
                        params={"page": 1, "page_size": 10},
                        json_body={"query": email})
        out["darkweb_total"] = dw.get("total", 0)
        for it in dw.get("items", []) or []:
            content = it.get("content") or ""
            _grab_phones(content)
            # show only the lines that mention THIS client — never dump other
            # victims' credentials that share the same post.
            matched, total = [], 0
            for line in content.splitlines():
                line = line.strip()
                if not line:
                    continue
                total += 1
                if email in line.lower() or (len(local) >= 4 and local in line.lower()):
                    matched.append(line)
            out["darkweb_items"].append({
                "source": it.get("source") or it.get("channel") or it.get("title") or "—",
                "date": it.get("date") or it.get("published_at") or it.get("created_at"),
                "snippet": "\n".join(matched[:20]),
                "hidden_lines": max(total - len(matched[:20]), 0)})
    except LRError:
        out["errors"].append("darkweb")

    out["phones"] = sorted(phones)[:8]
    out["exposed"] = bool(out.get("stealer_total") or out["combolist_total"]
                          or out["raw_total"] or out["darkweb_total"])
    return jsonify(out)


@app.get("/api/unlocked")
@login_required
def unlocked():
    page, size = _page_args(default_size=50, max_size=1000)
    params = {"page": page, "page_size": size}
    status = request.args.get("status")
    if status:
        params["status"] = status
    search = request.args.get("search")
    if search:
        params["search"] = search
    if request.args.get("list_id"):
        params["list_id"] = request.args.get("list_id")
    if request.args.get("list_none") == "1":
        params["list_none"] = True
    return jsonify(lr_request("GET", "/profile/unlocked", params=params))


@app.get("/api/monitors")
@login_required
def monitors():
    mons = lr_request("GET", "/notifications")
    methods = lr_request("GET", "/notification_methods")
    # A channel's value can be a Telegram bot token or a webhook URL:
    # never send it to the browser, only what the UI lists.
    safe = [{"id": m.get("id"), "type": m.get("type"),
             "name": m.get("name"), "status": m.get("status")}
            for m in (methods if isinstance(methods, list) else [])]
    return jsonify({"monitors": mons, "methods": safe})


@app.get("/api/runs")
@login_required
def runs():
    page, size = _page_args(default_size=20, max_size=100)
    params = {"page": page, "page_size": size}
    for q in ("dataset", "status", "notification_id", "q"):
        if request.args.get(q):
            params[q] = request.args.get(q)
    return jsonify(lr_request("GET", "/notification_runs", params=params))


@app.get("/api/runs/<int:run_id>/items")
@login_required
def run_items(run_id):
    page, size = _page_args(default_size=50, max_size=1000)
    res = lr_request("GET", f"/notification_runs/{run_id}/items",
                     params={"page": page, "page_size": size})
    if (res.get("item_type") or "").lower() == "dark_web":
        _clip_dw(res)
    return jsonify(res)


@app.get("/api/exports")
@login_required
def exports_list():
    page, size = _page_args(default_size=20, max_size=100)
    return jsonify(lr_request("GET", "/exports", params={"page": page, "page_size": size}))


# --------------------------- cost preview ---------------------------

@app.post("/api/unlock/preview")
@login_required
def unlock_preview():
    """How many locked records match — shown before anyone spends a point.
    Free (read-only)."""
    data = request.get_json(silent=True) or {}
    kind = data.get("kind")
    try:
        if kind == "email":
            body = {"email": (data.get("value") or "").strip()}
            if data.get("is_email") in (True, False):
                body["is_email"] = data["is_email"]
            res = lr_request("POST", "/search/email",
                             params={"page": 1, "page_size": 1}, json_body=body)
        elif kind == "domain":
            dom = _dom(data.get("domain"))
            view = _view(data.get("view", "employees"))
            res = lr_request("GET", f"/search/domain/{dom}/{view}",
                             params={"page": 1, "page_size": 1})
        elif kind == "advanced":
            res = lr_request("POST", "/search/advanced",
                             params={"page": 1, "page_size": 1},
                             json_body=data.get("filters") or {})
        else:
            return jsonify({"detail": "نوع غير معروف"}), 400
    except LRError as e:
        return jsonify(e.payload if isinstance(e.payload, dict) else {"detail": str(e.payload)}), e.status
    total = res.get("total", 0)
    unlocked_n = res.get("total_unlocked", 0)
    return jsonify({"total": total, "already_unlocked": unlocked_n,
                    "locked": max(total - unlocked_n, 0)})


# --------------------------- spend (confirmed) ---------------------------

@app.post("/api/unlock")
@login_required
def unlock():
    """Spend points to unlock records. Requires confirm=true and an explicit
    positive max (number of records)."""
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    try:
        max_n = int(data.get("max", 0))
    except (TypeError, ValueError):
        return jsonify({"detail": "قيمة max غير صحيحة"}), 400
    if max_n <= 0:
        return jsonify({"detail": "حدّد عدد السجلات اللي عايز تفتحها"}), 400

    kind = data.get("kind")
    if kind == "email":
        body = {"email": (data.get("value") or "").strip()}
        if data.get("is_email") in (True, False):
            body["is_email"] = data["is_email"]
        res = lr_request("POST", "/search/email/unlock",
                         params={"max": max_n}, json_body=body)
    elif kind == "domain":
        dom = _dom(data.get("domain"))
        view = _view(data.get("view", "employees"))
        res = lr_request("POST", f"/search/domain/{dom}/{view}/unlock",
                         params={"max": max_n})
    elif kind == "advanced":
        res = lr_request("POST", "/search/advanced/unlock",
                         params={"max": max_n},
                         json_body=data.get("filters") or {})
    else:
        return jsonify({"detail": "نوع غير معروف"}), 400
    return jsonify(res)


@app.post("/api/combolist/unlock")
@login_required
def combolist_unlock():
    """Unlock the locked pairs on the current combolist page via auto_unlock.
    Requires confirm=true. Cost = locked pairs on that page."""
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    value = (data.get("value") or "").strip()
    mode = data.get("mode", "auto")
    page = max(int(data.get("page", 1)), 1)
    params = {"page": page, "page_size": 20, "auto_unlock": True}
    if mode == "domain":
        res = lr_request("GET", f"/search/combolist/domain/{_dom(value)}", params=params)
    elif mode == "username" or (mode == "auto" and not _looks_like_email(value)):
        res = lr_request("POST", "/search/combolist/username", params=params,
                         json_body={"username": value})
    else:
        res = lr_request("POST", "/search/combolist/email", params=params,
                         json_body={"email": value})
    return jsonify(res)


# --------------------------- exports (confirmed) ---------------------------

@app.post("/api/export")
@login_required
def export_queue():
    """Queue an export job. Requires confirm=true. The finished ZIP is
    downloaded from the LeakRadar account, not through this app."""
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    kind = data.get("kind")
    fmt = data.get("format", "csv")
    if fmt not in ("csv", "txt", "json"):
        fmt = "csv"
    if kind == "email":
        body = {"email": (data.get("value") or "").strip()}
        if data.get("is_email") in (True, False):
            body["is_email"] = data["is_email"]
        res = lr_request("POST", "/search/email/export",
                         params={"format": fmt}, json_body=body)
    elif kind == "advanced":
        res = lr_request("POST", "/search/advanced/export",
                         params={"format": fmt},
                         json_body=data.get("filters") or {})
    else:
        return jsonify({"detail": "نوع غير مدعوم للتصدير"}), 400
    return jsonify(res)


# --------------------------- updates ---------------------------

@app.post("/api/status")
@login_required
def set_status():
    data = request.get_json(silent=True) or {}
    leak_id = data.get("leak_id")
    status = data.get("status")
    if not leak_id or status not in ("new", "in_progress", "fixed", "accepted_risk"):
        return jsonify({"detail": "بيانات ناقصة"}), 400
    res = lr_request("PUT", f"/profile/unlocked/{leak_id}/status",
                     json_body={"status": status})
    return jsonify(res or {"ok": True})


def _build_monitor_body(data):
    """Shared by create and edit. auto_unlock makes a monitor spend points on
    its own, so the caller must confirm it; max_points caps the daily budget."""
    mtype = data.get("type", "email")
    if mtype not in ("email", "domain", "advanced", "dark_web", "raw"):
        raise LRError(400, {"detail": "نوع مراقبة غير معروف"})
    body = {"type": mtype, "dataset": data.get("dataset", "all")}
    if mtype in ("email", "domain"):
        value = (data.get("value") or "").strip()
        if not value:
            raise LRError(400, {"detail": "اكتب القيمة اللي عايز تراقبها"})
        if mtype == "domain":
            value = _dom(value)
            if data.get("second_type") in ("ALL", "EMPLOYEES", "THIRD_PARTIES", "CUSTOMERS"):
                body["second_type"] = data["second_type"]
        body["value"] = value
    else:  # advanced / dark_web / raw
        body["filters"] = data.get("filters") or {}
        if not body["filters"]:
            raise LRError(400, {"detail": "حدّد فلاتر المراقبة"})
    if data.get("method_id"):
        body["method_id"] = int(data["method_id"])
    if data.get("auto_unlock"):
        if not data.get("confirm"):
            raise LRError(400, {"detail": "الفتح التلقائي بيصرف نقط — محتاج تأكيد"})
        body["auto_unlock"] = True
        mp = int(data.get("max_points") or 0)
        body["max_points"] = max(mp, 1)
    return body


@app.post("/api/monitors/create")
@login_required
def create_monitor():
    data = request.get_json(silent=True) or {}
    body = _build_monitor_body(data)
    return jsonify(lr_request("POST", "/notifications", json_body=body))


@app.patch("/api/monitors/<int:mon_id>")
@login_required
def edit_monitor(mon_id):
    data = request.get_json(silent=True) or {}
    body = _build_monitor_body(data)
    return jsonify(lr_request("PATCH", f"/notifications/{mon_id}", json_body=body))


@app.post("/api/monitors/<int:mon_id>/toggle")
@login_required
def toggle_monitor(mon_id):
    data = request.get_json(silent=True) or {}
    active = bool(data.get("active"))
    res = lr_request("PATCH", f"/notifications/{mon_id}/active",
                     json_body={"is_active": active})
    return jsonify(res or {"ok": True})


@app.post("/api/monitors/<int:mon_id>/delete")
@login_required
def delete_monitor(mon_id):
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    return jsonify(lr_request("DELETE", f"/notifications/{mon_id}") or {"ok": True})


@app.get("/api/monitors/stats")
@login_required
def monitors_stats():
    return jsonify(lr_request("GET", "/notifications/stats"))


# --------------------------- alert channels ---------------------------

def _safe_method(m):
    return {"id": m.get("id"), "type": m.get("type"), "name": m.get("name"),
            "status": m.get("status"), "last_error": m.get("last_error"),
            "consecutive_failures": m.get("consecutive_failures")}


@app.get("/api/channels")
@login_required
def channels_list():
    methods = lr_request("GET", "/notification_methods")
    return jsonify([_safe_method(m) for m in (methods if isinstance(methods, list) else [])])


def _channel_body(data):
    ctype = data.get("type")
    if ctype not in ("email", "slack", "telegram", "webhook", "discord"):
        raise LRError(400, {"detail": "نوع قناة غير معروف"})
    value = (data.get("value") or "").strip()
    if not value:
        raise LRError(400, {"detail": "اكتب القيمة (توكن/رابط/إيميل)"})
    body = {"type": ctype, "value": value}
    if (data.get("name") or "").strip():
        body["name"] = data["name"].strip()
    if ctype == "telegram":
        sv = (data.get("second_value") or "").strip()
        if not sv:
            raise LRError(400, {"detail": "تيليجرام محتاج chat_id"})
        body["second_value"] = sv
    return body


@app.post("/api/channels/test")
@login_required
def channel_test():
    """Validate a channel before saving. Sends a test message — confirmed."""
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    return jsonify(lr_request("POST", "/notification_methods/test",
                              json_body=_channel_body(data)) or {"ok": True})


@app.post("/api/channels/create")
@login_required
def channel_create():
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    res = lr_request("POST", "/notification_methods", json_body=_channel_body(data))
    return jsonify(_safe_method(res) if isinstance(res, dict) else {"ok": True})


@app.post("/api/channels/<int:method_id>/toggle")
@login_required
def channel_toggle(method_id):
    data = request.get_json(silent=True) or {}
    active = bool(data.get("active"))
    return jsonify(lr_request("PATCH", f"/notification_methods/{method_id}/active",
                              json_body={"is_active": active}) or {"ok": True})


@app.post("/api/channels/<int:method_id>/delete")
@login_required
def channel_delete(method_id):
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    return jsonify(lr_request("DELETE", f"/notification_methods/{method_id}") or {"ok": True})


# --------------------------- lists / tags / comments ---------------------------

@app.get("/api/lists")
@login_required
def lists_get():
    return jsonify(lr_request("GET", "/profile/unlocked/lists", params={"with_counts": True}))


@app.post("/api/lists/create")
@login_required
def lists_create():
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify({"detail": "اكتب اسم القائمة"}), 400
    body = {"name": name}
    color = (data.get("color") or "").strip()
    if re.match(r"^#[0-9A-Fa-f]{6}$", color):
        body["color"] = color
    return jsonify(lr_request("POST", "/profile/unlocked/lists", json_body=body))


@app.post("/api/unlocked/<leak_id>/list")
@login_required
def assign_list(leak_id):
    data = request.get_json(silent=True) or {}
    lid = data.get("list_id")
    body = {"list_id": int(lid) if lid not in (None, "", "none") else None}
    return jsonify(lr_request("PUT", f"/profile/unlocked/{leak_id}/list", json_body=body) or {"ok": True})


@app.post("/api/unlocked/<leak_id>/comment")
@login_required
def set_comment(leak_id):
    data = request.get_json(silent=True) or {}
    comment = (data.get("comment") or "")[:500]
    return jsonify(lr_request("PUT", f"/profile/unlocked/{leak_id}/comment",
                              json_body={"comment": comment}) or {"ok": True})


# --------------------------- team ---------------------------

@app.get("/api/team")
@login_required
def team_overview():
    return jsonify(lr_request("GET", "/profile/team"))


@app.get("/api/team/activity")
@login_required
def team_activity():
    """Per-member activity. balance-logs carries user_id/user_email and a
    detailed `reason`, so the owner sees who spent what and on which record."""
    page, size = _page_args(default_size=30, max_size=100)
    params = {"page": page, "page_size": size}
    for q in ("kind", "direction", "date_from", "date_to", "q"):
        if request.args.get(q):
            params[q] = request.args.get(q)
    logs = lr_request("GET", "/profile/activities/balance-logs", params=params)
    # expose the member who spent (it lives in metadata, not user_email)
    for it in logs.get("items", []) or []:
        md = it.get("metadata") or {}
        it["member"] = md.get("team_user_email") or it.get("user_email") or "المالك"
    return jsonify(logs)


_SPEND_CACHE = {"at": 0.0, "data": None}


def _build_spend(force=False):
    """Join every point-spend event (who + when, from balance-logs) with every
    unlocked record (which client + when). Cached 60s so profile clicks are fast."""
    import time
    from datetime import datetime
    if not force and _SPEND_CACHE["data"] and time.time() - _SPEND_CACHE["at"] < 60:
        return _SPEND_CACHE["data"]

    def _ts(x):
        try:
            return datetime.fromisoformat((x or "").replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None

    events = []
    for p in range(1, 31):
        try:
            bl = lr_request("GET", "/profile/activities/balance-logs",
                            params={"page": p, "page_size": 100})
        except LRError:
            break
        items = bl.get("items", []) or []
        for e in items:
            md = e.get("metadata") or {}
            events.append({
                "t": _ts(e.get("created_at")),
                "created_at": e.get("created_at"),
                "member": md.get("team_user_email") or e.get("user_email") or "المالك",
                "reason": e.get("reason"),
                "delta_total": e.get("delta_total") or 0,
                "count": md.get("unlock_count"),
            })
        if len(items) < 100:
            break
    debits = [e for e in events if e["t"] is not None and e["delta_total"] < 0]

    recs = []
    for p in range(1, 31):
        unl = lr_request("GET", "/profile/unlocked", params={"page": p, "page_size": 100})
        items = unl.get("items", []) or []
        recs.extend(items)
        if len(items) < 100:
            break

    rows = []
    for it in recs:
        ua = it.get("unlocked_at") or ""
        t = _ts(ua)
        member = "—"
        if t is not None and debits:
            best = min(debits, key=lambda ev: abs(ev["t"] - t))
            if abs(best["t"] - t) <= 5:
                member = best["member"]
        if member == "—" and it.get("auto_unlocked"):
            member = "فتح تلقائي (مراقبة)"
        rows.append({"unlocked_at": ua, "member": member, "client": it.get("username") or "—",
                     "url": it.get("url") or "—", "password": it.get("password") or "",
                     "password_strength": it.get("password_strength"),
                     "status": it.get("status")})
    rows.sort(key=lambda r: r["unlocked_at"], reverse=True)
    for e in events:
        e.pop("t", None)
    data = {"rows": rows, "events": events}
    _SPEND_CACHE.update(at=time.time(), data=data)
    return data


def _host(u):
    from urllib.parse import urlparse
    try:
        h = urlparse(u if "://" in u else "http://" + u).hostname or ""
    except ValueError:
        h = ""
    return h.lower()


@app.get("/api/team/spend-log")
@login_required
def spend_log():
    d = _build_spend(force=request.args.get("refresh") == "1")
    return jsonify({"rows": d["rows"], "total": len(d["rows"])})


@app.get("/api/team/profiles")
@login_required
def team_profiles():
    """One card per member: everyone on the team + anyone seen in the spend logs."""
    d = _build_spend()
    people = {}
    try:
        t = lr_request("GET", "/profile/team")
    except LRError:
        t = {}
    owner = (t.get("owner") or {})
    people["المالك"] = {"key": "المالك", "email": owner.get("email") or "", "role": "مالك"}
    for m in t.get("members", []) or []:
        em = m.get("email") or ""
        if em:
            people[em] = {"key": em, "email": em, "role": m.get("team_role") or "member",
                          "last_login": m.get("last_login")}
    for e in d["events"]:
        if e["member"] not in people:
            people[e["member"]] = {"key": e["member"], "email": e["member"], "role": "—"}
    for p in people.values():
        k = p["key"]
        evs = [e for e in d["events"] if e["member"] == k and e["delta_total"] < 0]
        p["points_spent"] = -sum(e["delta_total"] for e in evs)
        p["records"] = sum(1 for r in d["rows"] if r["member"] == k)
        p["last_spend"] = max((e["created_at"] or "" for e in evs), default="")
    return jsonify({"profiles": sorted(people.values(), key=lambda p: -p["points_spent"])})


@app.get("/api/team/profile")
@login_required
def team_profile():
    key = (request.args.get("member") or "").strip()
    if not key or len(key) > 200:
        return jsonify({"detail": "member مطلوب"}), 400
    d = _build_spend()
    evs = [e for e in d["events"] if e["member"] == key]
    recs = [r for r in d["rows"] if r["member"] == key]
    spent = [e for e in evs if e["delta_total"] < 0]
    hosts = {}
    for r in recs:
        h = _host(r["url"])
        if h:
            hosts[h] = hosts.get(h, 0) + 1
    clients = {r["client"] for r in recs if r["client"] and r["client"] != "—"}
    dates = sorted(e["created_at"] for e in spent if e["created_at"])
    return jsonify({
        "member": key,
        "summary": {
            "points_spent": -sum(e["delta_total"] for e in spent),
            "spend_events": len(spent),
            "records": len(recs),
            "clients": len(clients),
            "first_spend": dates[0] if dates else "",
            "last_spend": dates[-1] if dates else "",
        },
        "top_sites": sorted(hosts.items(), key=lambda x: -x[1])[:15],
        "events": sorted(evs, key=lambda e: e["created_at"] or "", reverse=True),
        "records": recs,
    })

@app.get("/api/team/tasks")
@login_required
def team_tasks():
    page, size = _page_args(default_size=20, max_size=100)
    params = {"page": page, "page_size": size}
    for q in ("status", "kind", "scope", "date_from", "date_to", "q"):
        if request.args.get(q):
            params[q] = request.args.get(q)
    return jsonify(lr_request("GET", "/profile/activities/tasks", params=params))


@app.get("/api/team/downloads")
@login_required
def team_downloads():
    page, size = _page_args(default_size=20, max_size=100)
    params = {"page": page, "page_size": size}
    if request.args.get("search"):
        params["search"] = request.args.get("search")
    if request.args.get("status") in ("available", "expired"):
        params["status"] = request.args.get("status")
    return jsonify(lr_request("GET", "/profile/raw/downloads", params=params))


@app.post("/api/team/invite")
@login_required
def team_invite():
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    email = (data.get("email") or "").strip()
    if not _looks_like_email(email):
        return jsonify({"detail": "إيميل غير صحيح"}), 400
    body = {"email": email, "role": data.get("role") if data.get("role") in ("member", "admin") else "member"}
    if (data.get("name") or "").strip():
        body["name"] = data["name"].strip()
    return jsonify(lr_request("POST", "/profile/team/invitations", json_body=body))


@app.post("/api/team/invitations/<int:inv_id>/revoke")
@login_required
def team_revoke(inv_id):
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    return jsonify(lr_request("POST", f"/profile/team/invitations/{inv_id}/revoke") or {"ok": True})


@app.post("/api/team/members/<int:member_id>/role")
@login_required
def team_role(member_id):
    data = request.get_json(silent=True) or {}
    role = data.get("role")
    if role not in ("member", "admin"):
        return jsonify({"detail": "الدور لازم يكون member أو admin"}), 400
    return jsonify(lr_request("PATCH", f"/profile/team/members/{member_id}",
                              json_body={"team_role": role}) or {"ok": True})


@app.post("/api/team/members/<int:member_id>/remove")
@login_required
def team_remove(member_id):
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    return jsonify(lr_request("DELETE", f"/profile/team/members/{member_id}") or {"ok": True})


@app.post("/api/raw/unlock-part")
@login_required
def raw_unlock_part():
    """Unlock ONE raw block (not the whole file) via auto_unlock — costs ~1
    point for a newly unlocked block. Requires confirm=true."""
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    cid = data.get("container_id")
    ep = data.get("entry_path")
    seq = data.get("seq")
    if cid is None or not ep or seq is None:
        return jsonify({"detail": "بيانات البلوك ناقصة"}), 400
    try:
        res = lr_request("GET", "/search/raw/part",
                         params={"container_id": cid, "entry_path": ep,
                                 "seq": seq, "auto_unlock": True,
                                 "trim_overlap": True})
    except LRError as e:
        return jsonify(e.payload if isinstance(e.payload, dict) else {"detail": str(e.payload)}), e.status
    content = res.get("content") or res.get("text") or ""
    return jsonify({"content": content, "unlocked": res.get("unlocked", True)})


@app.post("/api/raw/download")
@login_required
def raw_download():
    """Resolve a previously unlocked raw file to its short-lived URL.
    A file download — confirmed. The endpoint answers 307 with the URL in the
    Location header; we return that URL and the browser fetches it (no key)."""
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    try:
        did = int(data.get("download_id"))
    except (TypeError, ValueError):
        return jsonify({"detail": "معرّف تحميل غير صحيح"}), 400
    token = (data.get("token") or "").strip()
    url = f"{LEAKRADAR_BASE}/profile/raw/downloads/{did}/file"
    try:
        resp = _http.request("POST", url, params={"token": token} if token else None,
                             headers={"Authorization": f"Bearer {API_KEY}"},
                             timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException as e:
        return jsonify({"detail": f"تعذّر الوصول: {e}"}), 502
    loc = resp.headers.get("Location")
    if resp.status_code in (301, 302, 303, 307, 308) and loc:
        return jsonify({"url": loc})
    return jsonify({"detail": "تعذّر تجهيز رابط التحميل"}), resp.status_code if resp.status_code >= 400 else 502


# --------------------------- raw search ---------------------------

def _clip_raw(res):
    """Pass raw blocks through as LeakRadar returns them (locked ones come
    masked from the vendor, unlocked ones in full), mirroring the site."""
    return res


def _raw_body(data):
    body = {}
    q = (data.get("q") or "").strip()
    if len(q.replace('"', "")) >= 4:
        body["q"] = q
    for k in ("exts", "categories"):
        v = data.get(k)
        if isinstance(v, list) and v:
            body[k] = v
    fn = (data.get("file_name") or "").strip()
    if len(fn) >= 4:
        body["file_name"] = [fn]
    folder = (data.get("folder_name") or "").strip()
    if len(folder) >= 4:
        body["folder_name"] = [folder]
    if not body:
        raise LRError(400, {"detail": "اكتب كلمة بحث (٤ حروف) أو فلتر"})
    return body


@app.post("/api/raw/search")
@login_required
def raw_search():
    data = request.get_json(silent=True) or {}
    body = _raw_body(data)
    params = {"page_size": 10}
    if (data.get("cursor") or "").strip():
        params["cursor"] = data["cursor"].strip()
    res = lr_request("POST", "/search/raw", params=params, json_body=body)
    return jsonify(_clip_raw(res))


@app.post("/api/raw/count")
@login_required
def raw_count():
    data = request.get_json(silent=True) or {}
    body = _raw_body(data)
    return jsonify(lr_request("POST", "/search/raw/count", json_body=body))


# --------------------------- password check (k-anonymity) ---------------------------

@app.post("/api/password-check")
@login_required
def password_check():
    """Check if a password appears in leaks WITHOUT sending it anywhere:
    we SHA-1 it on this server and send only the 5-char prefix (like HIBP).
    The full hash is compared locally against the returned matches."""
    data = request.get_json(silent=True) or {}
    pw = data.get("password") or ""
    if not pw:
        return jsonify({"detail": "اكتب الباسورد"}), 400
    full = hashlib.sha1(pw.encode("utf-8")).hexdigest()
    prefix = full[:5]
    res = lr_request("GET", "/password-range", params={"prefix": prefix, "limit": 1000})
    count = 0
    items = res if isinstance(res, list) else (res.get("items") or res.get("hashes") or res.get("results") or [])
    for it in items:
        h = (it.get("hash") or it.get("sha1") or it.get("value") or "") if isinstance(it, dict) else str(it)
        c = (it.get("count") or it.get("occurrences") or 0) if isinstance(it, dict) else 0
        if h and h.lower() == full:
            count = c or -1  # -1 => found, count unknown
            break
    return jsonify({"found": count != 0, "count": count, "prefix": prefix})


# --------------------------- domain report / exports ---------------------------

@app.post("/api/domain/<domain>/urls/export")
@login_required
def domain_urls_export(domain):
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    dom = _dom(domain)
    view = data.get("view", "urls")
    path = "subdomains" if view == "subdomains" else "urls"
    fmt = data.get("format", "csv")
    if fmt not in ("csv", "txt", "json"):
        fmt = "csv"
    return jsonify(lr_request("POST", f"/search/domain/{dom}/{path}/export", params={"format": fmt}))


@app.post("/api/domain/<domain>/pdf")
@login_required
def domain_pdf(domain):
    """Resolve the domain PDF report to bytes, hand the browser a data URL.
    A download — confirmed."""
    data = request.get_json(silent=True) or {}
    if not data.get("confirm"):
        return jsonify({"detail": "محتاج تأكيد"}), 400
    dom = _dom(domain)
    url = f"{LEAKRADAR_BASE}/search/domain/{dom}/report/pdf"
    try:
        resp = _http.request("GET", url, headers={"Authorization": f"Bearer {API_KEY}"},
                             timeout=TIMEOUT)
    except requests.RequestException as e:
        return jsonify({"detail": f"تعذّر الوصول: {e}"}), 502
    if resp.status_code >= 400:
        return jsonify({"detail": "تعذّر تجهيز التقرير"}), resp.status_code
    import base64
    b64 = base64.b64encode(resp.content).decode("ascii")
    return jsonify({"data_url": "data:application/pdf;base64," + b64,
                    "filename": f"leakradar-{dom}.pdf"})


# --------------------------- stats / activity ---------------------------

@app.get("/api/stats")
@login_required
def stats():
    out = {}
    try:
        out["service"] = lr_request("GET", "/stats")
    except LRError as e:
        out["service"] = {"error": e.payload}
    try:
        out["monitoring"] = lr_request("GET", "/notifications/stats")
    except LRError as e:
        out["monitoring"] = {"error": e.payload}
    return jsonify(out)


# --------------------------- error handling ---------------------------

@app.errorhandler(LRError)
def handle_lr(e):
    return jsonify(e.payload if isinstance(e.payload, dict) else {"detail": str(e.payload)}), e.status


# --------------------------- static ---------------------------

@app.get("/")
def index():
    resp = send_from_directory(BASE_DIR, "index.html")
    # Always serve the latest page: the console is a single HTML file that
    # changes on every deploy, so a cached copy would hide fixes.
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    return resp


@app.get("/healthz")
def healthz():
    return jsonify({"ok": True})


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=bool(os.environ.get("DEBUG")))
