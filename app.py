import os
import time
import socket
import sqlite3
import threading
import logging
import re
import secrets
import subprocess
import json
import tempfile
import hashlib
from decimal import Decimal
from functools import wraps
from datetime import datetime, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from urllib.parse import urlparse

import requests
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort, jsonify, Response, stream_with_context
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.fernet import Fernet, InvalidToken
import base64
import hashlib as _hashlib
import ijson
import mysql_backup

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(BASE_DIR, "data"))
DB_PATH = os.environ.get("DB_PATH", os.path.join(DATA_DIR, "pymonitor.db"))
os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)

CHECK_INTERVAL = max(30, int(os.environ.get("CHECK_INTERVAL", "60")))
REQUEST_TIMEOUT = max(3, int(os.environ.get("REQUEST_TIMEOUT", "12")))
SECRET_KEY = os.environ.get("SECRET_KEY", "change-this-secret-before-production")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "ChangeMe123!")
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
REGION_AGENT_TOKEN = os.environ.get("REGION_AGENT_TOKEN", "")
REGIONS = {"sg": ("馃嚫馃嚞", "鏂板姞鍧�"), "jp": ("馃嚡馃嚨", "鏃ユ湰"), "us": ("馃嚭馃嚫", "缇庡浗"), "de": ("馃嚛馃嚜", "寰峰浗"), "fr": ("馃嚝馃嚪", "娉曞浗"), "au": ("馃嚘馃嚭", "婢冲ぇ鍒╀簹")}
DEFAULT_TIMEZONE = "Asia/Shanghai"

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
log = logging.getLogger("pymonitor")

app = Flask(__name__)
app.secret_key = SECRET_KEY


@app.after_request
def ensure_html_utf8(response):
    """Prevent proxies/browsers from guessing a legacy charset for HTML pages."""
    if response.mimetype == "text/html":
        response.headers["Content-Type"] = "text/html; charset=utf-8"
    return response

app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=64 * 1024 * 1024)


def db():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            sort_order INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS monitors (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            url TEXT NOT NULL,
            monitor_type TEXT NOT NULL DEFAULT 'http',
            interval_seconds INTEGER NOT NULL DEFAULT 60,
            timeout_seconds INTEGER NOT NULL DEFAULT 12,
            timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai',
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at INTEGER NOT NULL,
            group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL
        );
        CREATE TABLE IF NOT EXISTS checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id INTEGER NOT NULL,
            checked_at INTEGER NOT NULL,
            status TEXT NOT NULL,
            response_time REAL,
            status_code INTEGER,
            message TEXT,
            FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_checks_monitor_time ON checks(monitor_id, checked_at DESC);
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            monitor_id INTEGER NOT NULL,
            started_at INTEGER NOT NULL,
            ended_at INTEGER,
            status TEXT NOT NULL DEFAULT 'open',
            reason TEXT,
            FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_incidents_monitor_time ON incidents(monitor_id, started_at DESC);
        CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS region_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT, region TEXT NOT NULL, monitor_id INTEGER NOT NULL,
            checked_at INTEGER NOT NULL, status TEXT NOT NULL, response_time REAL,
            status_code INTEGER, message TEXT, FOREIGN KEY(monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
        );
        CREATE INDEX IF NOT EXISTS idx_region_checks_monitor_region_time ON region_checks(monitor_id,region,checked_at DESC);
        CREATE TABLE IF NOT EXISTS region_agents (
            region TEXT PRIMARY KEY, last_seen INTEGER, agent_version TEXT
        );
        """)
        count = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            con.execute(
                "INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                (ADMIN_USER, generate_password_hash(ADMIN_PASSWORD), int(time.time()))
            )
        # Add missing timezone column when upgrading an early 4.0 database.
        cols = {r["name"] for r in con.execute("PRAGMA table_info(monitors)")}
        if "timezone" not in cols:
            con.execute("ALTER TABLE monitors ADD COLUMN timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai'")
        if "group_id" not in cols:
            con.execute("ALTER TABLE monitors ADD COLUMN group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL")


def utc_now():
    return int(time.time())


def valid_timezone(name):
    try:
        ZoneInfo(name)
        return True
    except (ZoneInfoNotFoundError, ValueError, TypeError):
        return False


def format_time(timestamp, tz_name=DEFAULT_TIMEZONE):
    if not timestamp:
        return "鈥�"
    try:
        zone = ZoneInfo(tz_name if valid_timezone(tz_name) else DEFAULT_TIMEZONE)
        return datetime.fromtimestamp(int(timestamp), timezone.utc).astimezone(zone).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return "鈥�"


def display_reason(reason):
    """Return a short, truthful incident label without exposing long exceptions."""
    value = str(reason or "").strip()
    if not value:
        return "鏈煡鍘熷洜"
    match = re.search(r"\bHTTP\s*(\d{3})\b", value, re.IGNORECASE)
    if match:
        return f"HTTP {match.group(1)}"
    low = value.lower()
    labels = (
        (("timed out", "timeout", "瓒呮椂"), "TIMEOUT"),
        (("name or service not known", "temporary failure in name resolution", "getaddrinfo failed", "nodename nor servname", "dns"), "DNS ERROR"),
        (("ssl", "certificate", "tls"), "SSL ERROR"),
        (("connection refused", "actively refused"), "CONNECTION REFUSED"),
        (("connection reset", "remote end closed", "broken pipe"), "CONNECTION RESET"),
        (("network is unreachable", "no route to host"), "NETWORK ERROR"),
        (("绯荤粺鏈畨瑁� ping",), "PING UNAVAILABLE"),
        (("ping failed",), "PING FAILED"),
        (("tcp 鍦板潃鏍煎紡",), "INVALID TCP ADDRESS"),
    )
    for needles, label in labels:
        if any(term in low for term in needles):
            return label
    return "CHECK FAILED"


def _fernet():
    # Derive a stable encryption key from the deployment SECRET_KEY; no extra key file required.
    raw = _hashlib.pbkdf2_hmac("sha256", SECRET_KEY.encode(), b"PyMonitor-Tech-Telegram-v1", 180000, 32)
    return Fernet(base64.urlsafe_b64encode(raw))


def _mysql_backup_fernet():
    raw = _hashlib.pbkdf2_hmac("sha256", SECRET_KEY.encode(), b"PyMonitor-Tech-MySQL-Backup-v1", 180000, 32)
    return Fernet(base64.urlsafe_b64encode(raw))


def mysql_backup_config():
    with db() as con:
        row = con.execute("SELECT value FROM app_settings WHERE key='mysql_backup_config_enc'").fetchone()
    if not row:
        return {}
    try:
        raw = _mysql_backup_fernet().decrypt(row[0].encode()).decode()
        value = json.loads(raw)
        return value if isinstance(value, dict) else {}
    except (InvalidToken, ValueError, json.JSONDecodeError):
        log.error("Stored MySQL backup settings cannot be decrypted; check SECRET_KEY")
        return {}


def save_mysql_backup_config(config):
    encrypted = _mysql_backup_fernet().encrypt(json.dumps(config, ensure_ascii=False).encode()).decode()
    with db() as con:
        con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES('mysql_backup_config_enc',?)", (encrypted,))


def _mysql_backup_is_configured(config):
    return all(str(config.get(k, "")).strip() for k in ("host", "database", "username", "password"))


def mysql_backup_scheduler_loop():
    """Daily best-effort MySQL snapshots; SQLite remains independent."""
    log.info("MySQL backup scheduler started")
    while True:
        try:
            config = mysql_backup_config()
            if config.get("auto_enabled") and _mysql_backup_is_configured(config):
                with db() as con:
                    row = con.execute("SELECT value FROM app_settings WHERE key='mysql_backup_last_auto' ").fetchone()
                last = int(row[0]) if row and str(row[0]).isdigit() else 0
                now = utc_now()
                if now - last >= 86400:
                    with db() as con:
                        result = mysql_backup.create_backup(config, con, config.get("retention", 14))
                    with db() as con:
                        con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES('mysql_backup_last_auto',?)", (str(now),))
                    log.info("Automatic MySQL backup completed: %s", result["backup_id"])
        except Exception:
            log.exception("Automatic MySQL backup failed; SQLite monitoring remains active")
        time.sleep(60)


def telegram_config():
    with db() as con:
        rows = {r["key"]: r["value"] for r in con.execute(
            "SELECT key,value FROM app_settings WHERE key IN ('telegram_token_enc','telegram_chat_id','telegram_enabled','telegram_down','telegram_recovery')")}
    token = ""
    if rows.get("telegram_token_enc"):
        try:
            token = _fernet().decrypt(rows["telegram_token_enc"].encode()).decode()
        except (InvalidToken, ValueError):
            log.error("Stored Telegram token cannot be decrypted; check that SECRET_KEY has not changed")
    # Environment variables remain the fallback when panel values are absent.
    token = token or TELEGRAM_BOT_TOKEN
    chat_id = rows.get("telegram_chat_id") or TELEGRAM_CHAT_ID
    enabled = rows.get("telegram_enabled", "1") == "1"
    return token, chat_id, enabled, rows.get("telegram_down", "1") == "1", rows.get("telegram_recovery", "1") == "1"


def notify_telegram(text, event="down"):
    token, chat_id, enabled, down_enabled, recovery_enabled = telegram_config()
    if not enabled or not token or not chat_id:
        return
    if event == "down" and not down_enabled:
        return
    if event == "up" and not recovery_enabled:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": text, "disable_web_page_preview": True},
            timeout=10
        ).raise_for_status()
    except Exception as exc:
        log.warning("Telegram notification failed: %s", exc)


def check_http(target, timeout):
    start = time.perf_counter()
    try:
        response = requests.get(target, timeout=timeout, allow_redirects=True,
                                headers={"User-Agent": "PyMonitor-Tech/4.1"})
        elapsed = (time.perf_counter() - start) * 1000
        ok = 200 <= response.status_code < 400
        return ("up" if ok else "down", round(elapsed, 2), response.status_code,
                f"HTTP {response.status_code}" if ok else f"HTTP {response.status_code}")
    except requests.RequestException as exc:
        elapsed = (time.perf_counter() - start) * 1000
        return "down", round(elapsed, 2), None, str(exc)[:500]


def check_tcp(target, timeout):
    parsed = urlparse(target if "://" in target else f"tcp://{target}")
    host = parsed.hostname
    port = parsed.port
    if not host or not port:
        return "down", None, None, "TCP 鍦板潃鏍煎紡搴斾负 hostname:port"
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed = (time.perf_counter() - start) * 1000
        return "up", round(elapsed, 2), None, "TCP connection successful"
    except OSError as exc:
        return "down", round((time.perf_counter() - start) * 1000, 2), None, str(exc)[:500]


def check_ping(target, timeout):
    host = urlparse(target).hostname if "://" in target else target.strip()
    if not host:
        return "down", None, None, "Ping 鍦板潃鏃犳晥"
    start = time.perf_counter()
    try:
        result = subprocess.run(["ping", "-c", "1", "-W", str(max(1, int(timeout))), host],
                                capture_output=True, text=True, timeout=timeout + 2)
        elapsed = (time.perf_counter() - start) * 1000
        if result.returncode == 0:
            return "up", round(elapsed, 2), None, "Ping successful"
        return "down", round(elapsed, 2), None, (result.stderr or result.stdout or "Ping failed")[:500]
    except FileNotFoundError:
        return "down", None, None, "绯荤粺鏈畨瑁� ping 鍛戒护"
    except Exception as exc:
        return "down", round((time.perf_counter() - start) * 1000, 2), None, str(exc)[:500]


def perform_check(monitor):
    kind = monitor["monitor_type"]
    timeout = int(monitor["timeout_seconds"])
    if kind == "tcp":
        return check_tcp(monitor["url"], timeout)
    if kind == "ping":
        return check_ping(monitor["url"], timeout)
    return check_http(monitor["url"], timeout)


def record_check(monitor, result):
    status, latency, code, message = result
    now = utc_now()
    event_to_send = None
    with db() as con:
        con.execute(
            "INSERT INTO checks(monitor_id,checked_at,status,response_time,status_code,message) VALUES(?,?,?,?,?,?)",
            (monitor["id"], now, status, latency, code, message)
        )
        open_incident = con.execute(
            "SELECT * FROM incidents WHERE monitor_id=? AND status='open' ORDER BY id DESC LIMIT 1",
            (monitor["id"],)
        ).fetchone()
        if status == "down" and not open_incident:
            con.execute(
                "INSERT INTO incidents(monitor_id,started_at,status,reason) VALUES(?,?,?,?)",
                (monitor["id"], now, "open", message)
            )
            event_to_send = ("down", now, message)
        elif status == "up" and open_incident:
            notify_telegram(
    f"PyMonitor Tech 4.1 {label}\n"
    f"项目：{monitor['name']}\n"
    f"地址：{monitor['url']}\n"
    f"时间：{local_time} ({zone})\n"
    f"详情：{detail}",
    "down" if state == "down" else "up"
)
    if event_to_send:
        state, ts, detail = event_to_send
        zone = monitor["timezone"] or DEFAULT_TIMEZONE
        local_time = format_time(ts, zone)
        label = "鏁呴殰鍙戠敓" if state == "down" else "鏈嶅姟鎭㈠"
        notify_telegram(f"PyMonitor Tech 4.1锝渰label}\n椤圭洰锛歿monitor['name']}\n鍦板潃锛歿monitor['url']}\n鏃堕棿锛歿local_time} ({zone})\n璇︽儏锛歿detail}", "down" if state == "down" else "up")


def checker_loop():
    log.info("Monitoring scheduler started; per-monitor intervals enabled")
    while True:
        try:
            with db() as con:
                monitors = con.execute("""
                    SELECT m.*,
                      (SELECT MAX(c.checked_at) FROM checks c WHERE c.monitor_id=m.id) AS last_checked
                    FROM monitors m WHERE m.enabled=1 ORDER BY m.id
                """).fetchall()
            now = utc_now()
            for monitor in monitors:
                interval = max(30, int(monitor["interval_seconds"] or CHECK_INTERVAL))
                if monitor["last_checked"] and now - int(monitor["last_checked"]) < interval:
                    continue
                try:
                    record_check(monitor, perform_check(monitor))
                except Exception:
                    log.exception("Monitor check failed: id=%s", monitor["id"])
        except Exception:
            log.exception("Scheduler cycle failed")
        # Poll frequently; actual cadence is controlled independently per monitor.
        time.sleep(5)


_scheduler_started = False
_scheduler_lock = threading.Lock()


def start_scheduler():
    global _scheduler_started
    if os.environ.get("RUN_SCHEDULER", "1").lower() not in ("1", "true", "yes"):
        return
    with _scheduler_lock:
        if not _scheduler_started:
            thread = threading.Thread(target=checker_loop, daemon=True, name="pymonitor-scheduler")
            thread.start()
            backup_thread = threading.Thread(target=mysql_backup_scheduler_loop, daemon=True, name="pymonitor-mysql-backup")
            backup_thread.start()
            _scheduler_started = True


def login_required(fn):
    from functools import wraps
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


@app.context_processor
def inject_globals():
    return {"app_version": "4.1", "format_time": format_time,
            "display_reason": display_reason, "utc_now": utc_now}


@app.route("/health")
def health():
    return jsonify({"status": "ok", "version": "4.1"})


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(request.args.get("next") or url_for("dashboard"))
        flash("璐﹀彿鎴栧瘑鐮佷笉姝ｇ‘", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    with db() as con:
        total = con.execute("SELECT COUNT(*) FROM monitors").fetchone()[0]
        enabled = con.execute("SELECT COUNT(*) FROM monitors WHERE enabled=1").fetchone()[0]
        rows = con.execute("""
            SELECT m.*,
              (SELECT status FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_status,
              (SELECT response_time FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_latency,
              (SELECT checked_at FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_checked,
              (SELECT COUNT(*) FROM checks c WHERE c.monitor_id=m.id AND c.checked_at>=?) AS checks_24h,
              (SELECT COUNT(*) FROM checks c WHERE c.monitor_id=m.id AND c.checked_at>=? AND c.status='up') AS ups_24h
            FROM monitors m LEFT JOIN groups g ON g.id=m.group_id
            ORDER BY COALESCE(g.sort_order, 999999), g.id, m.id DESC
        """, (utc_now()-86400, utc_now()-86400)).fetchall()
        incidents = con.execute("""
            SELECT i.*,m.name,m.timezone FROM incidents i JOIN monitors m ON m.id=i.monitor_id
            ORDER BY i.started_at DESC LIMIT 8
        """).fetchall()
        groups = con.execute("SELECT * FROM groups ORDER BY sort_order,id").fetchall()
    monitor_cards = []
    with db() as con:
        for row in rows:
            item = dict(row)
            history = con.execute(
                "SELECT status FROM checks WHERE monitor_id=? ORDER BY checked_at DESC,id DESC LIMIT 36",
                (row["id"],)
            ).fetchall()
            item["history"] = [h["status"] for h in reversed(history)]
            monitor_cards.append(item)
    online = sum(1 for r in rows if r["last_status"] == "up")
    offline = sum(1 for r in rows if r["last_status"] == "down")
    avg_latency_values = [r["last_latency"] for r in rows if r["last_status"] == "up" and r["last_latency"] is not None]
    avg_latency = round(sum(avg_latency_values)/len(avg_latency_values), 1) if avg_latency_values else None
    grouped_monitors = []
    for group in groups:
        members = [m for m in monitor_cards if m.get("group_id") == group["id"]]
        if members:
            grouped_monitors.append({"id": group["id"], "name": group["name"], "monitors": members})
    ungrouped = [m for m in monitor_cards if not m.get("group_id")]
    if ungrouped or not grouped_monitors:
        grouped_monitors.append({"id": "ungrouped", "name": "鏈垎缁�", "monitors": ungrouped})
    return render_template("dashboard.html", monitors=monitor_cards, grouped_monitors=grouped_monitors,
                           incidents=incidents, total=total, enabled=enabled, online=online,
                           offline=offline, avg_latency=avg_latency)


@app.route("/monitors/new", methods=["GET", "POST"])
@app.route("/monitors/<int:monitor_id>/edit", methods=["GET", "POST"])
@login_required
def monitor_form(monitor_id=None):
    with db() as con:
        monitor = con.execute("SELECT * FROM monitors WHERE id=?", (monitor_id,)).fetchone() if monitor_id else None
    if monitor_id and not monitor:
        abort(404)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        target = request.form.get("url", "").strip()
        kind = request.form.get("monitor_type", "http")
        tz = request.form.get("timezone", DEFAULT_TIMEZONE).strip()
        interval = max(30, min(3600, int(request.form.get("interval_seconds", CHECK_INTERVAL) or CHECK_INTERVAL)))
        timeout = max(3, min(60, int(request.form.get("timeout_seconds", REQUEST_TIMEOUT) or REQUEST_TIMEOUT)))
        enabled = 1 if request.form.get("enabled") == "on" else 0
        raw_group_id = request.form.get("group_id", "").strip()
        group_id = int(raw_group_id) if raw_group_id.isdigit() else None
        if not name or not target:
            flash("鐩戞帶鍚嶇О鍜屽湴鍧€涓嶈兘涓虹┖", "error")
        elif kind not in ("http", "https", "tcp", "ping"):
            flash("鐩戞帶绫诲瀷鏃犳晥", "error")
        elif not valid_timezone(tz):
            flash("鏃跺尯鏃犳晥锛岃浣跨敤 IANA 鏃跺尯鍚嶇О锛屼緥濡� Asia/Shanghai", "error")
        elif kind in ("http", "https") and not target.startswith(("http://", "https://")):
            flash("HTTP/HTTPS 鍦板潃蹇呴』浠� http:// 鎴� https:// 寮€澶�", "error")
        else:
            if kind == "https" and target.startswith("http://"):
                target = "https://" + target[7:]
            if kind == "http" and target.startswith("https://"):
                kind = "https"
            with db() as con:
                if group_id is not None and not con.execute("SELECT 1 FROM groups WHERE id=?", (group_id,)).fetchone():
                    group_id = None
                if monitor:
                    con.execute("""UPDATE monitors SET name=?,url=?,monitor_type=?,interval_seconds=?,
                                   timeout_seconds=?,timezone=?,enabled=?,group_id=? WHERE id=?""",
                                (name,target,kind,interval,timeout,tz,enabled,group_id,monitor_id))
                else:
                    con.execute("""INSERT INTO monitors(name,url,monitor_type,interval_seconds,timeout_seconds,timezone,enabled,created_at,group_id)
                                   VALUES(?,?,?,?,?,?,?,?,?)""",
                                (name,target,kind,interval,timeout,tz,enabled,utc_now(),group_id))
            flash("鐩戞帶椤圭洰宸蹭繚瀛�", "success")
            return redirect(url_for("dashboard"))
    with db() as con:
        groups = con.execute("SELECT * FROM groups ORDER BY sort_order,id").fetchall()
    return render_template("monitor_form.html", monitor=monitor, groups=groups,
                           default_timezone=DEFAULT_TIMEZONE)


@app.route("/status")
def public_status():
    """Public, read-only status page; no administrative data or actions."""
    with db() as con:
        groups = con.execute("SELECT * FROM groups ORDER BY sort_order,id").fetchall()
        rows = con.execute("""
            SELECT m.id,m.name,m.enabled,m.group_id,m.timezone,
              (SELECT status FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_status,
              (SELECT response_time FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_latency,
              (SELECT checked_at FROM checks c WHERE c.monitor_id=m.id ORDER BY checked_at DESC,id DESC LIMIT 1) AS last_checked
            FROM monitors m WHERE m.enabled=1
            ORDER BY m.group_id,m.id
        """).fetchall()
    cards = [dict(r) for r in rows]
    public_groups = []
    for group in groups:
        members = [m for m in cards if m["group_id"] == group["id"]]
        if members:
            public_groups.append({"name": group["name"], "monitors": members})
    ungrouped = [m for m in cards if not m["group_id"]]
    if ungrouped or not public_groups:
        public_groups.append({"name": "鍏朵粬鏈嶅姟", "monitors": ungrouped})
    online = sum(1 for m in cards if m["last_status"] == "up")
    offline = sum(1 for m in cards if m["last_status"] == "down")
    pending = len(cards) - online - offline
    return render_template("public_status.html", groups=public_groups, total=len(cards),
                           online=online, offline=offline, pending=pending, updated_at=utc_now())


@app.route("/groups", methods=["GET", "POST"])
@login_required
def groups_manage():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        if not name:
            flash("鍒嗙粍鍚嶇О涓嶈兘涓虹┖", "error")
        elif len(name) > 40:
            flash("鍒嗙粍鍚嶇О涓嶈兘瓒呰繃 40 涓瓧绗�", "error")
        else:
            try:
                with db() as con:
                    order = con.execute("SELECT COALESCE(MAX(sort_order),0)+1 FROM groups").fetchone()[0]
                    con.execute("INSERT INTO groups(name,sort_order,created_at) VALUES(?,?,?)",
                                (name, order, utc_now()))
                flash("鍒嗙粍宸插垱寤�", "success")
                return redirect(url_for("groups_manage"))
            except sqlite3.IntegrityError:
                flash("鍒嗙粍鍚嶇О宸插瓨鍦�", "error")
    with db() as con:
        groups = con.execute("""SELECT g.*,COUNT(m.id) AS monitor_count FROM groups g
                                 LEFT JOIN monitors m ON m.group_id=g.id
                                 GROUP BY g.id ORDER BY g.sort_order,g.id""").fetchall()
    return render_template("groups.html", groups=groups)


@app.route("/groups/<int:group_id>/edit", methods=["POST"])
@login_required
def group_edit(group_id):
    name = request.form.get("name", "").strip()
    if not name or len(name) > 40:
        flash("鍒嗙粍鍚嶇О蹇呴』涓� 1 鑷� 40 涓瓧绗�", "error")
    else:
        try:
            with db() as con:
                cur = con.execute("UPDATE groups SET name=? WHERE id=?", (name, group_id))
                if not cur.rowcount:
                    abort(404)
            flash("鍒嗙粍鍚嶇О宸叉洿鏂�", "success")
        except sqlite3.IntegrityError:
            flash("鍒嗙粍鍚嶇О宸插瓨鍦�", "error")
    return redirect(url_for("groups_manage"))


@app.route("/groups/<int:group_id>/delete", methods=["POST"])
@login_required
def group_delete(group_id):
    with db() as con:
        cur = con.execute("DELETE FROM groups WHERE id=?", (group_id,))
        if not cur.rowcount:
            abort(404)
    flash("鍒嗙粍宸插垹闄わ紝鍘熺洃鎺ч」鐩凡鑷姩杞负鏈垎缁�", "success")
    return redirect(url_for("groups_manage"))


@app.route("/groups/<int:group_id>/move/<direction>", methods=["POST"])
@login_required
def group_move(group_id, direction):
    if direction not in ("up", "down"):
        abort(400)
    with db() as con:
        current = con.execute("SELECT * FROM groups WHERE id=?", (group_id,)).fetchone()
        if not current:
            abort(404)
        ordered = con.execute("SELECT * FROM groups ORDER BY sort_order,id").fetchall()
        ids = [g["id"] for g in ordered]
        index = ids.index(group_id)
        other_index = index - 1 if direction == "up" else index + 1
        if 0 <= other_index < len(ids):
            other = ordered[other_index]
            con.execute("UPDATE groups SET sort_order=? WHERE id=?", (other["sort_order"], group_id))
            con.execute("UPDATE groups SET sort_order=? WHERE id=?", (current["sort_order"], other["id"]))
    return redirect(url_for("groups_manage"))


@app.route("/monitors/<int:monitor_id>")
@login_required
def monitor_detail(monitor_id):
    period = request.args.get("period", "24h")
    ranges = {"1h":3600, "24h":86400, "7d":604800, "30d":2592000, "all":None}
    if period not in ranges:
        period = "24h"
    with db() as con:
        monitor = con.execute("SELECT * FROM monitors WHERE id=?", (monitor_id,)).fetchone()
        if not monitor:
            abort(404)
        cutoff = utc_now() - ranges[period] if ranges[period] else None
        if cutoff:
            checks = con.execute("SELECT * FROM checks WHERE monitor_id=? AND checked_at>=? ORDER BY checked_at DESC",
                                 (monitor_id, cutoff)).fetchall()
            total = con.execute("SELECT COUNT(*) FROM checks WHERE monitor_id=? AND checked_at>=?", (monitor_id,cutoff)).fetchone()[0]
        else:
            checks = con.execute("SELECT * FROM checks WHERE monitor_id=? ORDER BY checked_at DESC", (monitor_id,)).fetchall()
            total = con.execute("SELECT COUNT(*) FROM checks WHERE monitor_id=?", (monitor_id,)).fetchone()[0]
        incidents = con.execute("SELECT * FROM incidents WHERE monitor_id=? ORDER BY started_at DESC", (monitor_id,)).fetchall()
        latest = con.execute("SELECT * FROM checks WHERE monitor_id=? ORDER BY checked_at DESC LIMIT 1", (monitor_id,)).fetchone()
        region_rows = {}
        for region in REGIONS:
            region_rows[region] = con.execute("SELECT * FROM region_checks WHERE monitor_id=? AND region=? ORDER BY checked_at DESC,id DESC LIMIT 1", (monitor_id,region)).fetchone()
        agent_rows = {r["region"]: r["last_seen"] for r in con.execute("SELECT region,last_seen FROM region_agents")}
    page = max(1, int(request.args.get("page", "1") or 1))
    per_page = 100
    start = (page - 1) * per_page
    paged = checks[start:start+per_page]
    up_count = sum(1 for c in checks if c["status"] == "up")
    availability = round(up_count/len(checks)*100, 2) if checks else None
    return render_template("monitor_detail.html", monitor=monitor, checks=paged, incidents=incidents,
                           latest=latest, period=period, total=total, page=page,
                           pages=max(1,(total+per_page-1)//per_page), availability=availability,
                           regions=REGIONS, region_checks=region_rows, region_agents=agent_rows)


@app.route("/monitors/<int:monitor_id>/delete", methods=["POST"])
@login_required
def monitor_delete(monitor_id):
    with db() as con:
        con.execute("DELETE FROM monitors WHERE id=?", (monitor_id,))
    flash("鐩戞帶椤圭洰鍙婂叾鍏宠仈璁板綍宸插垹闄�", "success")
    return redirect(url_for("dashboard"))


@app.route("/events")
@login_required
def events():
    with db() as con:
        rows = con.execute("""SELECT i.*,m.name,m.url,m.timezone FROM incidents i
                              JOIN monitors m ON m.id=i.monitor_id ORDER BY i.started_at DESC""").fetchall()
    return render_template("events.html", incidents=rows)


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST":
        action = request.form.get("action", "password")
        if action == "telegram":
            token = request.form.get("telegram_bot_token", "").strip()
            chat_id = request.form.get("telegram_chat_id", "").strip()
            enabled = "1" if request.form.get("telegram_enabled") == "on" else "0"
            down = "1" if request.form.get("telegram_down") == "on" else "0"
            recovery = "1" if request.form.get("telegram_recovery") == "on" else "0"
            with db() as con:
                if token:
                    con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES('telegram_token_enc',?)", (_fernet().encrypt(token.encode()).decode(),))
                if request.form.get("clear_token") == "on":
                    con.execute("DELETE FROM app_settings WHERE key='telegram_token_enc'")
                if chat_id:
                    con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES('telegram_chat_id',?)", (chat_id,))
                elif request.form.get("clear_chat") == "on":
                    con.execute("DELETE FROM app_settings WHERE key='telegram_chat_id'")
                for key, value in (("telegram_enabled",enabled),("telegram_down",down),("telegram_recovery",recovery)):
                    con.execute("INSERT OR REPLACE INTO app_settings(key,value) VALUES(?,?)", (key,value))
            flash("Telegram 闈㈡澘閰嶇疆宸蹭繚瀛橈紱鐜版湁鏁呴殰/鎭㈠瑙﹀彂閫昏緫淇濇寔涓嶅彉", "success")
            return redirect(url_for("settings"))
        if action == "mysql_save":
            old = mysql_backup_config()
            password = request.form.get("mysql_password", "").strip() or old.get("password", "")
            config = {
                "host": request.form.get("mysql_host", "").strip(),
                "port": request.form.get("mysql_port", "3306").strip() or "3306",
                "database": request.form.get("mysql_database", "").strip(),
                "username": request.form.get("mysql_username", "").strip(),
                "password": password,
                "tls_mode": request.form.get("mysql_tls_mode", "required"),
                "ca_cert": request.form.get("mysql_ca_cert", "").strip(),
                "username_suffix": request.form.get("mysql_username_suffix") == "on",
                "driver": request.form.get("mysql_driver", "auto"),
                "connect_timeout": request.form.get("mysql_connect_timeout", "10"),
                "auto_enabled": request.form.get("mysql_auto_enabled") == "on",
                "retention": request.form.get("mysql_retention", "14"),
            }
            try:
                config["port"] = int(config["port"])
                config["connect_timeout"] = max(3, min(int(config["connect_timeout"]), 60))
                config["retention"] = max(1, min(int(config["retention"]), 365))
                if config["port"] < 1 or config["port"] > 65535:
                    raise ValueError("MySQL 绔彛蹇呴』鍦� 1-65535 涔嬮棿")
                save_mysql_backup_config(config)
                flash("MySQL 澶囦唤閰嶇疆宸插姞瀵嗕繚瀛橈紱SQLite 涓绘暟鎹簱鍙婄洃鎺ф祦绋嬫湭鏀瑰彉銆�", "success")
            except Exception as exc:
                flash("閰嶇疆淇濆瓨澶辫触锛�" + str(exc)[:180], "error")
            return redirect(url_for("settings"))
        if action == "mysql_test":
            config = mysql_backup_config()
            try:
                result = mysql_backup.test_connection(config)
                flash("MySQL 杩炴帴鎴愬姛锛�%s锛屾湇鍔″櫒鐗堟湰 %s锛�" % (result["driver"], result["version"]), "success")
            except Exception as exc:
                log.warning("MySQL backup connection test failed: %s", exc)
                flash("MySQL 杩炴帴娴嬭瘯澶辫触锛�" + str(exc)[:220], "error")
            return redirect(url_for("settings"))
        if action == "mysql_backup":
            config = mysql_backup_config()
            try:
                with db() as con:
                    result = mysql_backup.create_backup(config, con, config.get("retention", 14))
                flash("MySQL 澶囦唤鎴愬姛锛�%s锛涘叡澶囦唤 %s 鏉¤褰曪紙涓嶅惈鍘嗗彶妫€娴嬭褰曪級銆�" % (result["backup_id"][:8], sum(result["counts"].values())), "success")
            except Exception as exc:
                log.exception("Manual MySQL backup failed")
                flash("MySQL 澶囦唤澶辫触锛�" + str(exc)[:220], "error")
            return redirect(url_for("settings"))
        if action == "mysql_restore":
            backup_id = request.form.get("backup_id", "").strip()
            config = mysql_backup_config()
            try:
                if not backup_id:
                    raise ValueError("璇峰厛閫夋嫨澶囦唤璁板綍")
                safety = DB_PATH + ".mysql-restore-safety"
                with db() as con:
                    result = mysql_backup.restore_backup(config, con, backup_id, safety)
                flash("MySQL 澶囦唤鎭㈠鎴愬姛銆傛仮澶嶅墠 SQLite 瀹夊叏蹇収锛�%s" % os.path.basename(safety), "success")
            except Exception as exc:
                log.exception("MySQL backup restore failed")
                flash("MySQL 鎭㈠澶辫触锛�" + str(exc)[:220], "error")
            return redirect(url_for("settings"))
        if action == "password":
            new_password = request.form.get("new_password", "")
            if new_password:
                if len(new_password) < 10:
                    flash("鏂板瘑鐮佽嚦灏戦渶瑕� 10 涓瓧绗�", "error")
                else:
                    with db() as con:
                        con.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new_password), session["user_id"]))
                    flash("绠＄悊鍛樺瘑鐮佸凡鏇存柊", "success")
                    return redirect(url_for("settings"))
    token, chat_id, enabled, down, recovery = telegram_config()
    with db() as con:
        configured_token = con.execute("SELECT 1 FROM app_settings WHERE key='telegram_token_enc'").fetchone()
        configured_chat = con.execute("SELECT 1 FROM app_settings WHERE key='telegram_chat_id'").fetchone()
    mysql_cfg = mysql_backup_config()
    mysql_backups = []
    mysql_backup_history_error = ""
    if _mysql_backup_is_configured(mysql_cfg):
        try:
            mysql_backups = mysql_backup.list_backups(mysql_cfg, 20)
            for backup_item in mysql_backups:
                backup_item["created_at_text"] = format_time(backup_item["created_at"])
        except Exception as exc:
            mysql_backup_history_error = str(exc)[:180]
    return render_template("settings.html", telegram_configured=bool(configured_token or TELEGRAM_BOT_TOKEN),
                           telegram_chat_configured=bool(configured_chat or TELEGRAM_CHAT_ID), telegram_enabled=enabled,
                           telegram_down=down, telegram_recovery=recovery, region_agent_ready=bool(REGION_AGENT_TOKEN),
                           mysql_cfg=mysql_cfg, mysql_password_configured=bool(mysql_cfg.get("password")),
                           mysql_backups=mysql_backups, mysql_backup_history_error=mysql_backup_history_error)


@app.route("/settings/telegram/test", methods=["POST"])
@login_required
def telegram_test():
    token, chat_id, enabled, _, _ = telegram_config()
    if not token or not chat_id:
        flash("璇峰厛濉啓 Bot Token 鍜� Chat ID", "error")
    else:
        try:
            response = requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                json={"chat_id":chat_id,"text":"PyMonitor Tech 4.1锛歍elegram 娴嬭瘯娑堟伅鍙戦€佹垚鍔熴€�","disable_web_page_preview":True}, timeout=10)
            response.raise_for_status()
            if not response.json().get("ok"):
                raise RuntimeError("Telegram API 杩斿洖澶辫触")
            flash("娴嬭瘯娑堟伅鍙戦€佹垚鍔�", "success")
        except Exception as exc:
            log.warning("Telegram test failed: %s", exc)
            flash("娴嬭瘯鍙戦€佸け璐ワ紝璇锋鏌� Token銆丆hat ID 鍜岀綉缁滆繛鎺�", "error")
    return redirect(url_for("settings"))


@app.route("/backup.json")
@login_required
def backup_json():
    def generate():
        with db() as con:
            yield '{"format":"pymonitor-json-backup","version":1,"created_at":%d' % utc_now()
            for table in ("users", "groups", "monitors", "checks", "incidents", "app_settings", "region_checks", "region_agents"):
                yield ',"%s":[' % table
                cursor = con.execute(f"SELECT * FROM {table}")
                first = True
                while True:
                    rows = cursor.fetchmany(200)
                    if not rows:
                        break
                    for row in rows:
                        if not first: yield ","
                        first = False
                        yield json.dumps(dict(row), ensure_ascii=False, separators=(",", ":"))
                yield "]"
            yield "}"
    return Response(stream_with_context(generate()), mimetype="application/json",
                    headers={"Content-Disposition":"attachment; filename=pymonitor-backup.json", "Cache-Control":"no-store"})


@app.route("/restore", methods=["POST"])
@login_required
def restore_json():
    upload = request.files.get("backup_file")
    if not upload or not upload.filename.lower().endswith(".json"):
        flash("璇烽€夋嫨 JSON 澶囦唤鏂囦欢", "error"); return redirect(url_for("settings"))
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(prefix="pymonitor-restore-", suffix=".json", delete=False) as tmp:
            temp_path = tmp.name
            total = 0
            while True:
                chunk = upload.stream.read(65536)
                if not chunk: break
                total += len(chunk)
                if total > 64 * 1024 * 1024: raise ValueError("澶囦唤鏂囦欢瓒呰繃 64 MB 闄愬埗")
                tmp.write(chunk)
        meta = {}
        with open(temp_path, "rb") as f:
            for prefix, event, value in ijson.parse(f):
                if prefix in ("format", "version") and event in ("string", "number"):
                    meta[prefix] = value
                if prefix == "users.item": break
        # Validate the envelope without loading database arrays into memory.
        if meta.get("format") != "pymonitor-json-backup" or int(meta.get("version", 0)) != 1:
            raise ValueError("澶囦唤鏍煎紡鎴栫増鏈笉鍙楁敮鎸�")
        required = ("users", "groups", "monitors", "checks", "incidents", "app_settings", "region_checks", "region_agents")
        found_arrays = set()
        with open(temp_path, "rb") as f:
            for prefix, event, value in ijson.parse(f):
                if event == "start_array" and prefix in required:
                    found_arrays.add(prefix)
        if found_arrays != set(required):
            raise ValueError("澶囦唤鏂囦欢缂哄皯蹇呰鐨勬暟鎹〃")
        safety = DB_PATH + ".restore-safety"
        with db() as con:
            con.execute("PRAGMA wal_checkpoint(FULL)")
            dest = sqlite3.connect(safety)
            con.backup(dest); dest.close()
            con.execute("PRAGMA foreign_keys=OFF")
            con.execute("BEGIN IMMEDIATE")
            for table in ("region_checks", "checks", "incidents", "monitors", "groups", "users", "app_settings", "region_agents"):
                con.execute(f"DELETE FROM {table}")
            allowed = {
                "users":{"id","username","password_hash","created_at"},
                "groups":{"id","name","sort_order","created_at"},
                "monitors":{"id","name","url","monitor_type","interval_seconds","timeout_seconds","timezone","enabled","created_at","group_id"},
                "checks":{"id","monitor_id","checked_at","status","response_time","status_code","message"},
                "incidents":{"id","monitor_id","started_at","ended_at","status","reason"},
                "app_settings":{"key","value"},
                "region_checks":{"id","region","monitor_id","checked_at","status","response_time","status_code","message"},
                "region_agents":{"region","last_seen","agent_version"}}
            for table in required:
                with open(temp_path, "rb") as f:
                    for item in ijson.items(f, table + ".item"):
                        if not isinstance(item, dict) or not set(item).issubset(allowed[table]):
                            raise ValueError("澶囦唤鏁版嵁瀛楁寮傚父锛�" + table)
                        cols = list(item.keys())
                        if not cols: continue
                        # ijson returns JSON fractional numbers as Decimal by default;
                        # sqlite3 cannot bind Decimal directly. Convert recursively to
                        # native SQLite-compatible scalar values before insertion.
                        def sqlite_value(value):
                            if isinstance(value, Decimal):
                                return int(value) if value == value.to_integral_value() else float(value)
                            if isinstance(value, list):
                                return [sqlite_value(v) for v in value]
                            if isinstance(value, dict):
                                return {k: sqlite_value(v) for k, v in value.items()}
                            return value
                        con.execute(f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' for _ in cols)})", [sqlite_value(item[k]) for k in cols])
            con.commit()
            con.execute("PRAGMA foreign_keys=ON")
        flash("鏁版嵁鎭㈠鎴愬姛銆傚綋鍓嶆暟鎹簱鎭㈠鍓嶅揩鐓у凡淇濆瓨鍦ㄦ湇鍔″櫒瀹夊叏鍥炴粴鏂囦欢涓€�", "success")
    except Exception as exc:
        log.exception("JSON restore failed")
        try:
            if 'safety' in locals() and os.path.exists(safety):
                restore_conn = sqlite3.connect(DB_PATH)
                source = sqlite3.connect(safety); source.backup(restore_conn); source.close(); restore_conn.close()
        except Exception: log.exception("Restore rollback failed")
        flash("鎭㈠澶辫触锛屾暟鎹簱宸插皾璇曞洖婊氾細" + str(exc)[:180], "error")
    finally:
        if temp_path and os.path.exists(temp_path): os.unlink(temp_path)
    return redirect(url_for("settings"))


@app.route("/api/region/jobs")
def region_jobs():
    if not REGION_AGENT_TOKEN or request.headers.get("Authorization") != "Bearer " + REGION_AGENT_TOKEN:
        abort(401)
    region = request.args.get("region", "")
    if region not in REGIONS: abort(400)
    with db() as con:
        monitors = con.execute("SELECT id,name,url,timeout_seconds FROM monitors WHERE enabled=1 AND monitor_type IN ('http','https') ORDER BY id").fetchall()
        con.execute("INSERT OR REPLACE INTO region_agents(region,last_seen,agent_version) VALUES(?,?,?)", (region,utc_now(),request.args.get("version","1")))
    return jsonify({"region":region,"jobs":[dict(r) for r in monitors],"server_time":utc_now()})


@app.route("/api/region/result", methods=["POST"])
def region_result():
    if not REGION_AGENT_TOKEN or request.headers.get("Authorization") != "Bearer " + REGION_AGENT_TOKEN:
        abort(401)
    data = request.get_json(silent=True) or {}
    region = data.get("region")
    results = data.get("results", [])
    if region not in REGIONS or not isinstance(results,list) or len(results)>500: abort(400)
    now = utc_now()
    with db() as con:
        con.execute("INSERT OR REPLACE INTO region_agents(region,last_seen,agent_version) VALUES(?,?,?)", (region,now,str(data.get("agent_version","1"))[:40]))
        for item in results:
            try:
                mid=int(item["monitor_id"]); status=item["status"]
                if status not in ("up","down"): continue
                exists=con.execute("SELECT 1 FROM monitors WHERE id=? AND enabled=1",(mid,)).fetchone()
                if not exists: continue
                con.execute("INSERT INTO region_checks(region,monitor_id,checked_at,status,response_time,status_code,message) VALUES(?,?,?,?,?,?,?)",
                    (region,mid,now,status,float(item["response_time"]) if item.get("response_time") is not None else None,
                     int(item["status_code"]) if item.get("status_code") else None,str(item.get("message",""))[:200]))
            except (KeyError,TypeError,ValueError): continue
    return jsonify({"ok":True,"received":len(results)})


@app.route("/agent.py")
def download_agent():
    return Response(open(os.path.join(BASE_DIR,"region_agent.py"),encoding="utf-8").read(),mimetype="text/x-python",
                    headers={"Content-Disposition":"attachment; filename=pymonitor-region-agent.py"})


@app.route("/api/monitors/<int:monitor_id>/history")
@login_required
def api_history(monitor_id):
    period = request.args.get("period", "24h")
    seconds = {"1h":3600,"24h":86400,"7d":604800,"30d":2592000}.get(period,86400)
    with db() as con:
        rows = con.execute("""SELECT checked_at,status,response_time,status_code FROM checks
                              WHERE monitor_id=? AND checked_at>=? ORDER BY checked_at ASC""",
                           (monitor_id,utc_now()-seconds)).fetchall()
    return jsonify([dict(r) for r in rows])


init_db()
start_scheduler()
