"""Bakong KHQR Backend API Server + Admin Revenue Dashboard for KNA Tool.

Zero third-party dependencies required (uses Python stdlib: http.server, sqlite3, urllib, hashlib).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlparse
from urllib.request import Request, urlopen

BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = BASE_DIR / "bakong_config.json"
PRODUCTS_JSON_PATH = BASE_DIR / "kna_products.json"
DB_PATH = Path(os.environ.get("BAKONG_DB_PATH", "").strip() or (BASE_DIR / "bakong_orders.db"))

DEFAULT_ACCOUNT_ID = "ouch_putthearak@bkrt"
DEFAULT_MERCHANT_NAME = "Ouch Putthearak"
DEFAULT_MERCHANT_CITY = "Phnom Penh"
DEFAULT_CURRENCY = "KHR"
BAKONG_CHECK_MD5_URL = "https://api-bakong.nbc.gov.kh/v1/check_transaction_by_md5"

PLAN_DAYS: dict[str, int] = {
    "month_1": 30,
    "month_3": 90,
    "year_1": 365,
    "lifetime": 36500,
}

_DB_LOCK = threading.Lock()


def load_or_init_config() -> dict[str, str]:
    """Load bakong_config.json or create it with defaults and generated secrets."""
    cfg: dict[str, str] = {}
    if CONFIG_PATH.is_file():
        try:
            loaded = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cfg = {str(k): str(v) for k, v in loaded.items()}
        except (OSError, ValueError):
            cfg = {}

    changed = False
    defaults = {
        "bakong_account_id": DEFAULT_ACCOUNT_ID,
        "merchant_name": DEFAULT_MERCHANT_NAME,
        "merchant_city": DEFAULT_MERCHANT_CITY,
        "currency": DEFAULT_CURRENCY,
        "bakong_token": "",
        "host": "0.0.0.0",
        "port": "8787",
        "admin_secret": secrets.token_urlsafe(18),
        "license_hmac_secret": secrets.token_hex(24),
    }
    for k, v in defaults.items():
        if k not in cfg or (k in ("admin_secret", "license_hmac_secret") and not cfg[k]):
            cfg[k] = v
            changed = True

    if changed or not CONFIG_PATH.is_file():
        CONFIG_PATH.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")

    # Environment variables override file values when provided
    for env_k, cfg_k in (
        ("BAKONG_TOKEN", "bakong_token"),
        ("BAKONG_ACCOUNT_ID", "bakong_account_id"),
        ("MERCHANT_NAME", "merchant_name"),
        ("ADMIN_SECRET", "admin_secret"),
        ("PORT", "port"),
        ("BAKONG_API_PORT", "port"),
    ):
        val = os.environ.get(env_k, "").strip()
        if val:
            cfg[cfg_k] = val
    return cfg


def _translate_pg_sql(sql: str) -> str:
    """Translate SQLite-style placeholders/INSERT OR IGNORE into PostgreSQL syntax."""
    out = sql.replace("?", "%s")
    if "INSERT OR IGNORE INTO active_devices" in out:
        out = out.replace("INSERT OR IGNORE INTO active_devices", "INSERT INTO active_devices")
        out = out.rstrip().rstrip(";") + " ON CONFLICT (hwid) DO NOTHING"
    return out


class _PgCompatConn:
    """Minimal sqlite3.Connection-compatible wrapper over psycopg2 RealDictCursor."""

    def __init__(self, pg_conn, cursor_cls) -> None:
        self._conn = pg_conn
        self._cursor_cls = cursor_cls
        self.row_factory = None

    def execute(self, sql: str, params: tuple = ()):
        cur = self._conn.cursor(cursor_factory=self._cursor_cls)
        cur.execute(_translate_pg_sql(sql), params)
        return cur

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def _connect_db(db_path: Path = DB_PATH):
    """Connect to PostgreSQL when DATABASE_URL is set, otherwise local SQLite."""
    db_url = os.environ.get("DATABASE_URL", "").strip()
    if db_url.startswith(("postgres://", "postgresql://")):
        import psycopg2
        from psycopg2.extras import RealDictCursor

        pg_conn = psycopg2.connect(db_url)
        return _PgCompatConn(pg_conn, RealDictCursor)
    return sqlite3.connect(db_path)


def init_db(db_path: Path = DB_PATH) -> None:
    with _DB_LOCK:
        conn = _connect_db(db_path)
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS orders (
                    order_id TEXT PRIMARY KEY,
                    plan_id TEXT NOT NULL,
                    amount_khr INTEGER NOT NULL,
                    hwid TEXT NOT NULL,
                    qr_payload TEXT NOT NULL,
                    md5_hash TEXT NOT NULL,
                    status TEXT NOT NULL,
                    license_key TEXT DEFAULT '',
                    bakong_tx_hash TEXT DEFAULT '',
                    extend_from_exp TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    paid_at TEXT DEFAULT ''
                )
                """
            )
            try:
                if isinstance(conn, _PgCompatConn):
                    conn.execute("ALTER TABLE orders ADD COLUMN IF NOT EXISTS extend_from_exp TEXT DEFAULT ''")
                else:
                    conn.execute("ALTER TABLE orders ADD COLUMN extend_from_exp TEXT DEFAULT ''")
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS trials (
                    hwid TEXT PRIMARY KEY,
                    exp TEXT NOT NULL,
                    license_key TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS active_devices (
                    hwid TEXT PRIMARY KEY,
                    license_mode TEXT NOT NULL DEFAULT 'unlicensed',
                    app_version TEXT NOT NULL DEFAULT '',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL
                )
                """
            )
            # Backfill legacy users from existing PAID orders and Trial activations (keep live heartbeats intact)
            conn.execute(
                """
                INSERT OR IGNORE INTO active_devices (hwid, license_mode, app_version, first_seen, last_seen)
                SELECT UPPER(TRIM(hwid)), 'key', 'legacy', MIN(COALESCE(NULLIF(paid_at, ''), created_at)), MAX(COALESCE(NULLIF(paid_at, ''), created_at))
                FROM orders
                WHERE status = 'PAID' AND TRIM(hwid) != ''
                GROUP BY UPPER(TRIM(hwid))
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO active_devices (hwid, license_mode, app_version, first_seen, last_seen)
                SELECT UPPER(TRIM(hwid)), 'trial', 'legacy', created_at, created_at
                FROM trials
                WHERE TRIM(hwid) != ''
                """
            )
            conn.commit()
        finally:
            conn.close()


def _tlv(tag: str, value: str) -> str:
    encoded_len = len(value.encode("utf-8"))
    return f"{tag}{encoded_len:02d}{value}"


def _crc16_ccitt(payload: str) -> str:
    crc = 0xFFFF
    for b in payload.encode("utf-8"):
        crc ^= b << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return f"{crc:04X}"


def generate_bakong_khqr(
    *,
    bakong_account_id: str,
    merchant_name: str,
    amount_khr: int,
    bill_number: str,
    merchant_city: str = DEFAULT_MERCHANT_CITY,
    expire_minutes: int = 15,
) -> tuple[str, str]:
    """Generate a dynamic Bakong KHQR (KHR) payload and its MD5 hash."""
    try:
        from bakong_khqr import KHQR  # type: ignore

        khqr = KHQR("kna-tool")
        full_qr = khqr.create_qr(
            bank_account=bakong_account_id.strip(),
            merchant_name=merchant_name.strip()[:25],
            merchant_city=merchant_city.strip()[:15],
            amount=int(amount_khr),
            currency="KHR",
            store_label="KNA-Tool",
            phone_number="",
            bill_number=bill_number[:25],
            terminal_label="KNA-Tool",
            static=False,
        )
        return full_qr, hashlib.md5(full_qr.encode("utf-8")).hexdigest()
    except Exception:
        pass

    now_ms = int(time.time() * 1000)
    exp_ms = now_ms + (expire_minutes * 60 * 1000)

    tag29 = _tlv("00", bakong_account_id.strip())
    tag62 = _tlv("03", "KNA-Tool") + _tlv("01", bill_number[:25]) + _tlv("07", "KNA-Tool")
    tag99 = _tlv("00", str(now_ms)) + _tlv("01", str(exp_ms))

    body = "".join(
        [
            _tlv("00", "01"),
            _tlv("01", "12"),
            _tlv("29", tag29),
            _tlv("52", "5999"),
            _tlv("53", "116"),  # KHR
            _tlv("54", str(int(amount_khr))),
            _tlv("58", "KH"),
            _tlv("59", merchant_name.strip()[:25]),
            _tlv("60", merchant_city.strip()[:15]),
            _tlv("62", tag62),
            _tlv("99", tag99),
            "6304",
        ]
    )
    full_qr = body + _crc16_ccitt(body)
    md5_hash = hashlib.md5(full_qr.encode("utf-8")).hexdigest()
    return full_qr, md5_hash


def issue_license_key(plan_id: str, hwid: str, hmac_secret: str, extend_from_exp: str = "") -> str:
    days = PLAN_DAYS.get(plan_id, 30)
    base_date = datetime.now(timezone.utc).date()
    ext_clean = (extend_from_exp or "").strip()
    if len(ext_clean) == 8 and ext_clean.isdigit():
        try:
            ext_date = datetime.strptime(ext_clean, "%Y%m%d").date()
            if ext_date > base_date:
                base_date = ext_date
        except ValueError:
            pass
    exp = (base_date + timedelta(days=days)).strftime("%Y%m%d")
    plan_tag = plan_id.upper().replace("_", "")
    msg = f"KNA|{plan_tag}|{hwid}|{exp}".encode("utf-8")
    sig = hmac.new(hmac_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:10].upper()
    return f"KNA-{plan_tag}-{exp}-{sig}"


def verify_license_key(key: str, hwid: str, hmac_secret: str) -> tuple[bool, str, str, str]:
    """Verify HMAC signature and expiry for a paid KNA license key."""
    parts = (key or "").strip().upper().split("-")
    if len(parts) != 4 or parts[0] != "KNA":
        return False, "INVALID", "", "Invalid license key format."
    _, plan_tag, exp, sig = parts
    if len(exp) != 8 or not exp.isdigit():
        return False, "INVALID", "", "Invalid expiration date in license key."
    msg = f"KNA|{plan_tag}|{hwid.strip().upper()}|{exp}".encode("utf-8")
    expected_sig = hmac.new(hmac_secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()[:10].upper()
    if not hmac.compare_digest(sig, expected_sig):
        return False, "INVALID", exp, "License key does not match this PC (HWID mismatch or invalid key)."
    today_str = datetime.now(timezone.utc).strftime("%Y%m%d")
    if today_str > exp:
        return False, "EXPIRED", exp, "License key has expired. Please renew."
    return True, "ACTIVE", exp, f"License active ({plan_tag}, expires {exp})."


def check_bakong_md5(md5_hash: str, bakong_token: str) -> tuple[bool, str, str]:
    """Query Bakong Open API check_transaction_by_md5. Returns (paid, tx_hash, message)."""
    token = (bakong_token or "").strip()
    if not token:
        return False, "", "Bakong Token not configured on server (bakong_config.json)."

    req = Request(
        BAKONG_CHECK_MD5_URL,
        data=json.dumps({"md5": md5_hash}).encode("utf-8"),
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "KNA-Bakong-Server/1.0",
        },
    )
    try:
        with urlopen(req, timeout=10.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        if isinstance(data, dict) and data.get("responseCode") == 0 and data.get("data"):
            tx_data = data["data"] if isinstance(data["data"], dict) else {}
            tx_hash = str(tx_data.get("hash") or tx_data.get("externalRef") or md5_hash)
            return True, tx_hash, "Payment confirmed via Bakong!"
        msg = str(data.get("responseMessage") or "Waiting for payment...") if isinstance(data, dict) else "Waiting..."
        return False, "", msg
    except (HTTPError, URLError, TimeoutError, ValueError, OSError) as exc:
        return False, "", f"Bakong API check pending ({exc})"


def get_admin_summary(db_path: Path = DB_PATH) -> dict[str, object]:
    """Return total KHR revenue and paid order statistics (Admin only)."""
    today_prefix = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with _DB_LOCK:
        conn = _connect_db(db_path)
        conn.row_factory = sqlite3.Row
        try:
            row_tot = conn.execute(
                "SELECT COUNT(*) AS cnt, COALESCE(SUM(amount_khr), 0) AS total_khr FROM orders WHERE status = 'PAID'"
            ).fetchone()
            row_today = conn.execute(
                "SELECT COUNT(*) AS cnt, COALESCE(SUM(amount_khr), 0) AS total_khr "
                "FROM orders WHERE status = 'PAID' AND paid_at LIKE ?",
                (f"{today_prefix}%",),
            ).fetchone()
            by_plan_rows = conn.execute(
                "SELECT plan_id, COUNT(*) AS cnt, COALESCE(SUM(amount_khr), 0) AS total_khr "
                "FROM orders WHERE status = 'PAID' GROUP BY plan_id ORDER BY total_khr DESC"
            ).fetchall()
            recent_rows = conn.execute(
                "SELECT order_id, plan_id, amount_khr, hwid, license_key, paid_at "
                "FROM orders WHERE status = 'PAID' ORDER BY paid_at DESC LIMIT 50"
            ).fetchall()

            online_cutoff = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
            row_users = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_users,
                    SUM(CASE WHEN last_seen >= ? THEN 1 ELSE 0 END) AS online_now,
                    SUM(CASE WHEN last_seen LIKE ? THEN 1 ELSE 0 END) AS active_today,
                    SUM(CASE WHEN license_mode = 'key' THEN 1 ELSE 0 END) AS key_users,
                    SUM(CASE WHEN license_mode = 'key' AND last_seen >= ? THEN 1 ELSE 0 END) AS online_key,
                    SUM(CASE WHEN license_mode = 'trial' THEN 1 ELSE 0 END) AS trial_users,
                    SUM(CASE WHEN license_mode = 'trial' AND last_seen >= ? THEN 1 ELSE 0 END) AS online_trial,
                    SUM(CASE WHEN license_mode = 'nokey' THEN 1 ELSE 0 END) AS nokey_users
                FROM active_devices
                """,
                (online_cutoff, f"{today_prefix}%", online_cutoff, online_cutoff),
            ).fetchone()
            ver_rows = conn.execute(
                "SELECT app_version, COUNT(*) AS cnt FROM active_devices GROUP BY app_version ORDER BY cnt DESC"
            ).fetchall()
        finally:
            conn.close()

    return {
        "currency": DEFAULT_CURRENCY,
        "total_paid_orders": int(row_tot["cnt"] if row_tot else 0),
        "total_revenue_khr": int(row_tot["total_khr"] if row_tot else 0),
        "today_paid_orders": int(row_today["cnt"] if row_today else 0),
        "today_revenue_khr": int(row_today["total_khr"] if row_today else 0),
        "total_users": int((row_users["total_users"] if row_users else 0) or 0),
        "online_now_users": int((row_users["online_now"] if row_users else 0) or 0),
        "active_today_users": int((row_users["active_today"] if row_users else 0) or 0),
        "active_key_users": int((row_users["key_users"] if row_users else 0) or 0),
        "online_key_users": int((row_users["online_key"] if row_users else 0) or 0),
        "active_trial_users": int((row_users["trial_users"] if row_users else 0) or 0),
        "online_trial_users": int((row_users["online_trial"] if row_users else 0) or 0),
        "nokey_users": int((row_users["nokey_users"] if row_users else 0) or 0),
        "by_version": [
            {"version": r["app_version"] or "unknown", "count": int(r["cnt"])}
            for r in ver_rows
        ],
        "by_plan": [
            {"plan_id": r["plan_id"], "count": int(r["cnt"]), "total_khr": int(r["total_khr"])}
            for r in by_plan_rows
        ],
        "recent_paid_orders": [dict(r) for r in recent_rows],
    }


def render_admin_html(summary: dict[str, object]) -> str:
    total_khr = f"{int(summary['total_revenue_khr']):,} ៛"
    today_khr = f"{int(summary['today_revenue_khr']):,} ៛"
    ver_badges = " ".join(
        f"<span style='background:#18263b;padding:4px 10px;border-radius:999px;font-size:12px;margin-right:6px'>"
        f"{v['version']}: <b>{v['count']}</b></span>"
        for v in summary.get("by_version", [])  # type: ignore[union-attr]
    ) or "<span style='color:#94a3b8'>No heartbeat data yet</span>"
    rows_html = "".join(
        f"<tr><td>{o['paid_at']}</td><td>{o['order_id']}</td><td>{o['plan_id']}</td>"
        f"<td>{int(o['amount_khr']):,} ៛</td><td>{o['hwid']}</td><td><code>{o['license_key']}</code></td></tr>"
        for o in summary.get("recent_paid_orders", [])  # type: ignore[union-attr]
    ) or "<tr><td colspan='6' style='text-align:center;color:#94a3b8'>No paid orders yet</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>KNA Admin — Bakong Revenue & Users Dashboard</title>
<style>
  body {{ font-family: Segoe UI, sans-serif; background: #0d1420; color: #f1f5f9; margin: 28px; }}
  .cards {{ display: flex; gap: 16px; margin-bottom: 18px; flex-wrap: wrap; }}
  .card {{ background: #131e2e; border: 1px solid #23324a; border-radius: 12px; padding: 18px 22px; min-width: 210px; }}
  .label {{ color: #94a3b8; font-size: 13px; }}
  .sub {{ color: #94a3b8; font-size: 12px; margin-top: 4px; }}
  .val {{ font-size: 28px; font-weight: 700; color: #22c55e; margin-top: 6px; }}
  .issue-box {{ background: #131e2e; border: 1px solid #23324a; border-radius: 12px; padding: 16px 20px; margin-bottom: 22px; display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }}
  .issue-box input, .issue-box select {{ background: #0d1420; color: #f1f5f9; border: 1px solid #334155; border-radius: 8px; padding: 8px 12px; font-size: 13px; }}
  .issue-box button {{ background: #2563eb; color: #fff; border: none; border-radius: 8px; padding: 8px 16px; font-size: 13px; font-weight: 600; cursor: pointer; }}
  .issue-box button:hover {{ background: #1d4ed8; }}
  table {{ width: 100%; border-collapse: collapse; background: #131e2e; border-radius: 10px; overflow: hidden; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #1e293b; text-align: left; font-size: 13px; }}
  th {{ background: #18263b; color: #cbd5e1; }}
</style></head><body>
<h2>KNA Tool — Admin Private Dashboard</h2>
<div class="cards">
  <div class="card"><div class="label">Total Tool Users (PCs)</div><div class="val" style="color:#a78bfa">{summary.get('total_users', 0)}</div><div class="sub">Today: {summary.get('active_today_users', 0)} • Online (10m): {summary.get('online_now_users', 0)}</div></div>
  <div class="card"><div class="label">Using License Key</div><div class="val" style="color:#22c55e">{summary.get('active_key_users', 0)}</div><div class="sub">Online now: {summary.get('online_key_users', 0)}</div></div>
  <div class="card"><div class="label">Using Free Trial</div><div class="val" style="color:#f59e0b">{summary.get('active_trial_users', 0)}</div><div class="sub">Online now: {summary.get('online_trial_users', 0)}</div></div>
  <div class="card"><div class="label">No Key / Admin</div><div class="val" style="color:#94a3b8">{summary.get('nokey_users', 0)}</div><div class="sub">&nbsp;</div></div>
</div>
<div style="margin-bottom:22px">{ver_badges}</div>
<div class="issue-box">
  <strong style="font-size:14px;color:#38bdf8">Manual Issue Key:</strong>
  <input id="mHwid" placeholder="Enter User HWID (e.g. C949C1B1D1C7A194)" style="min-width:240px;text-transform:uppercase" />
  <select id="mPlan">
    <option value="month_1">1 Month (30 Days)</option>
    <option value="month_3">3 Months (90 Days)</option>
    <option value="year_1">1 Year (365 Days)</option>
    <option value="lifetime">Lifetime (Unlimited)</option>
  </select>
  <button type="button" onclick="issueKey()">Generate Key</button>
  <input id="mOutKey" readonly placeholder="Generated key will appear here..." style="min-width:290px;color:#22c55e;font-family:monospace" />
  <button type="button" style="background:#334155" onclick="copyKey()">Copy</button>
</div>
<script>
async function issueKey() {{
  const hwid = document.getElementById('mHwid').value.trim().toUpperCase();
  const plan = document.getElementById('mPlan').value;
  if (!hwid) {{ alert('Please enter HWID'); return; }}
  const sec = new URLSearchParams(window.location.search).get('secret') || '';
  const r = await fetch('/api/admin/generate-key?secret=' + encodeURIComponent(sec) + '&plan_id=' + encodeURIComponent(plan) + '&hwid=' + encodeURIComponent(hwid));
  const d = await r.json();
  if (d.license_key) {{ document.getElementById('mOutKey').value = d.license_key; }}
  else {{ alert(d.error || 'Failed to generate key'); }}
}}
function copyKey() {{
  const el = document.getElementById('mOutKey');
  if (!el.value) return;
  el.select();
  navigator.clipboard.writeText(el.value);
}}
</script>
<div class="cards">
  <div class="card"><div class="label">Total Revenue (KHR)</div><div class="val">{total_khr}</div></div>
  <div class="card"><div class="label">Total Paid Orders</div><div class="val" style="color:#38bdf8">{summary['total_paid_orders']}</div></div>
  <div class="card"><div class="label">Today Revenue (KHR)</div><div class="val">{today_khr}</div></div>
  <div class="card"><div class="label">Today Paid Orders</div><div class="val" style="color:#38bdf8">{summary['today_paid_orders']}</div></div>
</div>
<table><thead><tr><th>Paid At (UTC)</th><th>Order ID</th><th>Plan</th><th>Amount</th><th>HWID</th><th>License Key</th></tr></thead>
<tbody>{rows_html}</tbody></table></body></html>"""


class BakongRequestHandler(BaseHTTPRequestHandler):
    server_version = "KNA-Bakong-API/1.0"

    def log_message(self, format: str, *args) -> None:
        return

    def _send_json(self, code: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, code: int, html_text: str) -> None:
        body = html_text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _is_admin(self, qs: dict[str, list[str]]) -> bool:
        cfg = self.server.app_cfg  # type: ignore[attr-defined]
        expected = cfg.get("admin_secret", "")
        hdr_sec = (self.headers.get("X-Admin-Secret") or "").strip()
        qry_sec = (qs.get("secret", [""])[0] or "").strip()
        provided = hdr_sec or qry_sec
        return bool(expected) and hmac.compare_digest(provided, expected)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path not in ("/api/khqr/create", "/api/license/verify", "/api/trial/activate", "/api/heartbeat"):
            self._send_json(404, {"error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace")
            data = json.loads(raw) if raw else {}
        except (ValueError, OSError):
            self._send_json(400, {"error": "Invalid JSON"})
            return

        if parsed.path == "/api/heartbeat":
            hwid = str(data.get("hwid") or "").strip().upper()
            if not hwid:
                self._send_json(400, {"ok": False})
                return
            lic_mode = str(data.get("license_mode") or "unlicensed").strip().lower()
            if lic_mode not in ("key", "trial", "nokey", "unlicensed"):
                lic_mode = "unlicensed"
            app_ver = str(data.get("app_version") or "").strip()[:32]
            now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            db_path = self.server.db_path  # type: ignore[attr-defined]
            with _DB_LOCK:
                conn = _connect_db(db_path)
                try:
                    conn.execute(
                        """
                        INSERT INTO active_devices (hwid, license_mode, app_version, first_seen, last_seen)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(hwid) DO UPDATE SET
                            license_mode = excluded.license_mode,
                            app_version = excluded.app_version,
                            last_seen = excluded.last_seen
                        """,
                        (hwid, lic_mode, app_ver, now_iso, now_iso),
                    )
                    conn.commit()
                finally:
                    conn.close()
            self._send_json(200, {"ok": True})
            return

        if parsed.path == "/api/trial/activate":
            hwid = str(data.get("hwid") or "").strip().upper()
            if not hwid:
                self._send_json(400, {"ok": False, "message": "hwid is required"})
                return
            db_path = self.server.db_path  # type: ignore[attr-defined]
            with _DB_LOCK:
                conn = _connect_db(db_path)
                conn.row_factory = sqlite3.Row
                try:
                    row = conn.execute("SELECT exp, license_key FROM trials WHERE hwid = ?", (hwid,)).fetchone()
                    if row is not None:
                        self._send_json(
                            200,
                            {
                                "ok": False,
                                "already_claimed": True,
                                "exp": row["exp"],
                                "key": row["license_key"],
                                "message": "Free Trial (3 Days) was already claimed on this PC.",
                            },
                        )
                        return
                    exp = (datetime.now(timezone.utc) + timedelta(days=3)).strftime("%Y%m%d")
                    sig = hashlib.sha256(f"KNA-TRIAL|{hwid}|{exp}".encode("utf-8")).hexdigest()[:8].upper()
                    key = f"KNA-TRIAL3D-{exp}-{sig}"
                    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                    conn.execute(
                        "INSERT INTO trials (hwid, exp, license_key, created_at) VALUES (?, ?, ?, ?)",
                        (hwid, exp, key, now_iso),
                    )
                    conn.commit()
                finally:
                    conn.close()
            self._send_json(200, {"ok": True, "already_claimed": False, "exp": exp, "key": key})
            return

        if parsed.path == "/api/license/verify":
            cfg = self.server.app_cfg  # type: ignore[attr-defined]
            key = str(data.get("key") or "").strip()
            hwid = str(data.get("hwid") or "").strip().upper()
            valid, status, exp, msg = verify_license_key(key, hwid, cfg["license_hmac_secret"])
            self._send_json(200, {"valid": valid, "status": status, "exp": exp, "message": msg})
            return

        plan_id = str(data.get("plan_id") or "").strip()
        amount_khr = int(data.get("amount_khr") or 0)
        hwid = str(data.get("hwid") or "").strip()
        extend_from_exp = str(data.get("extend_from_exp") or "").strip()
        if not plan_id or amount_khr <= 0 or not hwid:
            self._send_json(400, {"error": "plan_id, amount_khr, and hwid are required"})
            return

        cfg = self.server.app_cfg  # type: ignore[attr-defined]
        order_id = f"KNA{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}{secrets.token_hex(3).upper()}"
        qr_payload, md5_hash = generate_bakong_khqr(
            bakong_account_id=cfg["bakong_account_id"],
            merchant_name=cfg["merchant_name"],
            amount_khr=amount_khr,
            bill_number=order_id,
            merchant_city=cfg.get("merchant_city", DEFAULT_MERCHANT_CITY),
        )
        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        db_path = self.server.db_path  # type: ignore[attr-defined]
        with _DB_LOCK:
            conn = _connect_db(db_path)
            try:
                conn.execute(
                    "INSERT INTO orders (order_id, plan_id, amount_khr, hwid, qr_payload, md5_hash, status, extend_from_exp, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)",
                    (order_id, plan_id, amount_khr, hwid, qr_payload, md5_hash, extend_from_exp, now_iso),
                )
                conn.commit()
            finally:
                conn.close()

        self._send_json(
            200,
            {
                "order_id": order_id,
                "qr_payload": qr_payload,
                "status": "PENDING",
                "message": "Scan KHQR with Bakong / ABA / ACLEDA to pay.",
            },
        )

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        cfg = self.server.app_cfg  # type: ignore[attr-defined]
        db_path = self.server.db_path  # type: ignore[attr-defined]

        if parsed.path in ("/", "/health"):
            self._send_json(200, {"ok": True, "service": "kna-bakong-api"})
            return

        if parsed.path == "/api/products":
            try:
                if PRODUCTS_JSON_PATH.is_file():
                    data = json.loads(PRODUCTS_JSON_PATH.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        self._send_json(200, data)
                        return
            except (OSError, ValueError):
                pass
            self._send_json(200, {"products": []})
            return

        if parsed.path == "/api/khqr/status":
            order_id = (qs.get("order_id", [""])[0] or "").strip()
            if not order_id:
                self._send_json(400, {"status": "ERROR", "message": "Missing order_id"})
                return

            with _DB_LOCK:
                conn = _connect_db(db_path)
                conn.row_factory = sqlite3.Row
                try:
                    row = conn.execute("SELECT * FROM orders WHERE order_id = ?", (order_id,)).fetchone()
                finally:
                    conn.close()

            if row is None:
                self._send_json(404, {"status": "ERROR", "message": "Order not found"})
                return

            if row["status"] == "PAID":
                self._send_json(
                    200,
                    {
                        "status": "PAID",
                        "license_key": row["license_key"],
                        "message": "Payment confirmed! License key activated.",
                    },
                )
                return

            paid, tx_hash, msg = self.server.md5_checker(row["md5_hash"], cfg.get("bakong_token", ""))  # type: ignore[attr-defined]
            if paid:
                ext_exp = str(row["extend_from_exp"] or "") if "extend_from_exp" in row.keys() else ""
                license_key = issue_license_key(row["plan_id"], row["hwid"], cfg["license_hmac_secret"], extend_from_exp=ext_exp)
                paid_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                with _DB_LOCK:
                    conn = _connect_db(db_path)
                    try:
                        conn.execute(
                            "UPDATE orders SET status = 'PAID', license_key = ?, bakong_tx_hash = ?, paid_at = ? "
                            "WHERE order_id = ?",
                            (license_key, tx_hash, paid_iso, order_id),
                        )
                        conn.commit()
                    finally:
                        conn.close()
                self._send_json(
                    200,
                    {
                        "status": "PAID",
                        "license_key": license_key,
                        "message": "Payment confirmed! License key activated.",
                    },
                )
                return

            self._send_json(200, {"status": "PENDING", "license_key": "", "message": msg})
            return

        if parsed.path == "/api/admin/generate-key":
            if not self._is_admin(qs):
                self._send_json(403, {"error": "Forbidden (Admin only)"})
                return
            plan_id = (qs.get("plan_id", ["month_1"])[0] or "month_1").strip()
            hwid = (qs.get("hwid", [""])[0] or "").strip().upper()
            if not hwid:
                self._send_json(400, {"error": "hwid is required"})
                return
            cfg = self.server.app_cfg  # type: ignore[attr-defined]
            gen_key = issue_license_key(plan_id, hwid, cfg["license_hmac_secret"])
            self._send_json(200, {"plan_id": plan_id, "hwid": hwid, "license_key": gen_key})
            return

        if parsed.path == "/api/admin/summary":
            if not self._is_admin(qs):
                self._send_json(403, {"error": "Forbidden (Admin only)"})
                return
            self._send_json(200, get_admin_summary(db_path))
            return

        if parsed.path == "/admin":
            if not self._is_admin(qs):
                self._send_html(403, "<h3>403 Forbidden — Admin access only</h3>")
                return
            self._send_html(200, render_admin_html(get_admin_summary(db_path)))
            return

        self._send_json(404, {"error": "Not found"})


def create_server(
    host: str | None = None,
    port: int | None = None,
    *,
    db_path: Path = DB_PATH,
    cfg: dict[str, str] | None = None,
    md5_checker=check_bakong_md5,
) -> ThreadingHTTPServer:
    app_cfg = cfg or load_or_init_config()
    init_db(db_path)
    bind_host = host or app_cfg.get("host", "0.0.0.0")
    bind_port = int(port if port is not None else app_cfg.get("port", "8787"))
    srv = ThreadingHTTPServer((bind_host, bind_port), BakongRequestHandler)
    srv.app_cfg = app_cfg  # type: ignore[attr-defined]
    srv.db_path = db_path  # type: ignore[attr-defined]
    srv.md5_checker = md5_checker  # type: ignore[attr-defined]
    return srv


if __name__ == "__main__":
    config = load_or_init_config()
    port_num = int(config.get("port", "8787"))
    server = create_server(cfg=config)
    print(f"KNA Bakong API running on http://127.0.0.1:{port_num}")
    print(f"Account ID: {config['bakong_account_id']} | Merchant: {config['merchant_name']} ({config['currency']})")
    print(f"Admin Dashboard (Private): http://127.0.0.1:{port_num}/admin?secret={config['admin_secret']}")
    if not config.get("bakong_token"):
        print("[!] Put your Bakong Token in bakong_config.json ('bakong_token') or BAKONG_TOKEN env var.")
    server.serve_forever()
