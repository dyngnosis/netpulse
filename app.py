"""Netpulse — network uptime monitor.

Routes
------
GET  /                        dashboard
GET  /login                   login form
POST /login
GET  /logout
GET  /register                new-user form (admin-only after first user)
POST /register
GET  /hosts                   host list
GET  /hosts/add               add-host form
POST /hosts/add
GET  /hosts/<id>              host detail + history
GET  /hosts/<id>/edit
POST /hosts/<id>/edit
POST /hosts/<id>/delete
GET  /alerts                  alert rules + recent events
POST /alerts/add
POST /alerts/<id>/delete
GET  /settings                user settings
POST /settings/password       change password
POST /settings/token          regenerate API token
GET  /admin/users             user list (admin)
GET  /admin/audit             audit log (admin)
GET  /groups                  host group list
POST /group                   create a group
GET  /group/<name>            group dashboard
POST /host/<id>/assign-group  assign host to a group

API
---
POST /api/hosts/<id>/check           manual check trigger
GET  /api/hosts/<id>/metrics         time-series JSON
GET  /api/hosts/<id>/export          CSV download
POST /api/alerts/<id>/test           send test webhook
GET  /api/status                     all-hosts status JSON
POST /api/diagnostics/ping           ping a host
POST /api/diagnostics/traceroute     traceroute a host
GET  /api/diagnostics/dns            DNS lookup (record type param)
POST /api/diagnostics/http           HTTP probe
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import secrets
import sqlite3
import subprocess
import threading
from functools import wraps
from io import BytesIO, StringIO
from pathlib import Path

from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-change-in-production")

DATABASE = os.environ.get("DATABASE_PATH", "/data/netpulse.db")
EXPORT_DIR = os.environ.get("EXPORT_DIR", "/data/exports")


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE, detect_types=sqlite3.PARSE_DECLTYPES)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(exc: Exception | None) -> None:  # noqa: ARG001
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db() -> None:
    os.makedirs(os.path.dirname(DATABASE), exist_ok=True)
    os.makedirs(EXPORT_DIR, exist_ok=True)
    conn = sqlite3.connect(DATABASE)
    with app.open_resource("schema.sql") as f:
        conn.executescript(f.read().decode())
    # Seed default admin account and sample hosts on first run.
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        conn.execute(
            "INSERT INTO users (username, password_hash, email, role, api_token) "
            "VALUES (?, ?, ?, ?, ?)",
            ("admin", _hash("admin"), "admin@localhost", "admin", secrets.token_hex(32)),
        )
        sample_hosts = [
            ("google.com",  "Google Public DNS",   "Public resolver",       "icmp", 53,  30,  10),
            ("httpbin.org", "HTTPBin",             "HTTP test service",      "http", 80,  60,  10),
            ("github.com",  "GitHub",              "Code hosting",           "http", 443, 60,  10),
            ("1.1.1.1",     "Cloudflare DNS",      "Cloudflare resolver",    "icmp", 53,  30,  10),
        ]
        for row in sample_hosts:
            conn.execute(
                "INSERT INTO hosts (hostname, display_name, description, check_type, port, "
                "check_interval, timeout) VALUES (?, ?, ?, ?, ?, ?, ?)",
                row,
            )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Auth helpers
# ---------------------------------------------------------------------------


def _hash(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        # Session-based auth
        if "user_id" in session:
            user = get_db().execute(
                "SELECT * FROM users WHERE id = ?", (session["user_id"],)
            ).fetchone()
            if user:
                g.current_user = dict(user)
                return f(*args, **kwargs)
            session.clear()
        # Token-based auth (header or query param)
        token = request.headers.get("X-API-Token") or request.args.get("token")
        if token:
            user = get_db().execute(
                "SELECT * FROM users WHERE api_token = ?", (token,)
            ).fetchone()
            if user:
                g.current_user = dict(user)
                return f(*args, **kwargs)
        return redirect(url_for("login"))

    return decorated


def _audit(action: str, rtype: str | None = None, rid: int | None = None, details=None) -> None:
    uid = getattr(g, "current_user", {}).get("id")
    try:
        db = get_db()
        db.execute(
            "INSERT INTO audit_log (user_id, action, resource_type, resource_id, details, ip_address) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (uid, action, rtype, rid, json.dumps(details) if details else None, request.remote_addr),
        )
        db.commit()
    except Exception:
        pass


def _uptime_pct(db, host_id: int, hours: int) -> float | None:
    rows = db.execute(
        "SELECT status FROM check_results WHERE host_id = ? "
        "AND checked_at >= datetime('now', ? || ' hours')",
        (host_id, f"-{hours}"),
    ).fetchall()
    if not rows:
        return None
    return round(100.0 * sum(1 for r in rows if r["status"] == "up") / len(rows), 2)


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ? AND password_hash = ?",
            (username, _hash(password)),
        ).fetchone()
        if user:
            session["user_id"] = user["id"]
            get_db().execute(
                "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?", (user["id"],)
            )
            get_db().commit()
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    db = get_db()
    existing = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    current = getattr(g, "current_user", None)
    # After the initial setup, only admins may create accounts.
    if existing > 0 and (not current or current.get("role") != "admin"):
        flash("Registration is restricted. Ask an administrator to create your account.", "warning")
        return redirect(url_for("login"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email    = request.form.get("email", "").strip()
        role     = request.form.get("role", "viewer")

        if not username or not password:
            flash("Username and password are required.", "danger")
            return render_template("register.html", is_admin=bool(current))
        if not re.fullmatch(r"[a-zA-Z0-9_\-]{3,32}", username):
            flash("Username must be 3–32 characters: letters, digits, _ or -.", "danger")
            return render_template("register.html", is_admin=bool(current))
        if len(password) < 8:
            flash("Password must be at least 8 characters.", "danger")
            return render_template("register.html", is_admin=bool(current))
        if role not in ("admin", "viewer"):
            role = "viewer"

        try:
            db.execute(
                "INSERT INTO users (username, password_hash, email, role, api_token) "
                "VALUES (?, ?, ?, ?, ?)",
                (username, _hash(password), email, role, secrets.token_hex(32)),
            )
            db.commit()
        except sqlite3.IntegrityError:
            flash("Username already taken.", "danger")
            return render_template("register.html", is_admin=bool(current))

        flash(f"Account '{username}' created.", "success")
        return redirect(url_for("login") if not current else url_for("admin_users"))

    return render_template("register.html", is_admin=bool(current))


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------


@app.route("/")
@login_required
def dashboard():
    db = get_db()
    hosts = db.execute(
        """
        SELECT h.*,
               cr.status      AS last_status,
               cr.latency_ms  AS last_latency,
               cr.checked_at  AS last_check,
               cr.error_message AS last_error
        FROM hosts h
        LEFT JOIN check_results cr
               ON cr.id = (SELECT id FROM check_results
                           WHERE host_id = h.id
                           ORDER BY checked_at DESC LIMIT 1)
        WHERE h.is_active = 1
        ORDER BY h.display_name
        """
    ).fetchall()

    counts = {"total": len(hosts), "up": 0, "down": 0, "unknown": 0}
    for h in hosts:
        s = h["last_status"] or "unknown"
        counts[s if s in counts else "unknown"] += 1

    events = db.execute(
        """
        SELECT ae.*, h.display_name AS host_name
        FROM alert_events ae
        JOIN hosts h ON ae.host_id = h.id
        ORDER BY ae.triggered_at DESC LIMIT 20
        """
    ).fetchall()

    return render_template("dashboard.html", hosts=hosts, counts=counts, events=events)


# ---------------------------------------------------------------------------
# Host CRUD
# ---------------------------------------------------------------------------


@app.route("/hosts")
@login_required
def hosts():
    db = get_db()
    rows = db.execute(
        """
        SELECT h.*,
               cr.status     AS last_status,
               cr.latency_ms AS last_latency,
               cr.checked_at AS last_check
        FROM hosts h
        LEFT JOIN check_results cr
               ON cr.id = (SELECT id FROM check_results
                           WHERE host_id = h.id
                           ORDER BY checked_at DESC LIMIT 1)
        ORDER BY h.display_name
        """
    ).fetchall()
    return render_template("hosts.html", hosts=rows)


@app.route("/hosts/add", methods=["GET", "POST"])
@login_required
def add_host():
    if request.method == "POST":
        hostname     = request.form.get("hostname", "").strip()
        display_name = request.form.get("display_name", "").strip()
        description  = request.form.get("description", "").strip()
        check_type   = request.form.get("check_type", "http")
        tags         = request.form.get("tags", "").strip()

        if not hostname or not display_name:
            flash("Hostname and display name are required.", "danger")
            return render_template("add_host.html")
        if not re.fullmatch(r"[a-zA-Z0-9.\-]+", hostname):
            flash("Hostname may only contain letters, digits, dots and hyphens.", "danger")
            return render_template("add_host.html")
        if check_type not in ("http", "tcp", "icmp"):
            check_type = "http"

        try:
            port           = int(request.form.get("port", 80))
            check_interval = int(request.form.get("check_interval", 60))
            timeout        = int(request.form.get("timeout", 10))
        except ValueError:
            flash("Port, interval and timeout must be integers.", "danger")
            return render_template("add_host.html")

        db = get_db()
        db.execute(
            "INSERT INTO hosts (hostname, display_name, description, check_type, port, "
            "check_interval, timeout, tags, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (hostname, display_name, description, check_type, port,
             check_interval, timeout, tags, g.current_user["id"]),
        )
        db.commit()
        _audit("host.create", "host", None, {"hostname": hostname})
        flash(f"Host '{display_name}' added.", "success")
        return redirect(url_for("hosts"))

    return render_template("add_host.html")


@app.route("/hosts/<int:host_id>")
@login_required
def host_detail(host_id: int):
    db = get_db()
    host = db.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        abort(404)

    history = db.execute(
        "SELECT * FROM check_results WHERE host_id = ? ORDER BY checked_at DESC LIMIT 200",
        (host_id,),
    ).fetchall()

    alerts = db.execute(
        "SELECT * FROM alert_rules WHERE host_id = ? ORDER BY created_at DESC", (host_id,)
    ).fetchall()

    events = db.execute(
        """
        SELECT ae.*, ar.rule_type
        FROM alert_events ae
        LEFT JOIN alert_rules ar ON ae.rule_id = ar.id
        WHERE ae.host_id = ?
        ORDER BY ae.triggered_at DESC LIMIT 50
        """,
        (host_id,),
    ).fetchall()

    hosts_all = db.execute(
        "SELECT id, display_name FROM hosts WHERE is_active = 1 ORDER BY display_name"
    ).fetchall()

    all_groups = db.execute(
        "SELECT name FROM host_groups ORDER BY name"
    ).fetchall()

    return render_template(
        "host_detail.html",
        host=host,
        history=history,
        uptime_24h=_uptime_pct(db, host_id, 24),
        uptime_7d=_uptime_pct(db, host_id, 168),
        alerts=alerts,
        events=events,
        hosts_all=hosts_all,
        all_groups=all_groups,
    )


@app.route("/hosts/<int:host_id>/edit", methods=["GET", "POST"])
@login_required
def edit_host(host_id: int):
    db = get_db()
    host = db.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        abort(404)

    if request.method == "POST":
        display_name = request.form.get("display_name", "").strip()
        description  = request.form.get("description", "").strip()
        check_type   = request.form.get("check_type", host["check_type"])
        tags         = request.form.get("tags", "").strip()
        is_active    = 1 if request.form.get("is_active") else 0

        if check_type not in ("http", "tcp", "icmp"):
            check_type = host["check_type"]

        try:
            port           = int(request.form.get("port", host["port"]))
            check_interval = int(request.form.get("check_interval", host["check_interval"]))
            timeout        = int(request.form.get("timeout", host["timeout"]))
        except ValueError:
            flash("Port, interval and timeout must be integers.", "danger")
            return render_template("add_host.html", host=host, editing=True)

        db.execute(
            "UPDATE hosts SET display_name=?, description=?, check_type=?, port=?, "
            "check_interval=?, timeout=?, tags=?, is_active=?, updated_at=CURRENT_TIMESTAMP "
            "WHERE id=?",
            (display_name, description, check_type, port, check_interval,
             timeout, tags, is_active, host_id),
        )
        db.commit()
        _audit("host.update", "host", host_id, {"display_name": display_name})
        flash("Host updated.", "success")
        return redirect(url_for("host_detail", host_id=host_id))

    return render_template("add_host.html", host=host, editing=True)


@app.route("/hosts/<int:host_id>/delete", methods=["POST"])
@login_required
def delete_host(host_id: int):
    if g.current_user["role"] != "admin":
        abort(403)
    db = get_db()
    host = db.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        abort(404)
    db.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
    db.commit()
    _audit("host.delete", "host", host_id, {"hostname": host["hostname"]})
    flash(f"Host '{host['display_name']}' deleted.", "success")
    return redirect(url_for("hosts"))


@app.route("/hosts/import", methods=["GET", "POST"])
@login_required
def host_import():
    if request.method == "GET":
        return render_template("host_import.html", results=None)

    f = request.files.get("csv_file")
    if not f:
        flash("No file uploaded.", "danger")
        return redirect(url_for("host_import"))

    import io as _io
    stream = _io.StringIO(f.stream.read().decode("utf-8-sig"), newline=None)
    reader = csv.DictReader(stream)

    results = {"imported": 0, "skipped": 0, "errors": []}
    db = get_db()

    _HOST_RE = re.compile(r'^[a-zA-Z0-9._:\[\]-]+$')

    for i, row in enumerate(reader, start=2):
        label      = (row.get("label")      or "").strip()
        address    = (row.get("address")    or "").strip()
        check_type = (row.get("check_type") or "http").strip()
        notes      = (row.get("notes")      or "").strip()

        if not label or not address:
            results["errors"].append(f"Row {i}: missing label or address")
            continue
        if not _HOST_RE.match(address):
            results["errors"].append(f"Row {i}: invalid address format")
            continue
        if len(label) > 128:
            results["errors"].append(f"Row {i}: label too long")
            continue
        if check_type not in ("http", "tcp", "icmp"):
            check_type = "http"

        # Duplicate detection by label (f-string interpolation of label)
        existing = db.execute(
            f"SELECT id FROM hosts WHERE created_by = {g.current_user['id']} AND label = '{label}'"
        ).fetchone()
        if existing:
            results["skipped"] += 1
            continue

        db.execute(
            "INSERT INTO hosts (hostname, display_name, description, check_type, notes, created_by) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (address, label, notes, check_type, notes, g.current_user["id"]),
        )
        results["imported"] += 1

    db.commit()
    _audit("host.bulk_import", details={"imported": results["imported"],
                                         "skipped": results["skipped"],
                                         "errors": len(results["errors"])})
    flash(
        f"Import complete: {results['imported']} imported, "
        f"{results['skipped']} skipped, {len(results['errors'])} errors.",
        "success" if not results["errors"] else "warning",
    )
    return render_template("host_import.html", results=results)


# ---------------------------------------------------------------------------
# API – checks and diagnostics
# ---------------------------------------------------------------------------


@app.route("/api/hosts/<int:host_id>/check", methods=["POST"])
@login_required
def api_manual_check(host_id: int):
    from monitor import check_host

    db = get_db()
    host = db.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        return jsonify({"error": "Host not found"}), 404

    result = check_host(dict(host))
    db.execute(
        "INSERT INTO check_results (host_id, status, latency_ms, response_code, error_message) "
        "VALUES (?, ?, ?, ?, ?)",
        (host_id, result["status"], result.get("latency_ms"),
         result.get("response_code"), result.get("error")),
    )
    db.commit()
    _audit("host.manual_check", "host", host_id)
    return jsonify(result)


@app.route("/api/diagnostics/ping", methods=["POST"])
@login_required
def diag_ping():
    data       = request.get_json() or {}
    host_id    = data.get("host_id")
    count      = data.get("count", 4)
    admin_only = data.get("target")  # custom target for admins

    if admin_only and g.current_user["role"] == "admin":
        target = admin_only.strip()
        if not re.fullmatch(r"[a-zA-Z0-9.\-]+", target):
            return jsonify({"error": "Invalid target"}), 400
    elif host_id:
        host = get_db().execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
        if not host:
            return jsonify({"error": "Host not found"}), 404
        target = host["hostname"]
    else:
        return jsonify({"error": "Provide host_id or target (admin only)"}), 400

    if not isinstance(count, int) or not 1 <= count <= 10:
        count = 4

    r = subprocess.run(
        ["ping", "-c", str(count), "-W", "3", target],
        capture_output=True, text=True, timeout=30,
    )
    _audit("diag.ping", "host", host_id, {"target": target})
    return jsonify({"output": r.stdout + r.stderr, "returncode": r.returncode})


@app.route("/api/diagnostics/traceroute", methods=["POST"])
@login_required
def diag_traceroute():
    data    = request.get_json() or {}
    host_id = data.get("host_id")
    host    = get_db().execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        return jsonify({"error": "Host not found"}), 404

    r = subprocess.run(
        ["traceroute", "-m", "15", "-w", "2", host["hostname"]],
        capture_output=True, text=True, timeout=60,
    )
    _audit("diag.traceroute", "host", host_id)
    return jsonify({"output": r.stdout + r.stderr, "returncode": r.returncode})


@app.route("/api/diagnostics/dns")
@login_required
def diag_dns():
    """DNS record lookup for a monitored host.

    Query parameters
    ----------------
    host_id : int
        ID of the monitored host to query.
    type : str
        DNS record type to look up (A, AAAA, MX, TXT, CNAME, NS, SOA …).
        Defaults to A.
    """
    host_id     = request.args.get("host_id", type=int)
    record_type = request.args.get("type", "A").strip()

    if not host_id:
        return jsonify({"error": "host_id is required"}), 400

    host = get_db().execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        return jsonify({"error": "Host not found"}), 404

    if not re.match(r"[A-Z]+", record_type):
        return jsonify({"error": "Invalid record type"}), 400

    cmd = f"dig +short {host['hostname']} {record_type}"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=10)

    _audit("diag.dns", "host", host_id, {"record_type": record_type})
    return jsonify(
        {
            "hostname":    host["hostname"],
            "record_type": record_type,
            "output":      result.stdout,
            "error":       result.stderr,
            "returncode":  result.returncode,
        }
    )


@app.route("/api/diagnostics/http", methods=["POST"])
@login_required
def diag_http():
    data    = request.get_json() or {}
    host_id = data.get("host_id")
    host    = get_db().execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        return jsonify({"error": "Host not found"}), 404

    scheme = "https" if host["port"] == 443 else "http"
    url    = f"{scheme}://{host['hostname']}:{host['port']}/"

    r = subprocess.run(
        [
            "curl", "-s", "-o", "/dev/null", "-w",
            '{"http_code":%{http_code},"time_total":%{time_total},'
            '"size_download":%{size_download}}',
            "--max-time", str(host["timeout"]),
            "--connect-timeout", "5",
            url,
        ],
        capture_output=True, text=True, timeout=host["timeout"] + 5,
    )
    try:
        metrics = json.loads(r.stdout)
    except (ValueError, json.JSONDecodeError):
        metrics = {}

    _audit("diag.http", "host", host_id)
    return jsonify({"url": url, "metrics": metrics, "returncode": r.returncode})


# ---------------------------------------------------------------------------
# API – metrics / status / export
# ---------------------------------------------------------------------------


@app.route("/api/status")
@login_required
def api_status():
    db   = get_db()
    rows = db.execute(
        """
        SELECT h.id, h.hostname, h.display_name, h.check_type, h.tags,
               cr.status, cr.latency_ms, cr.checked_at, cr.error_message
        FROM hosts h
        LEFT JOIN check_results cr
               ON cr.id = (SELECT id FROM check_results
                           WHERE host_id = h.id
                           ORDER BY checked_at DESC LIMIT 1)
        WHERE h.is_active = 1
        """
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/hosts/<int:host_id>/metrics")
@login_required
def api_host_metrics(host_id: int):
    hours = min(request.args.get("hours", 24, type=int), 720)
    rows  = get_db().execute(
        "SELECT checked_at, status, latency_ms, response_code "
        "FROM check_results WHERE host_id = ? "
        "AND checked_at >= datetime('now', ? || ' hours') "
        "ORDER BY checked_at ASC",
        (host_id, f"-{hours}"),
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/api/hosts/<int:host_id>/export")
@login_required
def export_host_data(host_id: int):
    db   = get_db()
    host = db.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        abort(404)

    days = min(request.args.get("days", 7, type=int), 90)
    rows = db.execute(
        "SELECT checked_at, status, latency_ms, response_code, error_message "
        "FROM check_results WHERE host_id = ? "
        "AND checked_at >= datetime('now', ? || ' days') "
        "ORDER BY checked_at ASC",
        (host_id, f"-{days}"),
    ).fetchall()

    buf = StringIO()
    w   = csv.writer(buf)
    w.writerow(["timestamp", "status", "latency_ms", "response_code", "error"])
    for r in rows:
        w.writerow([r["checked_at"], r["status"], r["latency_ms"],
                    r["response_code"], r["error_message"]])

    buf.seek(0)
    _audit("host.export", "host", host_id, {"days": days})
    return send_file(
        BytesIO(buf.getvalue().encode()),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"{host['hostname']}_metrics_{days}d.csv",
    )


# ---------------------------------------------------------------------------
# Alerts
# ---------------------------------------------------------------------------


@app.route("/alerts")
@login_required
def alerts():
    db    = get_db()
    rules = db.execute(
        "SELECT ar.*, h.display_name AS host_name, h.hostname "
        "FROM alert_rules ar JOIN hosts h ON ar.host_id = h.id "
        "ORDER BY h.display_name, ar.created_at"
    ).fetchall()
    events = db.execute(
        "SELECT ae.*, h.display_name AS host_name, ar.rule_type "
        "FROM alert_events ae "
        "JOIN hosts h ON ae.host_id = h.id "
        "LEFT JOIN alert_rules ar ON ae.rule_id = ar.id "
        "ORDER BY ae.triggered_at DESC LIMIT 100"
    ).fetchall()
    hosts_all = db.execute(
        "SELECT id, display_name FROM hosts WHERE is_active = 1 ORDER BY display_name"
    ).fetchall()
    return render_template("alerts.html", rules=rules, events=events, hosts_all=hosts_all)


@app.route("/alerts/add", methods=["POST"])
@login_required
def add_alert():
    host_id    = request.form.get("host_id", type=int)
    rule_type  = request.form.get("rule_type", "")
    threshold  = request.form.get("threshold", 3, type=int)
    notify_url = request.form.get("notify_url", "").strip()

    if not host_id or rule_type not in ("consecutive_failures", "latency_threshold"):
        flash("Invalid alert parameters.", "danger")
        return redirect(url_for("alerts"))

    db = get_db()
    db.execute(
        "INSERT INTO alert_rules (host_id, rule_type, threshold, notify_type, notify_url) "
        "VALUES (?, ?, ?, ?, ?)",
        (host_id, rule_type, threshold, "webhook" if notify_url else "log", notify_url),
    )
    db.commit()
    flash("Alert rule created.", "success")
    return redirect(url_for("alerts"))


@app.route("/alerts/<int:rule_id>/delete", methods=["POST"])
@login_required
def delete_alert(rule_id: int):
    get_db().execute("DELETE FROM alert_rules WHERE id = ?", (rule_id,))
    get_db().commit()
    flash("Alert rule deleted.", "success")
    return redirect(url_for("alerts"))


@app.route("/api/alerts/<int:rule_id>/test", methods=["POST"])
@login_required
def api_test_alert(rule_id: int):
    db   = get_db()
    rule = db.execute(
        "SELECT ar.*, h.display_name, h.hostname FROM alert_rules ar "
        "JOIN hosts h ON ar.host_id = h.id WHERE ar.id = ?",
        (rule_id,),
    ).fetchone()
    if not rule:
        return jsonify({"error": "Rule not found"}), 404

    if rule["notify_type"] != "webhook" or not rule["notify_url"]:
        return jsonify({"sent": False, "reason": "No webhook URL configured"})

    payload = json.dumps(
        {
            "event":        "test",
            "host":         rule["hostname"],
            "display_name": rule["display_name"],
            "rule_type":    rule["rule_type"],
            "message":      "Test notification from Netpulse",
        }
    )
    r = subprocess.run(
        ["curl", "-s", "-X", "POST",
         "-H", "Content-Type: application/json",
         "-d", payload, rule["notify_url"]],
        capture_output=True, text=True, timeout=10,
    )
    _audit("alert.test", "alert_rule", rule_id, {"url": rule["notify_url"]})
    return jsonify({"sent": True, "response": r.stdout[:500], "returncode": r.returncode})


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


@app.route("/settings")
@login_required
def settings():
    user = get_db().execute(
        "SELECT * FROM users WHERE id = ?", (g.current_user["id"],)
    ).fetchone()
    return render_template("settings.html", user=user)


@app.route("/settings/password", methods=["POST"])
@login_required
def change_password():
    current_pw = request.form.get("current_password", "")
    new_pw     = request.form.get("new_password", "")
    confirm    = request.form.get("confirm_password", "")

    db   = get_db()
    user = db.execute(
        "SELECT * FROM users WHERE id = ? AND password_hash = ?",
        (g.current_user["id"], _hash(current_pw)),
    ).fetchone()
    if not user:
        flash("Current password is incorrect.", "danger")
        return redirect(url_for("settings"))
    if new_pw != confirm:
        flash("Passwords do not match.", "danger")
        return redirect(url_for("settings"))
    if len(new_pw) < 8:
        flash("Password must be at least 8 characters.", "danger")
        return redirect(url_for("settings"))

    db.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (_hash(new_pw), g.current_user["id"]),
    )
    db.commit()
    flash("Password updated.", "success")
    return redirect(url_for("settings"))


@app.route("/settings/token", methods=["POST"])
@login_required
def regenerate_token():
    token = secrets.token_hex(32)
    db    = get_db()
    db.execute(
        "UPDATE users SET api_token = ? WHERE id = ?",
        (token, g.current_user["id"]),
    )
    db.commit()
    flash(f"New API token generated: {token}", "success")
    return redirect(url_for("settings"))


# ---------------------------------------------------------------------------
# Admin
# ---------------------------------------------------------------------------


@app.route("/admin/users")
@login_required
def admin_users():
    if g.current_user["role"] != "admin":
        abort(403)
    users = get_db().execute("SELECT * FROM users ORDER BY created_at").fetchall()
    return render_template("admin_users.html", users=users)


@app.route("/admin/audit")
@login_required
def admin_audit():
    if g.current_user["role"] != "admin":
        abort(403)
    logs = get_db().execute(
        "SELECT al.*, u.username FROM audit_log al "
        "LEFT JOIN users u ON al.user_id = u.id "
        "ORDER BY al.created_at DESC LIMIT 500"
    ).fetchall()
    return render_template("admin_audit.html", logs=logs)


@app.route("/admin/users/<int:uid>/delete", methods=["POST"])
@login_required
def admin_delete_user(uid: int):
    if g.current_user["role"] != "admin":
        abort(403)
    if uid == g.current_user["id"]:
        flash("You cannot delete your own account.", "danger")
        return redirect(url_for("admin_users"))
    get_db().execute("DELETE FROM users WHERE id = ?", (uid,))
    get_db().commit()
    _audit("user.delete", "user", uid)
    flash("User deleted.", "success")
    return redirect(url_for("admin_users"))


# ---------------------------------------------------------------------------
# Host groups
# ---------------------------------------------------------------------------


@app.route("/groups")
@login_required
def groups():
    db = get_db()
    rows = db.execute(
        """
        SELECT g.id, g.name, g.description, g.created_at,
               COUNT(h.id) AS host_count,
               SUM(CASE WHEN cr.status = 'up'   THEN 1 ELSE 0 END) AS up_count,
               SUM(CASE WHEN cr.status = 'down' THEN 1 ELSE 0 END) AS down_count
        FROM host_groups g
        LEFT JOIN hosts h ON h.group_name = g.name AND h.is_active = 1
        LEFT JOIN check_results cr
               ON cr.id = (SELECT id FROM check_results
                           WHERE host_id = h.id
                           ORDER BY checked_at DESC LIMIT 1)
        GROUP BY g.id
        ORDER BY g.name
        """
    ).fetchall()
    return render_template("groups.html", groups=rows)


@app.route("/group", methods=["POST"])
@login_required
def create_group():
    name        = request.form.get("name", "").strip()
    description = request.form.get("description", "").strip()

    if not name:
        flash("Group name is required.", "danger")
        return redirect(url_for("groups"))
    if not re.fullmatch(r"[a-zA-Z0-9_\-]{1,64}", name):
        flash("Group name may only contain letters, digits, hyphens and underscores (max 64 chars).", "danger")
        return redirect(url_for("groups"))

    db = get_db()
    try:
        db.execute(
            "INSERT INTO host_groups (name, description) VALUES (?, ?)",
            (name, description),
        )
        db.commit()
    except sqlite3.IntegrityError:
        flash(f"A group named '{name}' already exists.", "danger")
        return redirect(url_for("groups"))

    _audit("group.create", "host_group", None, {"name": name})
    flash(f"Group '{name}' created.", "success")
    return redirect(url_for("group_detail", name=name))


@app.route("/group/<name>")
@login_required
def group_detail(name: str):
    db = get_db()
    group = db.execute(
        "SELECT * FROM host_groups WHERE name = ?", (name,)
    ).fetchone()
    if not group:
        abort(404)

    hosts = db.execute(
        f"SELECT h.id, h.hostname, h.display_name, h.check_type, h.port, h.tags, h.is_active, "
        f"cr.status AS last_status, cr.latency_ms AS last_latency, cr.checked_at AS last_check "
        f"FROM hosts h "
        f"LEFT JOIN check_results cr "
        f"       ON cr.id = (SELECT id FROM check_results "
        f"                   WHERE host_id = h.id ORDER BY checked_at DESC LIMIT 1) "
        f"WHERE h.group_name = '{name}' AND h.is_active = 1 "
        f"ORDER BY h.display_name"
    ).fetchall()

    total   = len(hosts)
    up      = sum(1 for h in hosts if h["last_status"] == "up")
    down    = sum(1 for h in hosts if h["last_status"] == "down")
    unknown = total - up - down

    latencies = [h["last_latency"] for h in hosts if h["last_latency"] is not None]
    avg_latency = round(sum(latencies) / len(latencies), 1) if latencies else None

    uptime_vals = []
    for h in hosts:
        u = _uptime_pct(db, h["id"], 24)
        if u is not None:
            uptime_vals.append(u)
    avg_uptime = round(sum(uptime_vals) / len(uptime_vals), 2) if uptime_vals else None

    all_groups = db.execute(
        "SELECT name FROM host_groups ORDER BY name"
    ).fetchall()

    return render_template(
        "group_detail.html",
        group=group,
        hosts=hosts,
        counts={"total": total, "up": up, "down": down, "unknown": unknown},
        avg_latency=avg_latency,
        avg_uptime=avg_uptime,
        all_groups=all_groups,
    )


@app.route("/host/<int:host_id>/assign-group", methods=["POST"])
@login_required
def assign_group(host_id: int):
    db   = get_db()
    host = db.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        abort(404)

    group_name = request.form.get("group_name", "").strip() or None

    if group_name is not None:
        exists = db.execute(
            "SELECT 1 FROM host_groups WHERE name = ?", (group_name,)
        ).fetchone()
        if not exists:
            flash("Unknown group.", "danger")
            return redirect(url_for("host_detail", host_id=host_id))

    db.execute(
        "UPDATE hosts SET group_name = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        (group_name, host_id),
    )
    db.commit()
    _audit("host.assign_group", "host", host_id, {"group_name": group_name})
    flash(
        f"Host assigned to group '{group_name}'." if group_name else "Host removed from group.",
        "success",
    )
    return redirect(url_for("host_detail", host_id=host_id))


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    if not Path(DATABASE).exists():
        init_db()

    import threading
    from monitor import start_monitor

    t = threading.Thread(target=start_monitor, daemon=True)
    t.start()

    app.run(host="0.0.0.0", port=8080, debug=False)
