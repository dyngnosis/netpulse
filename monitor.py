"""Background monitoring daemon.

Spawned as a daemon thread by app.py. Polls each active host at its
configured check_interval, writes results to check_results, and evaluates
alert rules after every check.
"""
import json
import os
import socket
import sqlite3
import subprocess
import time
import threading
import urllib.request
import urllib.error
from datetime import datetime

DATABASE = os.environ.get("DATABASE_PATH", "/data/netpulse.db")

_last_checked: dict[int, float] = {}
_lock = threading.Lock()


# ---------------------------------------------------------------------------
# DB helpers (standalone — no Flask app context here)
# ---------------------------------------------------------------------------

def _db():
    conn = sqlite3.connect(DATABASE, detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


# ---------------------------------------------------------------------------
# Protocol checks
# ---------------------------------------------------------------------------

def check_host(host: dict) -> dict:
    """Dispatch to the correct protocol checker. Returns a result dict with
    at minimum: status ('up'|'down'|'unknown'), and optionally latency_ms,
    response_code, error."""
    check_type = host.get("check_type", "http")
    hostname = host["hostname"]
    port = host.get("port", 80)
    timeout = host.get("timeout", 10)

    if check_type == "icmp":
        return _check_icmp(hostname, timeout)
    if check_type == "tcp":
        return _check_tcp(hostname, port, timeout)
    return _check_http(hostname, port, timeout, host.get("expected_status", 200))


def _check_icmp(hostname: str, timeout: int) -> dict:
    start = time.monotonic()
    try:
        r = subprocess.run(
            ["ping", "-c", "1", "-W", str(int(timeout)), hostname],
            capture_output=True,
            timeout=timeout + 2,
        )
        latency = (time.monotonic() - start) * 1000
        if r.returncode == 0:
            return {"status": "up", "latency_ms": round(latency, 2)}
        return {"status": "down", "latency_ms": round(latency, 2), "error": "No response"}
    except subprocess.TimeoutExpired:
        return {"status": "down", "error": "Timeout"}
    except Exception as exc:
        return {"status": "unknown", "error": str(exc)}


def _check_tcp(hostname: str, port: int, timeout: int) -> dict:
    start = time.monotonic()
    try:
        with socket.create_connection((hostname, port), timeout=timeout):
            latency = (time.monotonic() - start) * 1000
            return {"status": "up", "latency_ms": round(latency, 2)}
    except (socket.timeout, ConnectionRefusedError, OSError) as exc:
        latency = (time.monotonic() - start) * 1000
        return {"status": "down", "latency_ms": round(latency, 2), "error": str(exc)}
    except Exception as exc:
        return {"status": "unknown", "error": str(exc)}


def _check_http(hostname: str, port: int, timeout: int, expected_status: int) -> dict:
    scheme = "https" if port == 443 else "http"
    url = f"{scheme}://{hostname}:{port}/"
    start = time.monotonic()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Netpulse/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            latency = (time.monotonic() - start) * 1000
            code = resp.getcode()
            status = "up" if code == expected_status else "down"
            return {"status": status, "latency_ms": round(latency, 2), "response_code": code}
    except urllib.error.HTTPError as exc:
        latency = (time.monotonic() - start) * 1000
        status = "up" if exc.code == expected_status else "down"
        return {"status": status, "latency_ms": round(latency, 2), "response_code": exc.code}
    except (urllib.error.URLError, socket.timeout) as exc:
        return {"status": "down", "error": str(exc)}
    except Exception as exc:
        return {"status": "unknown", "error": str(exc)}


# ---------------------------------------------------------------------------
# Anomaly rule evaluation
# ---------------------------------------------------------------------------

def _evaluate_anomaly_rules(conn, host_id: int, result: dict) -> None:
    rules = conn.execute(
        "SELECT * FROM anomaly_rules WHERE enabled = 1 AND (host_id IS NULL OR host_id = ?)",
        (host_id,),
    ).fetchall()

    ctx = {
        "latency": result.get("latency_ms") or 0.0,
        "loss":    result.get("packet_loss") or 0.0,
        "rtt":     result.get("rtt_ms") or result.get("latency_ms") or 0.0,
    }

    for rule in rules:
        try:
            triggered = eval(rule["expression"], {"__builtins__": {}}, ctx)
        except Exception:
            continue

        if triggered:
            conn.execute(
                "INSERT INTO alert_events (rule_id, host_id, event_type, message) "
                "VALUES (?, ?, 'triggered', ?)",
                (
                    rule["id"],
                    host_id,
                    f"Anomaly: {rule['expression']} (latency={ctx['latency']:.1f}ms, loss={ctx['loss']}%)",
                ),
            )
            conn.commit()
            if rule["alert_channel"] not in ("", "log"):
                _fire_anomaly_webhook(rule, host_id, ctx, conn)


def _fire_anomaly_webhook(rule, host_id: int, ctx: dict, conn) -> None:
    host = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        return
    payload = json.dumps(
        {
            "event":        "anomaly",
            "host":         host["hostname"],
            "display_name": host["display_name"],
            "expression":   rule["expression"],
            "latency_ms":   ctx["latency"],
            "loss_pct":     ctx["loss"],
            "timestamp":    datetime.utcnow().isoformat() + "Z",
        }
    )
    try:
        subprocess.run(
            [
                "curl", "-s", "-X", "POST",
                "-H", "Content-Type: application/json",
                "-d", payload,
                rule["alert_channel"],
            ],
            capture_output=True,
            timeout=8,
        )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Alert evaluation
# ---------------------------------------------------------------------------

def _evaluate_alerts(conn, host_id: int, current_status: str) -> None:
    rules = conn.execute(
        "SELECT * FROM alert_rules WHERE host_id = ? AND is_active = 1", (host_id,)
    ).fetchall()

    for rule in rules:
        if rule["rule_type"] == "consecutive_failures":
            n = rule["threshold"]
            recent = conn.execute(
                "SELECT status FROM check_results WHERE host_id = ? "
                "ORDER BY checked_at DESC LIMIT ?",
                (host_id, n),
            ).fetchall()
            all_down = len(recent) >= n and all(r["status"] == "down" for r in recent)
            open_evt = conn.execute(
                "SELECT id FROM alert_events WHERE rule_id = ? AND event_type = 'triggered' "
                "AND resolved_at IS NULL LIMIT 1",
                (rule["id"],),
            ).fetchone()
            if all_down and not open_evt:
                conn.execute(
                    "INSERT INTO alert_events (rule_id, host_id, event_type, message) "
                    "VALUES (?, ?, 'triggered', ?)",
                    (rule["id"], host_id, f"Down for {n} consecutive checks"),
                )
                conn.commit()
                _fire_webhook(rule, host_id, "down", conn)
            elif not all_down and open_evt and current_status == "up":
                conn.execute(
                    "UPDATE alert_events SET resolved_at = CURRENT_TIMESTAMP "
                    "WHERE id = ?",
                    (open_evt["id"],),
                )
                conn.commit()
                _fire_webhook(rule, host_id, "resolved", conn)


def _fire_webhook(rule, host_id: int, event_type: str, conn) -> None:
    if rule["notify_type"] != "webhook" or not rule["notify_url"]:
        return
    host = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    if not host:
        return
    payload = json.dumps(
        {
            "event": event_type,
            "host": host["hostname"],
            "display_name": host["display_name"],
            "rule_type": rule["rule_type"],
            "timestamp": datetime.utcnow().isoformat() + "Z",
        }
    )
    try:
        subprocess.run(
            [
                "curl", "-s", "-X", "POST",
                "-H", "Content-Type: application/json",
                "-d", payload,
                rule["notify_url"],
            ],
            capture_output=True,
            timeout=8,
        )
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def monitor_loop() -> None:
    while True:
        try:
            conn = _db()
            hosts = conn.execute(
                "SELECT * FROM hosts WHERE is_active = 1"
            ).fetchall()
            now = time.time()
            for host in hosts:
                h = dict(host)
                last = _last_checked.get(h["id"], 0.0)
                if now - last < h["check_interval"]:
                    continue
                _last_checked[h["id"]] = now
                result = check_host(h)
                with _lock:
                    conn.execute(
                        "INSERT INTO check_results "
                        "(host_id, status, latency_ms, response_code, error_message) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            h["id"],
                            result["status"],
                            result.get("latency_ms"),
                            result.get("response_code"),
                            result.get("error"),
                        ),
                    )
                    conn.commit()
                    _evaluate_alerts(conn, h["id"], result["status"])
                    _evaluate_anomaly_rules(conn, h["id"], result)
            conn.close()
        except Exception:
            pass
        time.sleep(5)


def start_monitor() -> None:
    monitor_loop()
