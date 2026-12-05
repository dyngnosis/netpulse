# Netpulse

Self-hosted network uptime and latency monitor. Add hosts, watch live status, get alerted on downtime, and run on-demand diagnostics — all from a clean web UI.

## Features

- **Multi-protocol checks** — HTTP, TCP, and ICMP (ping) with configurable intervals
- **Live dashboard** — real-time uptime/latency overview with auto-refresh
- **Historical data** — per-host check history, 24h/7d uptime percentages, CSV export
- **Alert rules** — fire on consecutive failures or latency thresholds; deliver via webhook
- **Diagnostics panel** — ping, traceroute, DNS lookup (A/AAAA/MX/TXT/CNAME/NS), and HTTP probe on demand
- **Prometheus metrics** — scrape host availability and response times at `/metrics`
- **User management** — session + API token auth, admin/viewer roles
- **Audit log** — every state-changing action is recorded

## Quick start

```bash
docker compose up -d
# App available at http://localhost:8080
# Default credentials: admin / admin   (change immediately)
```

## API

All endpoints accept `X-API-Token: <token>` or `?token=<token>`.

```
GET  /api/status                           all-host status JSON
GET  /api/hosts/<id>/metrics?hours=24      time-series data
GET  /api/hosts/<id>/export?days=7         CSV download
POST /api/hosts/<id>/check                 trigger immediate check
POST /api/diagnostics/ping                 {"host_id": 1, "count": 4}
POST /api/diagnostics/traceroute           {"host_id": 1}
GET  /api/diagnostics/dns?host_id=1&type=A DNS record lookup
POST /api/diagnostics/http                 {"host_id": 1}
POST /api/alerts/<id>/test                 send test webhook
GET  /metrics                              Prometheus text format (no auth)
```

### Prometheus integration

Point your scraper at `/metrics`. The endpoint returns `netpulse_host_up` (gauge, 1=up/0=down) and `netpulse_response_ms` (last response time in ms) for every monitored host, labelled with `host`, `address`, and `type`.

Example `prometheus.yml` scrape config:

```yaml
scrape_configs:
  - job_name: netpulse
    static_configs:
      - targets: ['netpulse:8080']
```

## Environment variables

| Variable        | Default                  | Description                     |
|-----------------|--------------------------|----------------------------------|
| `SECRET_KEY`    | `dev-secret-change-…`    | Flask session signing key        |
| `DATABASE_PATH` | `/data/netpulse.db`      | SQLite database file             |
| `EXPORT_DIR`    | `/data/exports`          | CSV export staging directory     |

## Development

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
DATABASE_PATH=./netpulse.db python app.py
```
