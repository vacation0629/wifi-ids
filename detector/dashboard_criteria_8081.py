#!/usr/bin/env python3
"""
Wi-Fi IDS v2.2.0 - Score Criteria Detail Dashboard (Port 8081)
Reads SQLite WAL database (bssid_devices, ssid_catalog, bssid_risk_details)
and displays exact Master Hybrid Risk Scoring criteria met per AP.
"""

import argparse
import json
import os
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB_FILE = os.path.join(SCRIPT_DIR, "wifi_ids_v2.db")
GLOBAL_DB_PATH = DEFAULT_DB_FILE


def get_db_connection(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn


def reconstruct_fallback_details(row: sqlite3.Row) -> Dict[str, Any]:
    """Reconstructs best-effort criteria breakdown when bssid_risk_details has not yet recorded a row."""
    floors: List[Dict[str, Any]] = []
    points: List[Dict[str, Any]] = []
    reasons: List[str] = []

    is_wl = bool(row["is_whitelisted"])
    is_mutated = bool(row["is_mutated"])
    ch = row["primary_channel"] or 1
    ie_status = row["ie_match_status"] or "NO_BASELINE"
    rssi_vol = float(row["rssi_volatility_db"] or 0.0)
    score = int(row["current_risk_score"] or 0)
    first_ts = float(row["first_seen_ts"] or 0.0)
    last_ts = float(row["last_seen_ts"] or 0.0)
    uptime = max(0.0, last_ts - first_ts) if first_ts > 0 and last_ts >= first_ts else 0.0
    is_susp = bool(row["is_suspicious_name"]) if row["is_suspicious_name"] is not None else False

    if is_mutated:
        points.append({"name": "BSSID_NAME_MUTATION", "points": 45})
        reasons.append("BSSID Name Mutation (Option M2): Broadcast SSID changed (+45 pts)")
    if ie_status == "SEVERE_MISMATCH":
        points.append({"name": "SEVERE_IE_MISMATCH", "points": 55})
        reasons.append("Severe IE Mismatch (+55 pts)")
    elif ie_status == "PARTIAL_MISMATCH":
        points.append({"name": "PARTIAL_IE_MISMATCH", "points": 15})
        reasons.append("Partial IE Mismatch (+15 pts)")
    if rssi_vol > 15.0:
        points.append({"name": "RSSI_VOLATILITY", "points": 20})
        reasons.append(f"RSSI Volatility > 15 dB ({rssi_vol:.1f} dB) (+20 pts)")
    if 1 <= ch <= 14 and ch not in (1, 6, 11) and score > 0 and not is_wl:
        points.append({"name": "NON_STANDARD_CHANNEL", "points": 15})
        reasons.append(f"Non-Standard 2.4 GHz Channel ({ch}) (+15 pts)")
    if not is_wl and score >= 30 and not is_mutated and ie_status == "NO_BASELINE":
        floors.append({"name": "NEW_AP_PROBATION_OR_WL_FLOOR", "points": 30})
        if uptime < 86400.0:
            points.append({"name": "NEW_AP_PROBATION", "points": 20})
        reasons.append("Reconstructed from DB score >= 30 (awaiting next live beacon for full Track 4A/4B trace)")

    eff_floor = max((f["points"] for f in floors), default=0)
    raw_sum = max(0, sum(p["points"] for p in points))
    return {
        "final_score": score,
        "risk_tier": row["risk_tier"] or "LOW",
        "effective_floor": eff_floor,
        "raw_accumulated_score": raw_sum,
        "applied_floors": floors,
        "applied_points": points,
        "reasons": reasons,
        "is_whitelisted": is_wl,
        "is_exact_whitelist": False,
        "is_sister_ssid": False,
        "is_mutated": is_mutated,
        "is_suspicious_name": is_susp,
        "uptime_seconds": round(uptime, 1),
        "primary_channel": ch,
        "ie_match_status": ie_status,
        "rssi_volatility_db": round(rssi_vol, 1),
        "track_4a": None,
        "track_4b": None,
        "criteria_source": "reconstructed",
    }


class CriteriaDashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, data: Any, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(json.dumps(data).encode("utf-8"))

    def do_GET(self):
        db_path = GLOBAL_DB_PATH

        if self.path == "/api/status":
            status = {
                "running": True,
                "version": "2.2.0-criteria",
                "db_path": db_path,
                "db_connected": False,
                "high_threats": 0,
                "medium_threats": 0,
                "low_threats": 0,
                "authorized_aps": 0,
                "total_aps": 0,
                "detailed_aps": 0,
            }
            if os.path.exists(db_path):
                try:
                    conn = get_db_connection(db_path)
                    cur = conn.cursor()
                    status["db_connected"] = True
                    status["high_threats"] = cur.execute("SELECT count(*) FROM bssid_devices WHERE risk_tier='HIGH'").fetchone()[0]
                    status["medium_threats"] = cur.execute("SELECT count(*) FROM bssid_devices WHERE risk_tier='MEDIUM'").fetchone()[0]
                    status["low_threats"] = cur.execute("SELECT count(*) FROM bssid_devices WHERE risk_tier='LOW'").fetchone()[0]
                    status["authorized_aps"] = cur.execute("SELECT count(*) FROM bssid_devices WHERE is_whitelisted=1").fetchone()[0]
                    status["total_aps"] = cur.execute("SELECT count(*) FROM bssid_devices").fetchone()[0]
                    try:
                        status["detailed_aps"] = cur.execute("SELECT count(*) FROM bssid_risk_details").fetchone()[0]
                    except sqlite3.OperationalError:
                        status["detailed_aps"] = 0
                    conn.close()
                except Exception as e:
                    status["error"] = str(e)
            self._send_json(status)
            return

        if self.path == "/api/criteria-aps":
            aps: List[Dict[str, Any]] = []
            if os.path.exists(db_path):
                try:
                    conn = get_db_connection(db_path)
                    cur = conn.cursor()
                    has_details_table = bool(
                        cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='bssid_risk_details'").fetchone()
                    )
                    if has_details_table:
                        cur.execute("""
                            SELECT b.bssid, b.current_ssid, b.is_whitelisted, b.risk_tier,
                                   b.current_risk_score, b.is_mutated, b.encryption_type,
                                   b.first_seen_ts, b.last_seen_ts, b.primary_channel, b.last_rssi,
                                   b.rssi_volatility_db, b.ie_match_status, b.active_channels_json,
                                   s.matched_whitelist_ssid, s.xgb_prob, s.bge_cos_raw, s.bge_cos_clean, s.is_suspicious_name,
                                   d.details_json, d.updated_at AS details_updated_at
                            FROM bssid_devices b
                            LEFT JOIN ssid_catalog s ON b.current_ssid = s.ssid_text
                            LEFT JOIN bssid_risk_details d ON b.bssid = d.bssid
                            ORDER BY b.current_risk_score DESC, b.last_seen_ts DESC
                        """)
                    else:
                        cur.execute("""
                            SELECT b.bssid, b.current_ssid, b.is_whitelisted, b.risk_tier,
                                   b.current_risk_score, b.is_mutated, b.encryption_type,
                                   b.first_seen_ts, b.last_seen_ts, b.primary_channel, b.last_rssi,
                                   b.rssi_volatility_db, b.ie_match_status, b.active_channels_json,
                                   s.matched_whitelist_ssid, s.xgb_prob, s.bge_cos_raw, s.bge_cos_clean, s.is_suspicious_name,
                                   NULL AS details_json, NULL AS details_updated_at
                            FROM bssid_devices b
                            LEFT JOIN ssid_catalog s ON b.current_ssid = s.ssid_text
                            ORDER BY b.current_risk_score DESC, b.last_seen_ts DESC
                        """)

                    for r in cur.fetchall():
                        details = None
                        if r["details_json"]:
                            try:
                                details = json.loads(r["details_json"])
                                details["criteria_source"] = "live"
                            except Exception:
                                details = None
                        if details is None:
                            details = reconstruct_fallback_details(r)

                        active_channels = {}
                        if r["active_channels_json"]:
                            try:
                                active_channels = json.loads(r["active_channels_json"])
                            except Exception:
                                active_channels = {}

                        aps.append({
                            "bssid": r["bssid"],
                            "ssid": r["current_ssid"] or "[Hidden SSID]",
                            "raw_ssid": r["current_ssid"] or "",
                            "is_whitelisted": bool(r["is_whitelisted"]),
                            "risk_tier": r["risk_tier"] or "LOW",
                            "risk_score": int(r["current_risk_score"] or 0),
                            "is_mutated": bool(r["is_mutated"]),
                            "encryption": r["encryption_type"] or "OPEN",
                            "channel": r["primary_channel"] or 1,
                            "rssi": r["last_rssi"] if r["last_rssi"] is not None else -255,
                            "rssi_volatility_db": round(float(r["rssi_volatility_db"] or 0.0), 1),
                            "ie_match_status": r["ie_match_status"] or "NO_BASELINE",
                            "active_channels": active_channels,
                            "first_seen": r["first_seen_ts"],
                            "last_seen": r["last_seen_ts"],
                            "target_whitelist": r["matched_whitelist_ssid"] or "-",
                            "xgb_prob": round(float(r["xgb_prob"] or 0.0), 4),
                            "bge_cos_raw": round(float(r["bge_cos_raw"] or 0.0), 4),
                            "bge_cos": round(float(r["bge_cos_clean"] or 0.0), 4),
                            "is_suspicious_name": bool(r["is_suspicious_name"]) if r["is_suspicious_name"] is not None else False,
                            "details_updated_at": r["details_updated_at"],
                            "details": details,
                        })
                    conn.close()
                except Exception as e:
                    self._send_json({"error": str(e)}, status=500)
                    return
            self._send_json(aps)
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(HTML_CRITERIA_DASHBOARD.encode("utf-8"))

    def do_POST(self):
        db_path = GLOBAL_DB_PATH
        if self.path in ("/api/whitelist/add", "/api/whitelist/remove"):
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length).decode("utf-8")
            try:
                payload = json.loads(body)
                bssid = payload.get("bssid", "").strip()
                add_to_wl = (self.path == "/api/whitelist/add")
                if bssid and os.path.exists(db_path):
                    conn = get_db_connection(db_path)
                    with conn:
                        val = 1 if add_to_wl else 0
                        tier = "LOW" if add_to_wl else "MEDIUM"
                        score = 0 if add_to_wl else 30
                        conn.execute(
                            "UPDATE bssid_devices SET is_whitelisted=?, risk_tier=?, current_risk_score=? WHERE bssid=?",
                            (val, tier, score, bssid),
                        )
                    conn.close()
                    self._send_json({"status": "ok", "bssid": bssid, "whitelisted": val})
                    return
            except Exception:
                pass
        self.send_response(400)
        self.end_headers()


HTML_CRITERIA_DASHBOARD = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Wi-Fi IDS v2.2.0 - Risk Score Criteria Inspector (:8081)</title>
<style>
  :root {
    --bg: #090d16;
    --card: #131b2e;
    --panel: #0e1628;
    --border: #23314d;
    --text: #e2e8f0;
    --muted: #8e9bb0;
    --cyan: #06b6d4;
    --green: #10b981;
    --amber: #f59e0b;
    --rose: #f43f5e;
    --input-bg: #0b1322;
  }
  * { box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 20px 24px; }
  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; flex-wrap: wrap; gap: 12px; }
  h1 { margin: 0; color: #38bdf8; font-size: 21px; display: flex; align-items: center; gap: 10px; }
  .header-right { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .nav-link { font-size: 12px; color: #cbd5e1; text-decoration: none; background: var(--card); border: 1px solid var(--border); padding: 6px 12px; border-radius: 8px; }
  .nav-link:hover { border-color: var(--cyan); color: #fff; }
  .db-badge { font-size: 11px; background: rgba(6, 182, 212, 0.15); border: 1px solid var(--cyan); color: var(--cyan); padding: 5px 12px; border-radius: 9999px; font-weight: 500; }

  .metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; border-left: 4px solid var(--cyan); }
  .card.rose { border-left-color: var(--rose); }
  .card.amber { border-left-color: var(--amber); }
  .card.green { border-left-color: var(--green); }
  .card.muted { border-left-color: #64748b; }
  .card h3 { margin: 0; font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
  .card .val { margin: 6px 0 0; font-size: 26px; font-weight: 700; }

  .toolbar {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    background: var(--card); border: 1px solid var(--border);
    border-radius: 10px; padding: 11px 14px; margin-bottom: 14px;
  }
  .search-box { flex: 1; min-width: 220px; position: relative; display: flex; align-items: center; }
  .search-box input {
    width: 100%; background: var(--input-bg); border: 1px solid var(--border);
    color: var(--text); padding: 7px 28px 7px 30px; border-radius: 6px; font-size: 13px; outline: none;
  }
  .search-box input:focus { border-color: var(--cyan); }
  .search-icon { position: absolute; left: 9px; color: var(--muted); font-size: 13px; pointer-events: none; }
  .clear-btn { position: absolute; right: 8px; background: none; border: none; color: var(--muted); cursor: pointer; font-size: 13px; }
  .filter-group {
    display: flex; align-items: center; gap: 6px; font-size: 12px; color: var(--muted);
    background: var(--input-bg); padding: 5px 10px; border-radius: 6px; border: 1px solid var(--border);
  }
  .filter-group select { background: transparent; border: none; color: var(--text); font-size: 12px; font-weight: 600; outline: none; cursor: pointer; }
  .filter-group select option { background: var(--card); color: var(--text); }
  .table-meta { margin-left: auto; font-size: 12px; color: var(--muted); font-weight: 500; }

  table { width: 100%; border-collapse: collapse; background: var(--card); border-radius: 10px; overflow: hidden; border: 1px solid var(--border); }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); font-size: 12.5px; vertical-align: middle; }
  th { background: #0f172a; color: var(--muted); font-size: 11px; text-transform: uppercase; cursor: pointer; user-select: none; white-space: nowrap; }
  th:hover { color: var(--text); background: #16223b; }
  th.sorted { color: var(--cyan); background: #141f36; }
  tr.ap-row { cursor: pointer; }
  tr.ap-row:hover { background: #1a253d; }
  tr.ap-row.expanded { background: #16233c; }
  tr.detail-row td { background: var(--panel); padding: 16px 18px; border-bottom: 2px solid #2b3f63; }

  .badge { padding: 3px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; text-transform: uppercase; display: inline-block; }
  .badge-HIGH { background: rgba(244, 63, 94, 0.2); color: #fb7185; border: 1px solid #f43f5e; }
  .badge-MEDIUM { background: rgba(245, 158, 11, 0.2); color: #fbbf24; border: 1px solid #f59e0b; }
  .badge-LOW { background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid #10b981; }

  .crit-pill {
    display: inline-block; padding: 2px 7px; margin: 2px 3px 2px 0; border-radius: 999px;
    font-size: 11px; font-weight: 600; border: 1px solid var(--border); background: #17233b; color: #cbd5e1;
  }
  .crit-pill.floor { background: rgba(244, 63, 94, 0.16); border-color: rgba(244, 63, 94, 0.5); color: #fda4af; }
  .crit-pill.pts { background: rgba(245, 158, 11, 0.16); border-color: rgba(245, 158, 11, 0.5); color: #fcd34d; }
  .crit-pill.discount { background: rgba(16, 185, 129, 0.16); border-color: rgba(16, 185, 129, 0.5); color: #6ee7b7; }
  .crit-pill.clean { background: rgba(16, 185, 129, 0.1); border-color: rgba(16, 185, 129, 0.35); color: #86efac; }

  .score-box { display: flex; align-items: center; gap: 8px; }
  .score-num { font-size: 16px; font-weight: 800; min-width: 28px; }
  .score-sub { font-size: 10.5px; color: var(--muted); line-height: 1.25; }

  .detail-grid { display: grid; grid-template-columns: 1.2fr 1fr; gap: 16px; }
  @media (max-width: 980px) { .detail-grid { grid-template-columns: 1fr; } }
  .detail-card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }
  .detail-card h4 { margin: 0 0 10px 0; font-size: 12px; text-transform: uppercase; color: var(--cyan); letter-spacing: 0.04em; display: flex; justify-content: space-between; }

  .rule-list { display: flex; flex-direction: column; gap: 6px; }
  .rule-item {
    display: flex; justify-content: space-between; align-items: center; gap: 10px;
    padding: 6px 9px; border-radius: 6px; font-size: 12px; border: 1px solid transparent;
  }
  .rule-item.met { background: rgba(245, 158, 11, 0.12); border-color: rgba(245, 158, 11, 0.35); color: #fef3c7; }
  .rule-item.met-high { background: rgba(244, 63, 94, 0.14); border-color: rgba(244, 63, 94, 0.4); color: #ffe4e6; }
  .rule-item.met-good { background: rgba(16, 185, 129, 0.12); border-color: rgba(16, 185, 129, 0.35); color: #d1fae5; }
  .rule-item.pass { background: #0c1424; color: #64748b; }
  .rule-pts { font-family: monospace; font-weight: 700; white-space: nowrap; }

  .reason-list { margin: 0; padding-left: 18px; font-size: 12px; color: #cbd5e1; line-height: 1.6; }
  .kv-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px 12px; font-size: 12px; margin-bottom: 10px; }
  .kv-item span { color: var(--muted); }
  code { font-family: monospace; color: #38bdf8; background: #090d16; padding: 2px 6px; border-radius: 4px; }
  .btn { padding: 4px 8px; border-radius: 4px; border: none; font-size: 11px; cursor: pointer; font-weight: 600; }
  .btn-inspect { background: #1e293b; color: #cbd5e1; border: 1px solid var(--border); margin-right: 4px; }
  .btn-auth { background: #0284c7; color: #fff; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>🔎 Wi-Fi IDS v2.2.0 — Risk Score Criteria Breakdown</h1>
      <div style="color: var(--muted); font-size: 12px; margin-top: 3px;">Click any AP row to inspect exact Floors, Additive Points, Embedding Screening &amp; Track 4A/4B triggers</div>
    </div>
    <div class="header-right">
      <a class="nav-link" id="main-dash-link" href="#">← Main Monitor (:8080)</a>
      <div class="db-badge" id="db-badge">Connecting to SQLite WAL...</div>
    </div>
  </header>

  <div class="metrics">
    <div class="card rose"><h3>High Threats (&ge;70)</h3><p class="val" id="cnt-high" style="color: var(--rose);">0</p></div>
    <div class="card amber"><h3>Medium Threats (30–69)</h3><p class="val" id="cnt-med" style="color: var(--amber);">0</p></div>
    <div class="card green"><h3>Low / Safe (&lt;30)</h3><p class="val" id="cnt-low" style="color: var(--green);">0</p></div>
    <div class="card green"><h3>Authorized BSSIDs</h3><p class="val" id="cnt-auth" style="color: var(--cyan);">0</p></div>
    <div class="card"><h3>Total Monitored APs</h3><p class="val" id="cnt-total">0</p></div>
    <div class="card muted"><h3>Live Criteria Logged</h3><p class="val" id="cnt-detailed" style="color: #cbd5e1;">0</p></div>
  </div>

  <div class="toolbar">
    <div class="search-box">
      <span class="search-icon">🔍</span>
      <input type="text" id="search-input" placeholder="Search SSID, BSSID, Target, or Criteria reason..." oninput="searchQuery=(this.value||'').trim().toLowerCase(); document.getElementById('clear-search').style.display=searchQuery?'block':'none'; renderTable();">
      <button class="clear-btn" id="clear-search" onclick="document.getElementById('search-input').value=''; searchQuery=''; this.style.display='none'; renderTable();" style="display:none;">✕</button>
    </div>

    <div class="filter-group">
      <label for="filter-tier">Tier:</label>
      <select id="filter-tier" onchange="filterTier=this.value; renderTable();">
        <option value="ALL">All Tiers</option>
        <option value="HIGH">HIGH (&ge;70)</option>
        <option value="MEDIUM">MEDIUM (30–69)</option>
        <option value="LOW">LOW (&lt;30)</option>
      </select>
    </div>

    <div class="filter-group">
      <label for="filter-criteria">Criteria Met:</label>
      <select id="filter-criteria" onchange="filterCriteria=this.value; renderTable();">
        <option value="ALL">All APs</option>
        <option value="ANY">Any Criteria Triggered</option>
        <option value="RANK12">Rank 1–2: Deauth / Collision / Clone</option>
        <option value="IE">Rank 3/9: IE Mismatch</option>
        <option value="TAG3">Rank 4: Tag 3 Channel Spoof</option>
        <option value="MUTATED">Rank 5: BSSID Name Mutation (+45)</option>
        <option value="PROBATION">Rank 6: Probation / Unapproved Exact WL</option>
        <option value="JITTER">Rank 7: TSF Jitter &gt;20ms (+20)</option>
        <option value="RSSI_VOL">Rank 8: RSSI Volatility (+20)</option>
        <option value="NON_STD_CH">Rank 9: Non-Std Channel (+15)</option>
      </select>
    </div>

    <label class="filter-group" style="cursor:pointer; user-select:none;">
      <input type="checkbox" id="toggle-hide-hidden" onchange="hideHidden=!!this.checked; renderTable();" style="accent-color: var(--cyan);">
      <span>Hide Hidden SSIDs</span>
    </label>

    <div class="filter-group">
      <label for="sort-select">Sort:</label>
      <select id="sort-select" onchange="handleSortSelect(this.value)">
        <option value="risk_score_desc">Final Score: High → Low</option>
        <option value="raw_sum_desc">Raw Points: High → Low</option>
        <option value="floor_desc">Floor: High → Low</option>
        <option value="rssi_desc">RSSI: Strongest</option>
        <option value="channel_asc">Channel: Low → High</option>
        <option value="ssid_asc">SSID: A → Z</option>
      </select>
    </div>

    <div class="table-meta" id="table-count-badge">Showing 0 of 0 APs</div>
  </div>

  <table>
    <thead>
      <tr>
        <th onclick="toggleSort('bssid')" id="th-bssid">BSSID <span class="sort-arrow"></span></th>
        <th onclick="toggleSort('ssid')" id="th-ssid">SSID <span class="sort-arrow"></span></th>
        <th onclick="toggleSort('risk_score')" id="th-risk_score" class="sorted">Score (Floor / Raw) <span class="sort-arrow">▼</span></th>
        <th onclick="toggleSort('risk_tier')" id="th-risk_tier">Tier <span class="sort-arrow"></span></th>
        <th onclick="toggleSort('channel')" id="th-channel">Ch <span class="sort-arrow"></span></th>
        <th onclick="toggleSort('rssi')" id="th-rssi">RSSI <span class="sort-arrow"></span></th>
        <th>Embedding &amp; Target Whitelist</th>
        <th>Criteria Met</th>
        <th>Actions</th>
      </tr>
    </thead>
    <tbody id="ap-table-body">
      <tr><td colspan="9" style="text-align:center; color:var(--muted); padding:28px;">Loading score details...</td></tr>
    </tbody>
  </table>

  <script>
    document.getElementById('main-dash-link').href = `${window.location.protocol}//${window.location.hostname}:8080/`;

    let rawApsList = [];
    let expandedBssids = new Set();
    let searchQuery = "";
    let filterTier = "ALL";
    let filterCriteria = "ALL";
    let hideHidden = false;
    let sortColumn = "risk_score";
    let sortAscending = false;

    const CRITERIA_LABELS = {
      DEAUTH_STORM_FLOOR: "Deauth Storm Floor",
      DEAUTH_STORM: "Deauth Storm",
      SAME_CHANNEL_COLLISION_FLOOR: "Same-Ch Collision Floor",
      SAME_CHANNEL_COLLISION: "Same-Ch Collision",
      MULTI_CHANNEL_CLONE_FLOOR: "Multi-Ch Clone Floor",
      MULTI_CHANNEL_CLONE: "Multi-Ch Clone",
      SEVERE_IE_MISMATCH: "Severe IE Mismatch",
      CHANNEL_MATCH_TYPE_B: "Tag 3 Channel Spoof",
      BSSID_NAME_MUTATION: "Name Mutation (M2)",
      UNWHITELISTED_EXACT_SSID_FLOOR: "Exact WL Unapproved Floor",
      NEW_AP_PROBATION_FLOOR: "Probation Floor",
      NEW_AP_PROBATION_OR_WL_FLOOR: "Probation/WL Floor",
      NEW_AP_PROBATION: "New AP Probation (<24h)",
      STRICT_TIMING_JITTER: "TSF Jitter >20ms",
      RSSI_VOLATILITY: "RSSI Volatility >15dB",
      PARTIAL_IE_MISMATCH: "Partial IE Mismatch",
      NON_STANDARD_CHANNEL: "Non-Std Ch (not 1/6/11)",
      CAMPUS_BLUEPRINT_MATCH: "Campus IE 100% Match",
    };

    function isHiddenSsid(ap) {
      const ssid = (ap.ssid || '').trim();
      if (!ssid || ssid === '[Hidden SSID]') return true;
      if (ap.bssid && ssid.toLowerCase() === ap.bssid.trim().toLowerCase()) return true;
      return /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i.test(ssid);
    }

    function esc(s) {
      return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    }

    function fmtUptime(sec) {
      sec = Math.max(0, Number(sec) || 0);
      if (sec < 60) return `${sec.toFixed(0)}s`;
      if (sec < 3600) return `${Math.floor(sec / 60)}m ${Math.floor(sec % 60)}s`;
      return `${(sec / 3600).toFixed(1)}h`;
    }

    function getCriteriaKeys(ap) {
      const d = ap.details || {};
      const keys = new Set();
      (d.applied_floors || []).forEach(x => keys.add(x.name));
      (d.applied_points || []).forEach(x => keys.add(x.name));
      return keys;
    }

    function matchesCriteriaFilter(ap) {
      if (filterCriteria === 'ALL') return true;
      const keys = getCriteriaKeys(ap);
      if (filterCriteria === 'ANY') return keys.size > 0;
      if (filterCriteria === 'RANK12') return keys.has('DEAUTH_STORM') || keys.has('SAME_CHANNEL_COLLISION') || keys.has('MULTI_CHANNEL_CLONE');
      if (filterCriteria === 'IE') return keys.has('SEVERE_IE_MISMATCH') || keys.has('PARTIAL_IE_MISMATCH');
      if (filterCriteria === 'TAG3') return keys.has('CHANNEL_MATCH_TYPE_B');
      if (filterCriteria === 'MUTATED') return keys.has('BSSID_NAME_MUTATION') || ap.is_mutated;
      if (filterCriteria === 'PROBATION') return keys.has('NEW_AP_PROBATION') || keys.has('NEW_AP_PROBATION_FLOOR') || keys.has('UNWHITELISTED_EXACT_SSID_FLOOR') || keys.has('NEW_AP_PROBATION_OR_WL_FLOOR');
      if (filterCriteria === 'JITTER') return keys.has('STRICT_TIMING_JITTER');
      if (filterCriteria === 'RSSI_VOL') return keys.has('RSSI_VOLATILITY');
      if (filterCriteria === 'NON_STD_CH') return keys.has('NON_STANDARD_CHANNEL');
      return true;
    }

    function handleSortSelect(val) {
      const parts = val.split('_');
      const dir = parts.pop();
      sortColumn = parts.join('_');
      sortAscending = (dir === 'asc');
      updateHeaderArrows();
      renderTable();
    }

    function toggleSort(col) {
      if (sortColumn === col) sortAscending = !sortAscending;
      else {
        sortColumn = col;
        sortAscending = (col === 'ssid' || col === 'bssid' || col === 'channel');
      }
      updateHeaderArrows();
      renderTable();
    }

    function updateHeaderArrows() {
      ['bssid', 'ssid', 'risk_score', 'risk_tier', 'channel', 'rssi'].forEach(col => {
        const th = document.getElementById(`th-${col}`);
        if (!th) return;
        const arrow = th.querySelector('.sort-arrow');
        if (sortColumn === col) {
          th.classList.add('sorted');
          if (arrow) arrow.innerText = sortAscending ? '▲' : '▼';
        } else {
          th.classList.remove('sorted');
          if (arrow) arrow.innerText = '';
        }
      });
    }

    function toggleInspect(bssid, ev) {
      if (ev) ev.stopPropagation();
      if (expandedBssids.has(bssid)) expandedBssids.delete(bssid);
      else expandedBssids.add(bssid);
      renderTable();
    }

    function renderCriteriaPills(ap) {
      const d = ap.details || {};
      if (ap.is_whitelisted && (!d.applied_floors || d.applied_floors.length === 0) && (!d.applied_points || d.applied_points.length === 0)) {
        return '<span class="crit-pill clean">✓ Whitelisted BSSID (Bypassed Embedding)</span>';
      }
      const pills = [];
      (d.applied_floors || []).forEach(f => {
        const label = CRITERIA_LABELS[f.name] || f.name;
        pills.push(`<span class="crit-pill floor">Floor ${f.points}: ${esc(label)}</span>`);
      });
      (d.applied_points || []).forEach(p => {
        const label = CRITERIA_LABELS[p.name] || p.name;
        const sign = p.points >= 0 ? `+${p.points}` : `${p.points}`;
        const cls = p.points < 0 ? 'discount' : 'pts';
        pills.push(`<span class="crit-pill ${cls}">${sign}: ${esc(label)}</span>`);
      });
      if (pills.length === 0) {
        return '<span class="crit-pill clean">No Risk Criteria Triggered (0 pts)</span>';
      }
      return pills.join('');
    }

    function buildMasterChecklist(ap) {
      const d = ap.details || {};
      const keys = getCriteriaKeys(ap);
      const ptsMap = {};
      (d.applied_points || []).forEach(p => { ptsMap[p.name] = p.points; });
      const floorMap = {};
      (d.applied_floors || []).forEach(f => { floorMap[f.name] = f.points; });

      const t4a = d.track_4a || {};
      const t4b = d.track_4b || {};

      const rules = [
        {
          rank: "Rank 1",
          name: "Deauth Storm (>=15/10s or >=30/60s) / Same-Ch Collision",
          met: keys.has("DEAUTH_STORM") || keys.has("SAME_CHANNEL_COLLISION"),
          high: true,
          value: keys.has("DEAUTH_STORM") ? "Floor 75" : (keys.has("SAME_CHANNEL_COLLISION") ? "Floor 75" : "0 pts"),
          note: t4a.deauth_10s ? `10s:${t4a.deauth_10s} / 60s:${t4a.deauth_60s}` : "Clean"
        },
        {
          rank: "Rank 2",
          name: "Type A Multi-Channel Clone (>=2 channels in 15s)",
          met: keys.has("MULTI_CHANNEL_CLONE"),
          high: true,
          value: keys.has("MULTI_CHANNEL_CLONE") ? "Floor 70" : "0 pts",
          note: (t4a.active_channels && t4a.active_channels.length) ? `Channels: ${t4a.active_channels.join(', ')}` : `Active Ch: ${Object.keys(ap.active_channels || {}).join(', ') || ap.channel}`
        },
        {
          rank: "Rank 3",
          name: "Severe IE Mismatch",
          met: keys.has("SEVERE_IE_MISMATCH"),
          high: true,
          value: keys.has("SEVERE_IE_MISMATCH") ? "+55 pts" : "0 pts",
          note: `IE Status: ${d.ie_match_status || ap.ie_match_status}`
        },
        {
          rank: "Rank 4",
          name: "Channel Match Type B (Radio Ch != IE Tag 3)",
          met: keys.has("CHANNEL_MATCH_TYPE_B"),
          high: false,
          value: keys.has("CHANNEL_MATCH_TYPE_B") ? "+45 pts" : "0 pts",
          note: keys.has("CHANNEL_MATCH_TYPE_B") ? "Tag 3 spoof detected" : "Consistent"
        },
        {
          rank: "Rank 5",
          name: "BSSID Name Mutation (Option M2)",
          met: keys.has("BSSID_NAME_MUTATION"),
          high: false,
          value: keys.has("BSSID_NAME_MUTATION") ? "+45 pts" : "0 pts",
          note: ap.is_mutated ? "SSID changed on same MAC" : "Unchanged"
        },
        {
          rank: "Rank 6",
          name: "New AP Probation (<24h) / Unapproved Exact Whitelist",
          met: keys.has("NEW_AP_PROBATION") || keys.has("UNWHITELISTED_EXACT_SSID_FLOOR") || keys.has("NEW_AP_PROBATION_FLOOR") || keys.has("NEW_AP_PROBATION_OR_WL_FLOOR"),
          high: false,
          value: (() => {
            const parts = [];
            if (floorMap.UNWHITELISTED_EXACT_SSID_FLOOR) parts.push(`Floor ${floorMap.UNWHITELISTED_EXACT_SSID_FLOOR}`);
            if (floorMap.NEW_AP_PROBATION_FLOOR) parts.push(`Floor ${floorMap.NEW_AP_PROBATION_FLOOR}`);
            if (floorMap.NEW_AP_PROBATION_OR_WL_FLOOR) parts.push(`Floor ${floorMap.NEW_AP_PROBATION_OR_WL_FLOOR}`);
            if (ptsMap.NEW_AP_PROBATION) parts.push(`+${ptsMap.NEW_AP_PROBATION} pts`);
            return parts.length ? parts.join(' & ') : '0 pts';
          })(),
          note: `Uptime: ${fmtUptime(d.uptime_seconds)} | Exact WL: ${d.is_exact_whitelist ? 'Yes' : 'No'}`
        },
        {
          rank: "Rank 7",
          name: "Strict Beacon Timing / TSF Jitter (>20ms)",
          met: keys.has("STRICT_TIMING_JITTER"),
          high: false,
          value: keys.has("STRICT_TIMING_JITTER") ? "+20 pts" : "0 pts",
          note: t4b.sample_error_ms !== undefined ? `Error: ${t4b.sample_error_ms} ms` : "Not triggered"
        },
        {
          rank: "Rank 8",
          name: "RSSI Range Volatility (>15 dB jump)",
          met: keys.has("RSSI_VOLATILITY"),
          high: false,
          value: keys.has("RSSI_VOLATILITY") ? "+20 pts" : "0 pts",
          note: `Delta: ${d.rssi_volatility_db ?? ap.rssi_volatility_db ?? 0} dB`
        },
        {
          rank: "Rank 9a",
          name: "Partial IE Mismatch",
          met: keys.has("PARTIAL_IE_MISMATCH"),
          high: false,
          value: keys.has("PARTIAL_IE_MISMATCH") ? "+15 pts" : "0 pts",
          note: `IE Status: ${d.ie_match_status || ap.ie_match_status}`
        },
        {
          rank: "Rank 9b",
          name: "Non-Standard 2.4 GHz Channel (outside {1, 6, 11})",
          met: keys.has("NON_STANDARD_CHANNEL"),
          high: false,
          value: keys.has("NON_STANDARD_CHANNEL") ? "+15 pts" : "0 pts",
          note: `Ch ${ap.channel}`
        },
        {
          rank: "Rank 10",
          name: "100% Campus IE Blueprint Match (Sister SSID only)",
          met: keys.has("CAMPUS_BLUEPRINT_MATCH"),
          good: true,
          value: keys.has("CAMPUS_BLUEPRINT_MATCH") ? "-35 pts" : "0 pts",
          note: `Sister: ${d.is_sister_ssid ? 'Yes' : 'No'}`
        },
        {
          rank: "Stage 2.5",
          name: "Embedding Name Screener Gate (XGB >= 0.50 or eff_BGE >= 0.60)",
          met: Boolean(d.is_suspicious_name ?? ap.is_suspicious_name),
          high: false,
          value: (d.is_suspicious_name ?? ap.is_suspicious_name) ? "SUSPICIOUS" : "BENIGN",
          note: `XGB ${(ap.xgb_prob*100).toFixed(1)}% | BGE clean ${ap.bge_cos.toFixed(3)} (${ap.encryption})`
        },
      ];

      return rules.map(r => {
        const cls = r.met ? (r.good ? 'met-good' : (r.high ? 'met-high' : 'met')) : 'pass';
        return `<div class="rule-item ${cls}">
          <div><strong>${r.rank}</strong> · ${esc(r.name)} <span style="color:var(--muted); font-size:11px;">(${esc(r.note)})</span></div>
          <div class="rule-pts">${esc(r.value)}</div>
        </div>`;
      }).join('');
    }

    function renderTable() {
      const tbody = document.getElementById('ap-table-body');
      const tierRank = { HIGH: 3, MEDIUM: 2, LOW: 1 };

      let filtered = rawApsList.filter(ap => {
        if (searchQuery) {
          const reasonsTxt = ((ap.details && ap.details.reasons) || []).join(' ').toLowerCase();
          const hit = (ap.ssid || '').toLowerCase().includes(searchQuery)
            || (ap.bssid || '').toLowerCase().includes(searchQuery)
            || (ap.target_whitelist || '').toLowerCase().includes(searchQuery)
            || reasonsTxt.includes(searchQuery);
          if (!hit) return false;
        }
        if (filterTier !== 'ALL' && ap.risk_tier !== filterTier) return false;
        if (!matchesCriteriaFilter(ap)) return false;
        if (hideHidden && isHiddenSsid(ap)) return false;
        return true;
      });

      filtered.sort((a, b) => {
        let va, vb;
        if (sortColumn === 'risk_tier') {
          va = tierRank[a.risk_tier] || 0; vb = tierRank[b.risk_tier] || 0;
        } else if (sortColumn === 'raw_sum') {
          va = (a.details && a.details.raw_accumulated_score) || 0;
          vb = (b.details && b.details.raw_accumulated_score) || 0;
        } else if (sortColumn === 'floor') {
          va = (a.details && a.details.effective_floor) || 0;
          vb = (b.details && b.details.effective_floor) || 0;
        } else if (sortColumn === 'risk_score' || sortColumn === 'channel' || sortColumn === 'rssi') {
          va = Number(a[sortColumn]) ?? -999; vb = Number(b[sortColumn]) ?? -999;
        } else {
          va = String(a[sortColumn] || '').toLowerCase();
          vb = String(b[sortColumn] || '').toLowerCase();
        }
        if (va < vb) return sortAscending ? -1 : 1;
        if (va > vb) return sortAscending ? 1 : -1;
        return 0;
      });

      document.getElementById('table-count-badge').innerText = `Showing ${filtered.length} of ${rawApsList.length} APs`;

      if (filtered.length === 0) {
        tbody.innerHTML = '<tr><td colspan="9" style="text-align:center; color:var(--muted); padding:28px;">No matching access points.</td></tr>';
        return;
      }

      const htmlParts = [];
      filtered.forEach(ap => {
        const d = ap.details || {};
        const floorVal = d.effective_floor ?? 0;
        const rawVal = d.raw_accumulated_score ?? 0;
        const scoreColor = ap.risk_score >= 70 ? 'var(--rose)' : (ap.risk_score >= 30 ? 'var(--amber)' : 'var(--green)');
        const isExp = expandedBssids.has(ap.bssid);

        htmlParts.push(`
          <tr class="ap-row ${isExp ? 'expanded' : ''}" onclick="toggleInspect('${esc(ap.bssid)}', event)">
            <td><code>${esc(ap.bssid)}</code></td>
            <td><strong>${esc(ap.ssid)}</strong> ${ap.is_mutated ? '⚠️' : ''}</td>
            <td>
              <div class="score-box">
                <span class="score-num" style="color:${scoreColor};">${ap.risk_score}</span>
                <div class="score-sub">Floor: <strong>${floorVal}</strong><br>Raw: <strong>${rawVal}</strong></div>
              </div>
            </td>
            <td><span class="badge badge-${esc(ap.risk_tier)}">${esc(ap.risk_tier)}</span></td>
            <td>Ch ${ap.channel}</td>
            <td>${ap.rssi === -255 || ap.rssi === null ? 'N/A' : ap.rssi + ' dBm'}</td>
            <td style="font-size:11.5px;">
              <div>Target: <strong>${esc(ap.target_whitelist)}</strong></div>
              <div style="color:var(--muted);">XGB ${(ap.xgb_prob * 100).toFixed(0)}% · BGE ${ap.bge_cos.toFixed(2)} · ${esc(ap.encryption)}</div>
            </td>
            <td>${renderCriteriaPills(ap)}</td>
            <td onclick="event.stopPropagation()">
              <button class="btn btn-inspect" onclick="toggleInspect('${esc(ap.bssid)}', event)">${isExp ? 'Hide' : 'Details'}</button>
              ${ap.is_whitelisted
                ? `<button class="btn" style="background:#475569; color:#fff;" onclick="toggleWhitelist('${esc(ap.bssid)}', false)">Revoke</button>`
                : `<button class="btn btn-auth" onclick="toggleWhitelist('${esc(ap.bssid)}', true)">+ Auth</button>`}
            </td>
          </tr>
        `);

        if (isExp) {
          const reasons = (d.reasons && d.reasons.length)
            ? d.reasons.map(r => `<li>${esc(r)}</li>`).join('')
            : '<li style="color:var(--muted);">No risk reasons recorded (Score = 0).</li>';
          const srcLabel = d.criteria_source === 'live' ? 'Live Engine Trace' : 'Reconstructed from DB';

          htmlParts.push(`
            <tr class="detail-row">
              <td colspan="9">
                <div class="detail-grid">
                  <div class="detail-card">
                    <h4><span>Master Risk Criteria Matrix (Ranks 1–10 &amp; Stage 2.5)</span><span style="color:var(--muted); font-weight:500;">${srcLabel}</span></h4>
                    <div class="rule-list">${buildMasterChecklist(ap)}</div>
                  </div>
                  <div class="detail-card">
                    <h4><span>Score Formula &amp; Engine Reasons</span><span>Final = min(100, max(${floorVal}, ${rawVal})) = ${ap.risk_score}</span></h4>
                    <div class="kv-grid">
                      <div class="kv-item"><span>Authorized BSSID:</span> <strong>${ap.is_whitelisted ? 'Yes (Skips Embedding)' : 'No'}</strong></div>
                      <div class="kv-item"><span>Exact Whitelist SSID:</span> <strong>${d.is_exact_whitelist ? 'Yes' : 'No'}</strong></div>
                      <div class="kv-item"><span>Sister SSID:</span> <strong>${d.is_sister_ssid ? 'Yes' : 'No'}</strong></div>
                      <div class="kv-item"><span>Continuous Uptime:</span> <strong>${fmtUptime(d.uptime_seconds)}</strong></div>
                      <div class="kv-item"><span>BGE Raw / Clean:</span> <strong>${ap.bge_cos_raw.toFixed(3)} / ${ap.bge_cos.toFixed(3)}</strong></div>
                      <div class="kv-item"><span>IE Blueprint:</span> <strong>${esc(d.ie_match_status || ap.ie_match_status)}</strong></div>
                    </div>
                    <div style="font-size:11px; text-transform:uppercase; color:var(--muted); margin-bottom:6px;">Engine Reason Log</div>
                    <ul class="reason-list">${reasons}</ul>
                  </div>
                </div>
              </td>
            </tr>
          `);
        }
      });

      tbody.innerHTML = htmlParts.join('');
    }

    async function updateDashboard() {
      try {
        const [st, aps] = await Promise.all([
          fetch('/api/status').then(r => r.json()),
          fetch('/api/criteria-aps').then(r => r.json()),
        ]);
        const badge = document.getElementById('db-badge');
        if (st.db_connected) {
          badge.innerText = `● DB Connected: ${st.db_path.split(/[\\/]/).pop()}`;
          badge.style.borderColor = 'var(--green)';
          badge.style.color = 'var(--green)';
        } else {
          badge.innerText = '⚠ DB Disconnected';
          badge.style.borderColor = 'var(--rose)';
          badge.style.color = 'var(--rose)';
        }
        document.getElementById('cnt-high').innerText = st.high_threats || 0;
        document.getElementById('cnt-med').innerText = st.medium_threats || 0;
        document.getElementById('cnt-low').innerText = st.low_threats || 0;
        document.getElementById('cnt-auth').innerText = st.authorized_aps || 0;
        document.getElementById('cnt-total').innerText = st.total_aps || 0;
        document.getElementById('cnt-detailed').innerText = st.detailed_aps || 0;

        if (Array.isArray(aps)) {
          rawApsList = aps;
          renderTable();
        }
      } catch (e) {
        console.error('Poll error:', e);
      }
    }

    async function toggleWhitelist(bssid, add) {
      await fetch(add ? '/api/whitelist/add' : '/api/whitelist/remove', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ bssid })
      });
      updateDashboard();
    }

    setInterval(updateDashboard, 2500);
    updateDashboard();
  </script>
</body>
</html>
"""


def main():
    global GLOBAL_DB_PATH
    parser = argparse.ArgumentParser(description="Wi-Fi IDS v2.2.0 - Risk Score Criteria Breakdown Dashboard (:8081)")
    parser.add_argument("--db", type=str, default=DEFAULT_DB_FILE, help="Path to SQLite database file")
    parser.add_argument("--port", "-p", type=int, default=8081, help="Web server port (default: 8081)")
    args = parser.parse_args()

    GLOBAL_DB_PATH = os.path.abspath(args.db)
    server = HTTPServer(("0.0.0.0", args.port), CriteriaDashboardHandler)
    print(f"[+] Risk Criteria Dashboard active at: http://0.0.0.0:{args.port} (DB: {GLOBAL_DB_PATH})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()
