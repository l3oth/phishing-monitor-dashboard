"""
Phishing Monitor Dashboard
Reads JSON log file and displays full analysis results.
Run: python dashboard.py  →  open http://localhost:5001
"""

import os
import json
from flask import Flask, jsonify, render_template_string
from dotenv import load_dotenv

load_dotenv()
app = Flask(__name__)
LOG_FILE = os.getenv("LOG_FILE", "sample_data/phishing_monitor.jsonl")


def read_log() -> list:
    if not os.path.exists(LOG_FILE):
        return []
    emails = []
    with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                record["id"] = i
                emails.append(record)
            except json.JSONDecodeError:
                continue
    return list(reversed(emails))


def read_sandbox_log() -> list:
    """Read sandbox reports from JSON log."""
    log = os.getenv("SANDBOX_LOG", "sample_data/sandbox_reports.jsonl")
    if not os.path.exists(log):
        return []
    reports = []
    with open(log, "r", encoding="utf-8", errors="replace") as f:
        for i, line in enumerate(f):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
                r["id"] = i
                reports.append(r)
            except json.JSONDecodeError:
                continue
    return list(reversed(reports))


def get_stats(emails: list) -> dict:
    if not emails:
        return {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "avg_score": 0, "malicious_urls": 0, "dangerous_attachments": 0}
    return {
        "total": len(emails),
        "critical": sum(1 for e in emails if e.get("level") == "critical"),
        "high":     sum(1 for e in emails if e.get("level") == "high"),
        "medium":   sum(1 for e in emails if e.get("level") == "medium"),
        "low":      sum(1 for e in emails if e.get("level") == "low"),
        "avg_score": round(sum(e.get("final_score", 0) for e in emails) / len(emails)),
        "malicious_urls": sum(
            sum(1 for u in e.get("urls", []) if u.get("verdict") == "MALICIOUS")
            for e in emails
        ),
        "dangerous_attachments": sum(
            sum(1 for a in e.get("attachments", []) if a.get("verdict") in ("MALICIOUS", "DANGEROUS"))
            for e in emails
        ),
    }


HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Phishing Monitor</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');

:root {
  --navy: #1a2f5e;
  --navy-dark: #0f1e3d;
  --navy-light: #eef2f9;
  --red: #c0202a;
  --red-dim: rgba(192,32,42,0.08);
  --orange: #d35400;
  --orange-dim: rgba(211,84,0,0.08);
  --blue: #1a2f5e;
  --blue-dim: rgba(26,47,94,0.08);
  --green: #2e7d32;
  --green-dim: rgba(46,125,50,0.08);
  --bg: #f0f3f8;
  --bg2: #ffffff;
  --bg3: #e8edf5;
  --border: #cdd6e8;
  --text: #0f1e3d;
  --text2: #3a4f72;
  --text3: #7a8faa;
  --font: 'Inter', sans-serif;
  --mono: 'JetBrains Mono', monospace;
}

*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
html{font-size:14px}
body{font-family:var(--font);background:var(--bg);color:var(--text);min-height:100vh}

/* ── Header ── */
header{
  background:var(--navy-dark);
  border-bottom:3px solid var(--red);
  height:70px;padding:0 2rem;
  display:flex;align-items:center;justify-content:space-between;
  position:sticky;top:0;z-index:100;
  box-shadow:0 2px 20px rgba(15,30,61,0.35);
}
.hdr-left{display:flex;align-items:center;gap:16px}
.hdr-logo{display:flex;align-items:center;gap:12px}
.hdr-logo-img{height:46px;width:auto}
.hdr-divider{width:1px;height:36px;background:rgba(255,255,255,0.18)}
.hdr-text{display:flex;flex-direction:column;gap:1px}
.hdr-brand{font-size:13px;font-weight:700;color:#ffffff;letter-spacing:0.01em}
.hdr-sub{font-size:11px;color:rgba(255,255,255,0.55);font-weight:400}
.live-pill{
  display:flex;align-items:center;gap:6px;
  font-size:11px;font-weight:500;color:#ffffff;
  background:rgba(255,255,255,0.1);border:1px solid rgba(255,255,255,0.2);
  padding:5px 14px;border-radius:99px;
}
.live-dot{width:7px;height:7px;background:#4caf50;border-radius:50%;animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:0.25}}

/* ── Layout ── */
main{max-width:1280px;margin:0 auto;padding:1.75rem 2rem}

/* ── Stats ── */
.stats{display:grid;grid-template-columns:repeat(8,1fr);gap:10px;margin-bottom:1.75rem}
.stat{background:var(--bg2);border:1px solid var(--border);border-radius:10px;padding:14px 16px;box-shadow:0 1px 3px rgba(0,61,122,0.05)}
.stat-label{font-size:10px;font-weight:600;text-transform:uppercase;letter-spacing:0.07em;color:var(--text3);margin-bottom:6px}
.stat-value{font-size:26px;font-weight:700;line-height:1;letter-spacing:-0.02em;color:var(--text)}
.stat.s-critical{border-top:3px solid var(--red)}
.stat.s-critical .stat-value{color:var(--red)}
.stat.s-high{border-top:3px solid var(--orange)}
.stat.s-high .stat-value{color:var(--orange)}
.stat.s-medium{border-top:3px solid var(--blue)}
.stat.s-medium .stat-value{color:var(--blue)}
.stat.s-low{border-top:3px solid var(--green)}
.stat.s-low .stat-value{color:var(--green)}
.stat.s-avg{border-top:3px solid var(--navy-dark)}
.stat.s-avg .stat-value{color:var(--navy-dark)}
.stat.s-urls{border-top:3px solid #8e44ad}
.stat.s-urls .stat-value{color:#8e44ad}
.stat.s-att{border-top:3px solid #e74c3c}
.stat.s-att .stat-value{color:#e74c3c}

/* ── Toolbar ── */
.toolbar{display:flex;align-items:center;justify-content:space-between;margin-bottom:1rem;flex-wrap:wrap;gap:8px}
.toolbar-left{display:flex;gap:6px;flex-wrap:wrap}
.filters button{
  font-size:12px;font-weight:500;padding:6px 14px;
  border-radius:99px;border:1px solid var(--border);
  background:var(--bg2);color:var(--text2);cursor:pointer;transition:all .15s;
}
.filters button:hover{border-color:var(--navy);color:var(--navy)}
.filters button.active{background:var(--navy-dark);border-color:var(--navy-dark);color:#fff}
.count-tag{font-size:12px;color:var(--text3);background:var(--bg3);border:1px solid var(--border);padding:4px 12px;border-radius:99px}

/* ── Email Cards ── */
.email-list{display:flex;flex-direction:column;gap:10px}
.ecard{
  background:var(--bg2);border:1px solid var(--border);
  border-radius:10px;overflow:hidden;
  box-shadow:0 1px 3px rgba(0,61,122,0.05);
  transition:box-shadow .15s,border-color .15s;
}
.ecard:hover{box-shadow:0 3px 14px rgba(0,61,122,0.10);border-color:#b0c4d8}
.ecard.lv-critical{border-left:4px solid var(--red)}
.ecard.lv-high    {border-left:4px solid var(--orange)}
.ecard.lv-medium  {border-left:4px solid var(--blue)}
.ecard.lv-low     {border-left:4px solid var(--green)}

/* Card header row */
.ecard-hdr{display:flex;align-items:center;gap:12px;padding:14px 16px;cursor:pointer;user-select:none}
.score-ring{
  width:46px;height:46px;border-radius:50%;
  display:flex;align-items:center;justify-content:center;
  font-size:13px;font-weight:700;flex-shrink:0;
  font-family:var(--mono);
}
.score-ring.critical{background:var(--red-dim);color:var(--red);border:1.5px solid rgba(192,57,43,0.3)}
.score-ring.high    {background:var(--orange-dim);color:var(--orange);border:1.5px solid rgba(211,84,0,0.3)}
.score-ring.medium  {background:var(--blue-dim);color:var(--blue);border:1.5px solid rgba(21,101,192,0.3)}
.score-ring.low     {background:var(--green-dim);color:var(--green);border:1.5px solid rgba(0,166,81,0.3)}

.ecard-meta{flex:1;min-width:0}
.ecard-subject{font-size:14px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-bottom:2px}
.ecard-from{font-size:12px;color:var(--text2);font-family:var(--mono);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ecard-right{display:flex;flex-direction:column;align-items:flex-end;gap:4px;flex-shrink:0}
.verdict-tag{font-size:11px;font-weight:700;padding:3px 10px;border-radius:4px;letter-spacing:0.04em}
.verdict-tag.critical{background:var(--red-dim);color:var(--red)}
.verdict-tag.high    {background:var(--orange-dim);color:var(--orange)}
.verdict-tag.medium  {background:var(--blue-dim);color:var(--blue)}
.verdict-tag.low     {background:var(--green-dim);color:var(--green)}
.ecard-time{font-size:11px;color:var(--text3);font-family:var(--mono)}
.chevron{color:var(--text3);font-size:11px;margin-left:6px;transition:transform .2s;flex-shrink:0}
.chevron.open{transform:rotate(180deg)}

/* Score bar */
.score-bar-wrap{padding:0 16px 2px}
.score-bar-bg{height:3px;background:var(--bg3);border-radius:99px;overflow:hidden}
.score-bar-fill{height:100%;border-radius:99px;transition:width .5s ease}

/* Card body */
.ecard-body{display:none;padding:4px 16px 16px}
.ecard-body.open{display:block}

/* Auth row */
.auth-row{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap}
.auth-badge{
  display:flex;align-items:center;gap:5px;
  font-size:11px;font-weight:600;padding:4px 10px;
  border-radius:6px;font-family:var(--mono);
}
.auth-badge.pass{background:var(--green-dim);color:var(--green)}
.auth-badge.fail{background:var(--red-dim);color:var(--red)}
.auth-badge.none{background:var(--bg3);color:var(--text3)}
.auth-badge.softfail{background:var(--orange-dim);color:var(--orange)}

/* Analysis grid */
.analysis-grid{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;margin-bottom:12px}
.analysis-section{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:12px 14px}
.section-hdr{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
.section-title{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:0.07em;color:var(--navy-dark)}
.section-score{font-size:11px;font-weight:600;color:var(--text2);background:var(--bg2);padding:2px 8px;border-radius:99px;border:1px solid var(--border)}
.finding-item{display:flex;gap:6px;align-items:flex-start;margin-bottom:5px;font-size:12px;color:var(--text2);line-height:1.4}
.finding-item::before{content:"→";color:var(--text3);flex-shrink:0;margin-top:1px}
.finding-item.ok{color:var(--green)}
.finding-item.ok::before{content:"✓";color:var(--green)}

/* URL table */
.url-table{width:100%;border-collapse:collapse;font-size:12px;margin-top:6px}
.url-table th{text-align:left;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:var(--text3);padding:5px 8px;border-bottom:1px solid var(--border)}
.url-table td{padding:6px 8px;border-bottom:1px solid var(--border);vertical-align:top;font-family:var(--mono);font-size:11px;color:var(--text2)}
.url-table tr:last-child td{border-bottom:none}
.vt-malicious{color:var(--red);font-weight:700}
.vt-clean{color:var(--green);font-weight:600}
.vt-suspicious{color:var(--orange);font-weight:600}

/* Attachment table */
.att-table{width:100%;border-collapse:collapse;font-size:12px;margin-top:6px}
.att-table th{text-align:left;font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:0.06em;color:var(--text3);padding:5px 8px;border-bottom:1px solid var(--border)}
.att-table td{padding:6px 8px;border-bottom:1px solid var(--border);font-family:var(--mono);font-size:11px;color:var(--text2)}
.att-table tr:last-child td{border-bottom:none}

.verdict-pill{font-size:10px;font-weight:700;padding:2px 8px;border-radius:4px;display:inline-block;letter-spacing:0.04em}
.verdict-pill.MALICIOUS,.verdict-pill.DANGEROUS{background:var(--red-dim);color:var(--red)}
.verdict-pill.SUSPICIOUS,.verdict-pill.REVIEW{background:var(--orange-dim);color:var(--orange)}
.verdict-pill.CLEAN{background:var(--green-dim);color:var(--green)}
.verdict-pill.UNKNOWN{background:var(--bg3);color:var(--text3)}

.flag-tag{font-size:10px;padding:1px 6px;border-radius:3px;background:var(--orange-dim);color:var(--orange);display:inline-block;margin:1px}

/* Divider */
hr.div{border:none;border-top:1px solid var(--border);margin:10px 0}

/* Empty */
.empty{text-align:center;padding:4rem 2rem;color:var(--text3)}
.empty svg{margin-bottom:1rem;opacity:0.3}
.empty p{font-size:14px;line-height:1.6}

/* Section label for full-width sections */
.full-section{grid-column:1/-1}

::-webkit-scrollbar{width:6px}
::-webkit-scrollbar-track{background:var(--bg)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
::-webkit-scrollbar-thumb:hover{background:var(--navy)}

@media(max-width:900px){.stats{grid-template-columns:repeat(4,1fr)}.analysis-grid{grid-template-columns:1fr}}
@media(max-width:600px){.stats{grid-template-columns:repeat(2,1fr)};main{padding:1rem}}
</style>
</head>
<body>

<header>
  <div class="hdr-left">
    <div class="hdr-logo">
      <svg class="hdr-logo-img" viewBox="0 0 24 24" width="40" height="40" fill="none" stroke="#fff" stroke-width="1.8" stroke-linejoin="round" aria-label="logo"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" fill="#c0202a" stroke="#fff"/><path d="M8.5 12.2l2.4 2.4 4.6-4.8" stroke="#fff" stroke-linecap="round"/></svg>
    </div>
    <div class="hdr-divider"></div>
    <div class="hdr-text">
      <span class="hdr-brand">Phishing Monitor — Email Analysis Dashboard</span>
      <span class="hdr-sub">Email analysis · threat intelligence · sandbox</span>
    </div>
  </div>
  <div style="display:flex;align-items:center;gap:12px">
    <div style="display:flex;gap:0;border:1px solid rgba(255,255,255,0.2);border-radius:6px;overflow:hidden">
      <button onclick="showTab('emails')" id="tab-emails" style="padding:6px 14px;font-size:12px;font-weight:600;cursor:pointer;background:rgba(255,255,255,0.15);color:#fff;border:none;border-right:1px solid rgba(255,255,255,0.2)">📧 Emails</button>
      <button onclick="showTab('sandbox')" id="tab-sandbox" style="padding:6px 14px;font-size:12px;font-weight:600;cursor:pointer;background:transparent;color:rgba(255,255,255,0.6);border:none">🧪 Sandbox</button>
    </div>
    <div class="live-pill">
      <div class="live-dot"></div>
      Live · 15s
    </div>
  </div>
</header>

<main>

  <!-- Stats -->
  <div class="stats" id="stats">
    <div class="stat"><div class="stat-label">Total analyzed</div><div class="stat-value" id="s-total">—</div></div>
    <div class="stat s-critical"><div class="stat-label">Critical</div><div class="stat-value" id="s-critical">—</div></div>
    <div class="stat s-high"><div class="stat-label">High</div><div class="stat-value" id="s-high">—</div></div>
    <div class="stat s-medium"><div class="stat-label">Medium</div><div class="stat-value" id="s-medium">—</div></div>
    <div class="stat s-low"><div class="stat-label">Safe</div><div class="stat-value" id="s-low">—</div></div>
    <div class="stat s-avg"><div class="stat-label">Avg score</div><div class="stat-value" id="s-avg">—</div></div>
    <div class="stat s-urls"><div class="stat-label">Malicious URLs</div><div class="stat-value" id="s-urls">—</div></div>
    <div class="stat s-att"><div class="stat-label">Bad attachments</div><div class="stat-value" id="s-att">—</div></div>
  </div>

  <!-- Toolbar -->
  <div class="toolbar">
    <div class="toolbar-left filters">
      <button class="active" onclick="setFilter('all',this)">All</button>
      <button onclick="setFilter('critical',this)">🔴 Critical</button>
      <button onclick="setFilter('high',this)">🟠 High</button>
      <button onclick="setFilter('medium',this)">🔵 Suspicious</button>
      <button onclick="setFilter('low',this)">🟢 Safe</button>
    </div>
    <span class="count-tag" id="count-tag">0 emails</span>
  </div>

  <!-- Email list -->
  <div id="section-emails">
    <div class="email-list" id="email-list">
      <div class="empty">
        <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
        <p>No emails analyzed yet.<br>Set <strong>LOG_FILE</strong> to a JSON-lines file of analysis results.</p>
      </div>
    </div>
  </div>

  <!-- Sandbox reports -->
  <div id="section-sandbox" style="display:none">
    <div style="margin-bottom:1rem;display:flex;align-items:center;justify-content:space-between">
      <div>
        <div style="font-size:13px;font-weight:700;color:var(--navy-dark);text-transform:uppercase;letter-spacing:0.06em">Sandbox Execution Reports</div>
        <div style="font-size:12px;color:var(--text3);margin-top:2px">CAPEv2 — Behavioral Sandbox Execution Reports</div>
      </div>
      <span class="count-tag" id="sandbox-count">0 reports</span>
    </div>
    <div id="sandbox-list">
      <div class="empty"><p>No sandbox reports yet.<br>Add <strong>CAPE_API_URL</strong> to .env and send a suspicious email.</p></div>
    </div>
  </div>

</main>

<script>
let allEmails = [], activeFilter = 'all';

const BAR_COLORS = {critical:'#c0392b',high:'#d35400',medium:'#1565c0',low:'#00a651'};

function setFilter(f, btn) {
  activeFilter = f;
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  render();
}

function esc(s){ return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }

function authBadge(label, val) {
  const v = (val||'NONE').toUpperCase();
  const cls = v==='PASS'?'pass':v==='FAIL'?'fail':v==='SOFTFAIL'?'softfail':'none';
  return `<span class="auth-badge ${cls}">${label}: ${v}</span>`;
}

function findingsList(findings, category) {
  if (!findings || findings.length===0) return '<div class="finding-item ok">No issues detected</div>';
  return findings.map(f => {
    const ok = f.toLowerCase().includes('no suspicious') || f.toLowerCase().includes('no issues') || f.toLowerCase().includes('not found') || f.toLowerCase().includes('no urls') || f.toLowerCase().includes('no attachments');
    return `<div class="finding-item ${ok?'ok':''}">${esc(f)}</div>`;
  }).join('');
}

function urlTable(urls) {
  if (!urls || urls.length===0) return '<div style="font-size:12px;color:var(--text3);padding:4px 0">No URLs found</div>';
  return `<table class="url-table">
    <thead><tr><th>Domain</th><th>VT Score</th><th>Verdict</th><th>Flags</th></tr></thead>
    <tbody>${urls.map(u => {
      const vtCls = u.vt_malicious > 0 ? 'vt-malicious' : u.vt_suspicious > 0 ? 'vt-suspicious' : 'vt-clean';
      const vtVal = u.vt_score ? `<span class="${vtCls}">${esc(u.vt_score)}</span>` : '<span style="color:var(--text3)">—</span>';
      const flags = (u.heuristic_flags||[]).slice(0,2).map(f=>`<span class="flag-tag">${esc(f)}</span>`).join('');
      return `<tr>
        <td>${esc(u.domain)}</td>
        <td>${vtVal}</td>
        <td><span class="verdict-pill ${esc(u.verdict)}">${esc(u.verdict)}</span></td>
        <td>${flags||'—'}</td>
      </tr>`;
    }).join('')}</tbody>
  </table>`;
}

function attTable(atts) {
  if (!atts || atts.length===0) return '<div style="font-size:12px;color:var(--text3);padding:4px 0">No attachments</div>';
  return `<table class="att-table">
    <thead><tr><th>Filename</th><th>Type</th><th>SHA256</th><th>VT</th><th>Verdict</th></tr></thead>
    <tbody>${atts.map(a => {
      const sha = a.sha256 ? a.sha256.slice(0,16)+'…' : '—';
      const vtVal = a.vt_score || '—';
      return `<tr>
        <td>${esc(a.filename)}</td>
        <td>${esc(a.extension||a.mime_type||'—')}</td>
        <td style="font-size:10px">${esc(sha)}</td>
        <td>${esc(vtVal)}</td>
        <td><span class="verdict-pill ${esc(a.verdict)}">${esc(a.verdict)}</span></td>
      </tr>`;
    }).join('')}</tbody>
  </table>`;
}

function renderCard(e) {
  const lv = e.level || 'low';
  const barColor = BAR_COLORS[lv] || '#888';
  const score = e.final_score || 0;

  return `
  <div class="ecard lv-${lv}" id="card-${e.id}">
    <div class="ecard-hdr" onclick="toggle(${e.id})">
      <div class="score-ring ${lv}">${score}</div>
      <div class="ecard-meta">
        <div class="ecard-subject">${esc(e.subject||'(no subject)')}</div>
        <div class="ecard-from">${esc(e.sender||'unknown')}</div>
      </div>
      <div class="ecard-right">
        <span class="verdict-tag ${lv}">${esc(e.verdict||'SAFE')}</span>
        <span class="ecard-time">${esc(e.timestamp||'')}</span>
      </div>
      <span class="chevron" id="chev-${e.id}">▼</span>
    </div>

    <div class="score-bar-wrap">
      <div class="score-bar-bg">
        <div class="score-bar-fill" style="width:${score}%;background:${barColor}"></div>
      </div>
    </div>

    <div class="ecard-body" id="body-${e.id}">
      <hr class="div"/>

      <!-- Auth badges -->
      <div class="auth-row">
        ${authBadge('SPF', e.spf)}
        ${authBadge('DKIM', e.dkim)}
        ${authBadge('DMARC', e.dmarc)}
        ${e.originating_ip ? `<span class="auth-badge none">IP: ${esc(e.originating_ip)}</span>` : ''}
      </div>

      <!-- Score breakdown -->
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px">
        ${[
          ['Header', e.header_score, '30%'],
          ['Subject', e.subject_score, '10%'],
          ['Body', e.body_score, '15%'],
          ['URL', e.url_score, '25%'],
          ['Attachment', e.attachment_score, '20%'],
        ].map(([label, sc, w]) => `
          <div style="flex:1;min-width:80px;background:var(--bg3);border:1px solid var(--border);border-radius:6px;padding:8px 10px;text-align:center">
            <div style="font-size:10px;font-weight:700;text-transform:uppercase;color:var(--text3);letter-spacing:0.05em">${label}</div>
            <div style="font-size:18px;font-weight:700;color:var(--navy)">${sc||0}</div>
            <div style="font-size:10px;color:var(--text3)">weight ${w}</div>
          </div>`).join('')}
      </div>

      <!-- Analysis sections -->
      <div class="analysis-grid">
        <div class="analysis-section">
          <div class="section-hdr">
            <span class="section-title">Header Analysis</span>
            <span class="section-score">${e.header_score||0}/100</span>
          </div>
          ${findingsList(e.header_findings)}
        </div>
        <div class="analysis-section">
          <div class="section-hdr">
            <span class="section-title">Subject Analysis</span>
            <span class="section-score">${e.subject_score||0}/100</span>
          </div>
          ${findingsList(e.subject_findings)}
        </div>
        <div class="analysis-section">
          <div class="section-hdr">
            <span class="section-title">Body Analysis</span>
            <span class="section-score">${e.body_score||0}/100</span>
          </div>
          ${findingsList(e.body_findings)}
        </div>
        <div class="analysis-section">
          <div class="section-hdr">
            <span class="section-title">URL Analysis</span>
            <span class="section-score">${e.url_score||0}/100</span>
          </div>
          ${findingsList(e.url_findings)}
        </div>
        <div class="analysis-section full-section">
          <div class="section-hdr">
            <span class="section-title">URL Details</span>
            <span class="section-score">${(e.urls||[]).length} URL(s)</span>
          </div>
          ${urlTable(e.urls)}
        </div>
        <div class="analysis-section full-section">
          <div class="section-hdr">
            <span class="section-title">Attachment Analysis</span>
            <span class="section-score">${(e.attachments||[]).length} file(s)</span>
          </div>
          ${findingsList(e.attachment_findings)}
          ${attTable(e.attachments)}
        </div>
      </div>
    </div>
  </div>`;
}

function toggle(id) {
  const body = document.getElementById('body-'+id);
  const chev = document.getElementById('chev-'+id);
  body.classList.toggle('open');
  chev.classList.toggle('open');
}

function render() {
  const filtered = activeFilter==='all' ? allEmails : allEmails.filter(e => e.level===activeFilter);
  document.getElementById('count-tag').textContent = filtered.length + ' email' + (filtered.length!==1?'s':'');
  const list = document.getElementById('email-list');
  if (filtered.length===0) {
    list.innerHTML = `<div class="empty"><p>No ${activeFilter==='all'?'':''+activeFilter+' '}emails found.</p></div>`;
    return;
  }
  list.innerHTML = filtered.map(renderCard).join('');
}

function showTab(tab) {
  document.getElementById('section-emails').style.display = tab === 'emails' ? 'block' : 'none';
  document.getElementById('section-sandbox').style.display = tab === 'sandbox' ? 'block' : 'none';
  document.getElementById('tab-emails').style.background = tab === 'emails' ? 'rgba(255,255,255,0.15)' : 'transparent';
  document.getElementById('tab-emails').style.color = tab === 'emails' ? '#fff' : 'rgba(255,255,255,0.6)';
  document.getElementById('tab-sandbox').style.background = tab === 'sandbox' ? 'rgba(255,255,255,0.15)' : 'transparent';
  document.getElementById('tab-sandbox').style.color = tab === 'sandbox' ? '#fff' : 'rgba(255,255,255,0.6)';
}

function renderSandboxVerdict(v) {
  const colors = { malicious: ['#c0202a','#fff0f0'], suspicious: ['#d35400','#fff7ed'], 'no specific threat': ['#2e7d32','#f0fff4'], whitelisted: ['#2e7d32','#f0fff4'] };
  const [c, bg] = colors[(v||'').toLowerCase()] || ['#64748b','#f0f3f8'];
  return `<span style="font-size:11px;font-weight:700;padding:3px 10px;border-radius:4px;background:${bg};color:${c}">${(v||'UNKNOWN').toUpperCase()}</span>`;
}

function renderSandboxCard(r) {
  const isFile = !!r.filename;
  const title = isFile ? r.filename : (r.url || 'Unknown');
  const score = r.threat_score || 0;
  const scoreColor = score >= 70 ? '#c0202a' : score >= 40 ? '#d35400' : '#2e7d32';

  const networkRows = (r.contacted_hosts || []).slice(0,5).map(h =>
    `<tr><td>Host</td><td style="font-family:var(--mono)">${esc(h)}</td></tr>`).join('') +
    (r.http_requests || []).slice(0,3).map(u =>
    `<tr><td>HTTP</td><td style="font-family:var(--mono);word-break:break-all">${esc(u)}</td></tr>`).join('');

  const sigRows = (r.signatures || []).slice(0,5).map(s =>
    `<div style="font-size:11px;padding:3px 0;color:#d35400">⚠️ ${esc(s)}</div>`).join('');

  const mitreRows = (r.mitre_attck || []).slice(0,5).map(m =>
    `<div style="font-size:11px;padding:3px 0;color:#1a2f5e">🎯 ${esc(m)}</div>`).join('');

  return `<div class="ecard" style="margin-bottom:10px">
    <div class="ecard-hdr" onclick="this.nextElementSibling.nextElementSibling.classList.toggle('open');this.querySelector('.chevron').classList.toggle('open')">
      <div class="score-ring ${score>=70?'critical':score>=40?'high':'low'}" style="font-size:12px">${score}</div>
      <div class="ecard-meta">
        <div class="ecard-subject">${isFile?'📎':'🔗'} ${esc(title)}</div>
        <div class="ecard-from">${esc(r.environment||'')} · ${esc(r.submitted_at||r.completed_at||'')}</div>
      </div>
      <div class="ecard-right">
        ${renderSandboxVerdict(r.verdict)}
        ${r.vx_family ? `<span style="font-size:11px;color:#c0202a;font-weight:600">${esc(r.vx_family)}</span>` : ''}
      </div>
      <span class="chevron">▼</span>
    </div>
    <div class="score-bar-wrap"><div class="score-bar-bg"><div class="score-bar-fill" style="width:${score}%;background:${scoreColor}"></div></div></div>
    <div class="ecard-body">
      <hr class="div"/>
      <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:12px">
        ${[['Network','total_network_connections'],['Processes','total_processes'],['Files','total_files_modified'],['Registry','total_registry_keys']].map(([l,k])=>
          `<div style="background:var(--bg3);border-radius:6px;padding:8px 10px;text-align:center">
            <div style="font-size:10px;color:var(--text3);font-weight:700;text-transform:uppercase">${l}</div>
            <div style="font-size:20px;font-weight:700;color:var(--navy-dark)">${r[k]||0}</div>
          </div>`).join('')}
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
        <div class="analysis-section">
          <div class="section-hdr"><span class="section-title">Network Activity</span></div>
          ${networkRows ? `<table style="width:100%;font-size:11px;border-collapse:collapse"><tbody>${networkRows}</tbody></table>` : '<div class="no-items">No network activity</div>'}
        </div>
        <div class="analysis-section">
          <div class="section-hdr"><span class="section-title">Behavioral Signatures</span></div>
          ${sigRows || '<div class="no-items">No signatures detected</div>'}
          ${mitreRows ? `<div style="margin-top:8px"><div style="font-size:10px;font-weight:700;color:var(--navy-dark);text-transform:uppercase;margin-bottom:4px">MITRE ATT&CK</div>${mitreRows}</div>` : ''}
        </div>
      </div>
      ${r.report_url ? `<div style="margin-top:10px;font-size:11px"><a href="${esc(r.report_url)}" target="_blank" style="color:var(--navy-dark);font-weight:600">🔗 View full report on CAPEv2 →</a></div>` : ''}
      ${r.error ? `<div style="margin-top:8px;padding:8px 10px;background:#fff0f0;border-radius:6px;font-size:12px;color:#c0202a">❌ ${esc(r.error)}</div>` : ''}
    </div>
  </div>`;
}

async function fetchSandbox() {
  try {
    const res = await fetch('/api/sandbox');
    const data = await res.json();
    document.getElementById('sandbox-count').textContent = data.total + ' report' + (data.total !== 1 ? 's' : '');
    const list = document.getElementById('sandbox-list');
    if (!data.reports || data.reports.length === 0) {
      list.innerHTML = '<div class="empty"><p>No sandbox reports yet.<br>Add <strong>CAPE_API_URL</strong> to .env and send a suspicious email.</p></div>';
    } else {
      list.innerHTML = data.reports.map(renderSandboxCard).join('');
    }
  } catch(e) { console.error('Sandbox fetch error:', e); }
}

async function fetchData() {
  try {
    const res = await fetch('/api/emails');
    const data = await res.json();
    allEmails = data.emails;
    const s = data.stats;
    document.getElementById('s-total').textContent    = s.total;
    document.getElementById('s-critical').textContent = s.critical;
    document.getElementById('s-high').textContent     = s.high;
    document.getElementById('s-medium').textContent   = s.medium;
    document.getElementById('s-low').textContent      = s.low;
    document.getElementById('s-avg').textContent      = s.avg_score;
    document.getElementById('s-urls').textContent     = s.malicious_urls;
    document.getElementById('s-att').textContent      = s.dangerous_attachments;
    render();
  } catch(e) { console.error('Fetch error:', e); }
}

fetchData();
fetchSandbox();
setInterval(() => { fetchData(); fetchSandbox(); }, 15000);
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(HTML)


@app.route("/api/emails")
def api_emails():
    emails = read_log()
    stats = get_stats(emails)
    return jsonify({"emails": emails, "stats": stats})


@app.route("/api/sandbox")
def api_sandbox():
    reports = read_sandbox_log()
    return jsonify({"reports": reports, "total": len(reports)})


if __name__ == "__main__":
    print("=" * 55)
    print("  Phishing Monitor Dashboard")
    print("  http://localhost:5001")
    print("=" * 55)
    app.run(debug=False, port=5001)
