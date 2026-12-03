# Phishing Monitor Dashboard

A single-file Flask web application that displays the results of an automated e-mail phishing analysis pipeline: per-e-mail risk scores, SPF/DKIM/DMARC status, URL and attachment findings (with VirusTotal results), and sandbox behavioral reports with MITRE ATT&CK techniques.

![E-mails tab](docs/dashboard-emails.png)
![Sandbox tab](docs/dashboard-sandbox.png)

## Features
- Summary cards: total analyzed, critical / high / medium / safe, average score, malicious URLs, dangerous attachments
- Severity filters and expandable e-mail cards with the weighted score breakdown (header 30 %, subject 10 %, body 15 %, URL 25 %, attachment 20 %)
- Per-category findings, URL table (domain, VirusTotal score, verdict, flags) and attachment table (SHA-256, verdict)
- **Sandbox** tab: verdict, threat score, network / process / file / registry counters, behavioral signatures, MITRE ATT&CK techniques
- Auto-refresh every 15 s through a small JSON API (`/api/emails`, `/api/sandbox`)
- No database and no build step: it reads JSON-lines files, so any pipeline can feed it

## Run
```bash
pip install -r requirements.txt
python dashboard.py
# open http://localhost:5001
```
It starts with synthetic sample data from `sample_data/`. To use your own data:
```bash
LOG_FILE=path/to/results.jsonl SANDBOX_LOG=path/to/sandbox.jsonl python dashboard.py
```

## Data format (one JSON object per line)
E-mail record (main fields): `timestamp, sender, subject, spf, dkim, dmarc, header_score, subject_score, body_score, url_score, attachment_score, *_findings[], urls[], attachments[], final_score, verdict, level`.
Sandbox record: `filename | url, environment, verdict, threat_score, signatures[], mitre_attck[], contacted_hosts[], http_requests[], total_* counters, report_url, error`.
See `sample_data/` for complete examples.

## Stack
Python 3, Flask, vanilla HTML / CSS / JavaScript (no framework).

## Note
The sample data is synthetic. VirusTotal figures in the sample are illustrative.

## License
MIT
