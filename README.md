# AI-Assisted Security Operations Center (AI-SOC)

A laboratory prototype that turns raw Snort intrusion alerts into structured, AI-assisted security investigations, with CVE and MITRE ATT&CK context, deterministic severity, a Grafana dashboard and an analyst review portal. Everything runs locally: the language model is served by Ollama on the monitoring workstation, so no alert data leaves the lab.

Built as a Computer Engineering 798 project for the M.S. in Computer Engineering (Cybersecurity) at San Diego State University, Fall 2026.

Full project report: [PDF](docs/Omsai_Hiremath_798_Project_Report.pdf)

> **Lab use only.** The `lab-app/` code contains deliberately vulnerable endpoints (SQL injection, path traversal, broken access control, authentication abuse) that exist to trigger and validate detections. Run it only on an isolated network. Never expose it to the internet.

## How it works

![AI-SOC architecture](docs/architecture-diagram.png)

```
 Test workstation ──► Cisco managed switch ──► Target hosts (IIS, Apache VM, custom Python app)
                            │ port mirroring (SPAN)
                            ▼
                   Ubuntu monitoring workstation
   Snort IDS ─► alert collector ─► parser ─► SQLite ─► deduplication / investigation groups
                                                 │
                                   AI worker ─► Ollama (Qwen2.5:0.5b) ─► investigation report
                                                 │        + CVE / MITRE ATT&CK mapping
                                                 │        + deterministic severity
                                                 ▼
                         Grafana sync ─► Grafana dashboard     Flask analyst portal (human review)
                                                 ▲
             Custom lab app ─► structured application evidence ─► evidence receiver
```

1. **Visibility.** A Cisco managed Ethernet switch mirrors lab traffic to a dedicated Ubuntu workstation, so monitoring is independent of the hosts being tested.
2. **Detection.** Snort inspects the mirrored traffic with stock signatures (IIS, Apache, CGI) and custom rules in `snort/local.rules` for the lab application.
3. **Collection and storage.** A Python collector ingests new alerts, normalizes them and stores them in SQLite. Related alerts are grouped into investigation groups to avoid redundant analysis.
4. **AI investigation.** A background worker sends each group to a local Ollama instance running Qwen2.5:0.5b and stores a structured investigation report.
5. **Context and severity.** Supported Snort SIDs are mapped to predefined CVE references and MITRE ATT&CK techniques, and a deterministic severity engine keeps prioritization consistent regardless of model output.
6. **Visibility for analysts.** A sync service publishes database snapshots to Grafana, and a Flask portal lets an analyst open a report and record a decision.
7. **Application evidence.** The custom lab application writes structured JSONL evidence of what actually happened (for example, whether an admin setting changed) and forwards it to the backend, so network detections can be compared with real application outcomes.

## Screenshots

**Grafana monitoring dashboard** (Nov 14 to Dec 6, 2026): 23,871 Snort alerts, 167 AI reports, 1.47 min average AI analysis time.

![Grafana dashboard overview](docs/screenshots/grafana-overview.png)

**Incident investigation queue and AI processing status**

![Grafana investigation queue](docs/screenshots/grafana-investigation-queue.png)

**Analyst portal: an AI-assisted investigation of a SQL injection alert**, with deterministic severity, MITRE ATT&CK mapping and the analyst's decision.

![Analyst portal report](docs/screenshots/analyst-portal-report.png)

![Analyst portal AI investigation](docs/screenshots/analyst-portal-ai-investigation.png)

## Lab environment

| System | Role | Address |
|---|---|---|
| Ubuntu workstation | Snort, Python backend, Ollama, SQLite, Grafana, analyst portal | 192.168.50.10 |
| Windows Mini PC | Microsoft IIS, VirtualBox host, custom Python lab app | 192.168.50.20 |
| Windows workstation | Controlled request generation (test client) | 192.168.50.30 |
| Apache VM | Apache HTTP Server, OpenSSH | 192.168.50.40 |

All addresses are in a private, isolated 192.168.50.0/24 lab network.

| Service | Listening address | Port |
|---|---|---|
| Custom lab application | 192.168.50.20 | 8080 |
| Evidence receiver | 192.168.50.10 | 5050 |
| Ollama API | 127.0.0.1 | 11434 |
| Grafana | 127.0.0.1 | 3000 |
| Analyst portal | 127.0.0.1 | 5001 |

## Stack

Snort · Python 3 · SQLite · Ollama with Qwen2.5:0.5b · CVE and MITRE ATT&CK mapping · Grafana · Flask · systemd · Microsoft IIS · Apache HTTP Server · VirtualBox

## Repository layout

```
backend/               Python backend that runs on the Ubuntu monitoring workstation
mitre/                 technique_mapping.py: SID to CVE / MITRE ATT&CK context (imported by the backend)
snort/                 snort.conf and local.rules (custom lab signatures, SIDs 1000001 to 10000011)
grafana/               AI-SOC-Dashboard.json (Grafana dashboard export)
systemd/               Unit files for the collector, AI worker and Grafana sync services
scripts/               start-live-soc.sh: checks services and starts the collector and worker by hand
lab-app/               Custom Python lab application (Windows target host)
  integrated_portal.py   Combined security testing portal on port 8080
  evidence_logger.py     Writes structured application evidence (JSONL)
  evidence_sender.py     Forwards evidence to the backend evidence receiver
  public/, lab-proof.txt Static files used by the path traversal demonstration
  standalone-demos/      Earlier single-scenario versions of each lab module
.env.example           Settings and secrets to supply locally
```

### Backend modules and how they connect

| Module | Role |
|---|---|
| `live_alert_collector.py` | Follows `/var/log/snort/snort.alert.fast`, keeps only traffic between lab hosts, and hands each alert on. Runs as `ai-soc-collector`. |
| `snort_parser.py` | Regular expression that turns a Snort fast-alert line into structured fields. |
| `database.py` | Creates the `alerts` table in `logs/alerts.db` and stores every alert. |
| `deduplication.py` | Groups repeats of the same SID, source and destination within 60 seconds into `alert_groups`, which become the AI work queue. |
| `ai_worker.py` | Claims pending groups, recovers stalled jobs, retries failures, and records timing. Runs as `ai-soc-worker`. |
| `evidence_correlation.py` | Looks for application evidence that matches an alert (source port and receive time) and marks it as a candidate match. |
| `ai_analyzer.py` | Builds the prompt, calls Ollama (`qwen2.5:0.5b` on 127.0.0.1:11434) for a JSON assessment, validates it, and adds evidence interpretation. |
| `../mitre/technique_mapping.py` | Supplies the CVE and MITRE ATT&CK context for supported SIDs. |
| `severity_engine.py` | Overrides the model's severity with deterministic rules, keeping the original for comparison. |
| `report_database.py` | Saves each investigation to `ai_reports`. |
| `grafana_sync.py` | Every 10 seconds, takes a consistent SQLite snapshot into `/var/lib/grafana/ai-soc-live` for Grafana. Runs as `ai-soc-grafana-sync`. |
| `analyst_portal.py` + `analyst_database.py` | Flask portal on 127.0.0.1:5001 where an analyst reads a report and saves a decision, with CSRF protection and review history. |
| `evidence_receiver.py` | Flask endpoint on port 5050 that accepts evidence only from the lab app host with a valid key, and stores it in `application_evidence`. |
| `app.py` | Early JSON API (alerts, stats, on-demand analysis) on 127.0.0.1:5000. |
| `alert_collector.py` | Earlier collector without the lab-host filter. |
| `schema.sql`, `init_db.py` | Database layout exported from the lab database, and a script that builds a fresh database from it. |
| `verify_ai_soc.py`, `test_*.py` | Checks used during validation against the lab database. |

Flow: Snort writes an alert → the collector parses and stores it and updates a group → the worker picks up the group, looks for matching application evidence, asks the model, applies MITRE context and deterministic severity, and saves the report → Grafana shows the snapshot and links each report to the analyst portal.

## Running it

These steps assume the same isolated lab layout. Adjust addresses in `.env` and `snort/local.rules` for your own lab.

**Monitoring workstation (Ubuntu)**

1. Configure a SPAN or mirror port on the switch that copies lab traffic to the Ubuntu workstation's monitoring interface.
2. Install Snort, copy `snort/snort.conf` to `/etc/snort/` and `snort/local.rules` to `/etc/snort/rules/`, then start Snort on the monitoring interface.
3. Install Ollama and pull the model: `ollama pull qwen2.5:0.5b`.
4. Place the project at `/opt/ai-soc-project` (or set `AI_SOC_HOME`), create a virtual environment in `.venv`, and install Flask.
5. Create the database: `python backend/init_db.py` builds `logs/alerts.db` from `backend/schema.sql` (all tables used by the collector, worker, analyst portal and evidence receiver).
6. Set `AI_SOC_EVIDENCE_KEY` and `AI_SOC_FLASK_SECRET` for the evidence receiver and analyst portal. Both refuse to start without them.
7. Copy the files in `systemd/` to `/etc/systemd/system/`, create the `aisoc` service user (and `ai-soc-sync` for the Grafana sync service), then run `sudo systemctl daemon-reload` and `sudo systemctl enable --now ai-soc-collector ai-soc-worker ai-soc-grafana-sync`.
8. Install Grafana, add the SQLite data source that points at `/var/lib/grafana/ai-soc-live`, and import `grafana/AI-SOC-Dashboard.json`.
9. Start the analyst portal with `python backend/analyst_portal.py` and the evidence receiver with `python backend/evidence_receiver.py`.

**Lab application host (Windows)**

1. Copy `lab-app/` to `C:\SOC-Lab\` (or set the paths in `.env`).
2. Set `LAB_AUTH_PASSWORD`, `LAB_STUDENT_PASSWORD` and `LAB_ADMIN_PASSWORD` to lab-only values. The application refuses to start without them.
3. Generate a 64-character evidence key, save it as `evidence.key` (never commit it), and configure the same key on the evidence receiver.
4. Start the portal with `python integrated_portal.py` and the forwarder with `python evidence_sender.py`.

## Results

Measured in the physical lab between November 14 and December 6, 2026:

- **13 of 13** principal live scenarios detected: 8 with stock Snort signatures against IIS and Apache, and 5 with custom signatures against the lab application (authentication abuse, SQL injection, path traversal, broken access control and an unauthorized admin action).
- **51** detections in supplementary historical packet capture analysis (19 IIS, 5 directory listing, 27 CGI).
- **23,871** alerts collected, **158** investigation groups completed and **167** AI investigation reports generated, with no pending investigations at the final observation.
- **1.47 minutes** average AI analysis time per investigation with Qwen2.5:0.5b.

A key finding is that a network detection is not proof of a successful attack: several IIS and Apache detections fired while the server returned 404 or 403. Application evidence and human review remain essential to judge the real outcome. These results validate the selected signatures and pipeline in a lab; they are not a general benchmark of detection accuracy.

## Future work

Faster inference and more capable local models, reliable automated correlation between application evidence and network alerts, and evaluation under larger and more diverse network conditions.

## Acknowledgments

Project committee, Department of Electrical and Computer Engineering, San Diego State University:

- Christopher Paolini, Chair
- Baris Aksanli, co-Chair

## Author

Omsai Suresh Hiremath.

## License

Released under the MIT License. See [LICENSE](LICENSE).
