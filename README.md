# MiniSOC

MiniSOC is a real-time Security Operations Center (SOC) platform for Linux log monitoring, rule-based detection, incident correlation, and analyst-driven investigation.

It collects and parses Linux security events, applies explainable detection rules, correlates related alerts into attack chains, and provides both CLI and web dashboard workflows for triage, investigation, suppression governance, and reporting.

---

## Core Capabilities

- Real-time Linux log monitoring and replay mode
- Explainable rule-based detection engine
- Multi-stage attack correlation
- Incident lifecycle management
- Analyst ownership, status, severity, disposition, and resolution workflows
- Investigation timelines with grouped event sections
- MITRE ATT&CK context and IOC visibility
- Related incident analysis by IP, user, and alert family
- Watchlist support for suspicious IPs and users
- Suppression rules with audit history
- Attack Validation Matrix for planned scenario coverage
- SQLite-backed persistence
- Flask-based SOC dashboard
- CLI utilities for incident review and resolution

---

## Dashboard Preview

### Security Operations Dashboard

Operational overview of incident volume, severity distribution, analyst workload, suppression state, and prioritized active threats.

![Dashboard Overview](screenshots/dashboard-overview.png)

### Incident Operations Queue

SOC queue for filtering, pagination, ownership assignment, bulk actions, disposition review, and CSV export.

![Incident Operations Queue](screenshots/incident-operations-queue.png)

### Investigation Workspace

Incident-level workspace with analyst checklist, recommended actions, related incidents, and watchlist context.

![Investigation Workspace](screenshots/investigation-workspace.png)

### Incident Context

Detailed incident summary with MITRE ATT&CK mapping, IOC context, timestamps, recommendation, and disposition.

![Incident Overview and IOC Context](screenshots/incident-overview-ioc-context.png)

### Activity Timeline

Grouped incident activity timeline showing authentication evidence, analyst notes, lifecycle changes, and investigation history.

![Incident Activity Timeline](screenshots/incident-activity-timeline.png)

### Attack Validation Matrix

Validation planning matrix for checking whether expected attack scenarios produce the correct MiniSOC signals and evidence.

![Attack Validation Matrix](screenshots/attack-validation-matrix.png)

---

## Architecture

```text
Linux Logs
(auth.log / ufw.log / audit.log)
        |
        v
Log Collector
        |
        v
Parser
        |
        v
Detection Engine
        |
        v
Rule-Based Detections
        |
        v
Alert + Incident Persistence
        |
        v
Correlation + Timeline Reconstruction
        |
        v
CLI + Flask Dashboard
```

---

## Detection Workflow

MiniSOC processes security events through a structured pipeline:

1. Collect log lines from live Linux logs or replay files
2. Parse recognized log patterns into normalized events
3. Execute focused rule-based detections
4. Generate alerts and incident records
5. Correlate related alerts into attack chains
6. Build incident timelines and investigation context
7. Present results through CLI and dashboard workflows

---

## Supported Detection Categories

- SSH brute force
- Port scan activity
- Suspicious login behavior
- Privilege escalation
- Persistence activity
- Lateral movement
- Data exfiltration attempts
- Suspicious outbound callbacks

---

## Correlation Examples

MiniSOC correlates related detections into higher-priority incidents, including:

- Port scan followed by SSH brute force from the same IP
- SSH brute force followed by successful login
- Successful login followed by privilege escalation
- Suspicious login followed by privilege escalation
- Compromised host activity followed by exfiltration behavior

Example correlated incidents:

- `MULTI_STAGE_INTRUSION`
- `HOST_COMPROMISE_CRITICAL`
- `DATA_EXFILTRATION_CONFIRMED`

---

## Example Attack Chain

```text
Reconnaissance
    ↓
SSH brute-force activity
    ↓
Successful login
    ↓
Privilege escalation
    ↓
Data exfiltration attempt
    ↓
Correlated critical incident
```

---

## Project Structure

| Path | Purpose |
|---|---|
| `main.py` | CLI entry point for live monitoring and replay |
| `dashboard.py` | Flask dashboard and analyst workflow endpoints |
| `core/collector.py` | Live log collection and replay support |
| `core/parser.py` | Log parsing and event normalization |
| `core/alert.py` | Alert creation and persistence |
| `core/incident.py` | Incident lifecycle logic |
| `core/incident_store.py` | SQLite-backed incident storage |
| `detection/engine.py` | Detection orchestration |
| `detection/rules/` | Rule-based detection modules |
| `investigation/timeline.py` | Timeline reconstruction |
| `investigation/correlation.py` | Related alert and incident correlation |
| `templates/` | Dashboard HTML templates |
| `static/` | Dashboard CSS and frontend assets |
| `scripts/seed_demo_data.py` | Demo data seeding script |
| `tests/` | Regression and workflow tests |

---

## Tech Stack

- Python
- Flask
- SQLite
- HTML
- CSS
- JavaScript
- unittest

---

## Getting Started

### Clone the repository

```bash
git clone https://github.com/Labhary/minisoc.git
cd minisoc
```

### Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

---

## Run MiniSOC

### Replay sample logs

```bash
python3 main.py --replay --log samples/auth.log
```

### Run live monitoring

```bash
python3 main.py
```

Default monitored log sources:

```text
/var/log/auth.log
/var/log/ufw.log
/var/log/audit/audit.log
```

### Launch the dashboard

```bash
python3 dashboard.py
```

Open:

```text
http://127.0.0.1:5000
```

---

## Demo Environment

Populate the local SQLite database with representative incidents, watchlist entries, suppression rules, analyst actions, and validation scenarios:

```bash
python3 scripts/seed_demo_data.py
python3 dashboard.py
```

---

## Useful CLI Commands

```bash
python3 main.py --list-incidents
python3 main.py --show-incident CASE-000001
python3 main.py --resolve CASE-000001
```

---

## Testing

Run the test suite:

```bash
python3 -m unittest discover -s tests
```

Optional syntax check:

```bash
python3 -m py_compile dashboard.py validation_scenarios.py scripts/seed_demo_data.py
```

---

## Roadmap

- Sigma rule support
- Email or Slack alert notifications
- Role-based dashboard authentication
- Docker deployment
- Threat intelligence enrichment
- OpenSearch or Elastic integration