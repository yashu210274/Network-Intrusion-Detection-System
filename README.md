# CodeAlpha Task 4: Network Intrusion Detection System (Suricata)

A lab-oriented Network IDS project using Suricata, custom alert rules, EVE JSON logs, and an optional Streamlit dashboard. Response actions are alert/log based (no automatic firewall changes).

## Features
- Suricata network monitoring
- Custom rules for suspicious HTTP activity, ICMP bursts (threshold-based), and scan-like traffic (threshold-based)
- Alerts recorded in EVE JSON
- Python log summarizer and optional Streamlit dashboard
- Documented triage/response workflow

> Only monitor networks and devices you own or have explicit permission to assess.

## Install (Kali Linux)
```bash
sudo apt update
sudo apt install -y suricata python3-pip python3-venv
suricata --build-info | head
```

## Configure
1. Copy the custom rules into Suricata's rules directory:
```bash
sudo cp rules/codealpha.rules /etc/suricata/rules/codealpha.rules
```
2. Edit `/etc/suricata/suricata.yaml` and ensure the rule file is included in the `rule-files:` section:
```yaml
  - codealpha.rules
```
3. Set `HOME_NET` in the yaml to your authorized lab network, then validate:
```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
```

## Live monitoring (lab)
Find your interface with `ip -br link`, then run (replace `eth0` with your interface):
```bash
sudo suricata -c /etc/suricata/suricata.yaml -i eth0
```
EVE alerts are typically written to `/var/log/suricata/eve.json`.

## Dashboard
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
streamlit run dashboard/app.py
```
Dashboard defaults to `/var/log/suricata/eve.json`. Set another path using the `EVE_JSON` environment variable, e.g. `EVE_JSON=logs/sample_eve.json streamlit run dashboard/app.py`.

## Alert summarizer
```bash
python scripts/summarize_eve.py /var/log/suricata/eve.json
```

## Response workflow
1. Review alert signature, time, and source/destination.
2. Confirm the activity using logs and traffic context; avoid treating an alert as proof by itself.
3. Document evidence and notify the lab/network owner.
4. Containment (e.g., firewall rule or host isolation) should be performed by an authorized administrator after validation.
5. Record the response and monitor for recurrence.

## Files
- `rules/codealpha.rules`: sample IDS rules
- `scripts/summarize_eve.py`: prints alert summary from EVE JSON
- `dashboard/app.py`: optional Streamlit dashboard
- `logs/sample_eve.json`: safe sample events for dashboard demonstration
