#!/usr/bin/env python3
import json, sys, collections
path = sys.argv[1] if len(sys.argv) > 1 else "/var/log/suricata/eve.json"
alerts = []
try:
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                event = json.loads(line)
                if event.get("event_type") == "alert": alerts.append(event)
            except json.JSONDecodeError:
                continue
except OSError as e:
    print(f"Cannot read {path}: {e}"); sys.exit(1)
print(f"Alerts loaded: {len(alerts)}")
by_sig = collections.Counter(a.get("alert", {}).get("signature", "Unknown") for a in alerts)
by_src = collections.Counter(a.get("src_ip", "Unknown") for a in alerts)
print("\nSignatures:")
for sig, count in by_sig.most_common(): print(f"{count:5}  {sig}")
print("\nTop source IPs:")
for ip, count in by_src.most_common(10): print(f"{count:5}  {ip}")
