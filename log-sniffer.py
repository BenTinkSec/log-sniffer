#!/usr/bin/env python3
"""log-sniffer: randa įtartinus prisijungimus auth loge."""
 
import json
import re
import sys
from collections import Counter
from pathlib import Path
 
BASE = Path(__file__).parent
LINE = re.compile(
    r"^(?P<date>\S+) (?P<hour>\d{2}):\d{2}:\d{2} \S+ sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) password for (?P<user>\S+) from (?P<ip>\S+)"
)
 
 
def main():
    rules = json.loads((BASE / "rules.json").read_text(encoding="utf-8"))
    log_path = Path(sys.argv[1]) if len(sys.argv) > 1 else BASE / "sample_logs" / "auth.log"
 
    failed = Counter()
    odd_hours = []
 
    for line in log_path.read_text(encoding="utf-8").splitlines():
        match = LINE.match(line)
        if not match:
            continue
        if match["result"] == "Failed":
            failed[match["ip"]] += 1
        elif rules["night_start"] <= int(match["hour"]) < rules["night_end"]:
            odd_hours.append(line)
 
    print("== Daug nesėkmingų bandymų ==")
    for ip, count in failed.most_common():
        if count >= rules["max_failed"]:
            print(f"{ip}: {count}")
 
    print("\n== Sėkmingi prisijungimai naktį ==")
    for line in odd_hours:
        print(line)
 
 
if __name__ == "__main__":
    main()
 
