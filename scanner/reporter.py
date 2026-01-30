import json
from pathlib import Path
import time

def save_report(project_root: Path, report_data: dict):
    report_file = project_root / "reports" / "last_scan.json"

    report_data["timestamp"] = int(time.time())

    report_file.write_text(json.dumps(report_data, indent=2))
