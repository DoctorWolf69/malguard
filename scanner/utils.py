import json
import logging
import shutil
import time
import uuid
from pathlib import Path
import requests
from datetime import datetime, timedelta
from collections import deque


def ensure_directories(root: Path):
    for folder in ["logs", "reports", "quarantine"]:
        (root / folder).mkdir(parents=True, exist_ok=True)


def get_logger(root: Path):
    log_file = root / "logs" / "scanner.log"

    logging.basicConfig(
        filename=str(log_file),
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )

    return logging.getLogger("Scanner")


def quarantine_file(file_path: str, quarantine_dir: Path):
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    src = Path(file_path)
    new_name = f"{int(time.time())}_{uuid.uuid4().hex}_{src.name}"
    dest = quarantine_dir / new_name

    shutil.move(str(src), str(dest))
    return str(dest)


def save_report(root: Path, report_data: dict):
    report_file = root / "reports" / "last_scan.json"
    
    # Enhanced report format
    now = datetime.now()
    enhanced_report = {
        "metadata": {
            "timestamp": int(time.time()),
            "datetime": now.isoformat(),
            "version": "2.0",
        },
        "summary": {
            "total_scanned": report_data.get("scanned", 0),
            "total_infected": len(report_data.get("infected", [])),
            "total_suspicious": len(report_data.get("suspicious", [])),
            "total_vt_flagged": len(report_data.get("vt_flagged", [])),
            "total_errors": len(report_data.get("errors", [])),
            "clean_files": report_data.get("scanned", 0) - len(report_data.get("infected", [])) - len(report_data.get("suspicious", [])),
            "duration_seconds": report_data.get("duration_seconds", 0),
        },
        "results": {
            "infected": report_data.get("infected", []),
            "suspicious": report_data.get("suspicious", []),
            "vt_flagged": report_data.get("vt_flagged", []),
            "errors": report_data.get("errors", []),
        },
        "config": report_data.get("config", {}),
    }
    
    report_file.write_text(json.dumps(enhanced_report, indent=2), encoding="utf-8")


class RateLimiter:
    """Rate limiter for API requests: 4 per minute, 500 per day"""
    
    def __init__(self):
        self.minute_requests = deque()  # Timestamps of requests in last minute
        self.day_requests = deque()     # Timestamps of requests in last day
        self.per_minute_limit = 4
        self.per_day_limit = 500
    
    def is_allowed(self):
        now = time.time()
        
        # Remove old requests outside the minute window
        while self.minute_requests and self.minute_requests[0] < now - 60:
            self.minute_requests.popleft()
        
        # Remove old requests outside the day window
        while self.day_requests and self.day_requests[0] < now - 86400:
            self.day_requests.popleft()
        
        # Check limits
        if len(self.minute_requests) >= self.per_minute_limit:
            return False, f"Rate limit exceeded: {len(self.minute_requests)}/{self.per_minute_limit} per minute"
        
        if len(self.day_requests) >= self.per_day_limit:
            return False, f"Daily limit exceeded: {len(self.day_requests)}/{self.per_day_limit} per day"
        
        return True, None
    
    def record_request(self):
        now = time.time()
        self.minute_requests.append(now)
        self.day_requests.append(now)


# Global rate limiter instance
_vt_rate_limiter = RateLimiter()


def vt_lookup_file_report(sha256: str, api_key: str):
    # Check rate limits
    allowed, error_msg = _vt_rate_limiter.is_allowed()
    if not allowed:
        return {"found": False, "malicious": 0, "rate_limited": True, "error": error_msg}
    
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {"x-apikey": api_key}

    try:
        r = requests.get(url, headers=headers, timeout=15)
        _vt_rate_limiter.record_request()
    except requests.RequestException:
        return None

    if r.status_code == 404:
        return {"found": False, "malicious": 0}
    if r.status_code != 200:
        return None

    try:
        data = r.json()
        stats = data["data"]["attributes"]["last_analysis_stats"]
    except:
        return None

    return {
        "found": True,
        "malicious": int(stats.get("malicious", 0)),
        "suspicious": int(stats.get("suspicious", 0)),
        "harmless": int(stats.get("harmless", 0)),
        "undetected": int(stats.get("undetected", 0)),
    }


def load_cache(root: Path) -> dict:
    cache_file = root / ".cache.json"
    if not cache_file.exists():
        return {}
    try:
        with cache_file.open("r", encoding="utf-8") as f:
            return json.load(f)
    except:
        return {}


def save_cache(root: Path, cache: dict):
    cache_file = root / ".cache.json"
    with cache_file.open("w", encoding="utf-8") as f:
        json.dump(cache, f, indent=2)


def needs_rescan(file_path: str, cache: dict) -> bool:
    abs_path = str(Path(file_path).resolve())
    if abs_path not in cache:
        return True
    try:
        current_mtime = int(Path(file_path).stat().st_mtime)
        cached_mtime = cache[abs_path].get("mtime")
        return current_mtime != cached_mtime
    except:
        return True
