import logging
from pathlib import Path

def get_logger(project_root: Path):
    log_file = project_root / "logs" / "scanner.log"

    logging.basicConfig(
        filename=log_file,
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s"
    )

    return logging.getLogger("SentinelScan")
