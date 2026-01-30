import shutil
import time
import uuid
from pathlib import Path

def quarantine_file(file_path: str, quarantine_dir: Path) -> str:
    quarantine_dir.mkdir(parents=True, exist_ok=True)

    src = Path(file_path)

    new_name = f"{int(time.time())}_{uuid.uuid4().hex}_{src.name}"
    dest = quarantine_dir / new_name

    shutil.move(str(src), str(dest))

    return str(dest)
