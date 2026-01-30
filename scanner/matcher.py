import json
from pathlib import Path

def load_signatures(db_path: Path) -> dict[str, set[str]]:
    signatures_file = db_path / "signatures" / "malware_signatures.json"

    if not signatures_file.exists():
        raise FileNotFoundError(f"Signatures database not found at {signatures_file}")
    
    with signatures_file.open("r") as f:
        data = json.load(f)
    signatures = {}

    for algo, hashes in data.items():
        signatures[algo] = set(hashes)
    return signatures

def is_malicious(file_hash: str, signature_set: set[str]) -> bool:
    return file_hash in signature_set