from pathlib import Path
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from importlib import resources


def scan_directory(path: str, recursive: bool) -> list[str]:
    base = Path(path)

    if not base.exists():
        raise FileNotFoundError(f"Path not found: {path}")
    if not base.is_dir():
        raise NotADirectoryError(f"Not a directory: {path}")

    files = []

    try:
        it = base.rglob("*") if recursive else base.glob("*")
        for f in it:
            if f.is_file():
                files.append(str(f))
    except PermissionError:
        raise PermissionError(f"Permission denied scanning: {path}")

    return files


def compute_hash(file_path: str, algorithm="sha256") -> str:
    algos = {
        "sha256": hashlib.sha256,
        "md5": hashlib.md5,
        "sha1": hashlib.sha1
    }

    if algorithm not in algos:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")

    p = Path(file_path)

    if not p.exists():
        raise FileNotFoundError(f"File not found: {file_path}")
    if not p.is_file():
        raise IsADirectoryError(f"Expected file but got directory: {file_path}")

    h = algos[algorithm]()

    try:
        with p.open("rb") as f:
            while chunk := f.read(4096):
                h.update(chunk)
    except PermissionError:
        raise PermissionError(f"Permission denied reading: {file_path}")

    return h.hexdigest()


def load_signatures(project_root: Path, signatures_path=None):
    if signatures_path:
        sig_file = Path(signatures_path)

        if not sig_file.exists():
            raise FileNotFoundError(f"Signature DB not found: {sig_file}")

        with sig_file.open("r", encoding="utf-8") as f:
            data = json.load(f)
    else:
        try:
            with resources.files("mal_guard.signatures").joinpath("malware_signatures.json").open("r", encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            raise FileNotFoundError("Signature DB not found in package: mal_guard.signatures/malware_signatures.json")

    return {algo: set(hashes) for algo, hashes in data.items()}


def signature_hit(hashes_by_algo: dict, signature_sets: dict) -> bool:
    for algo, h in hashes_by_algo.items():
        if algo in signature_sets and h in signature_sets[algo]:
            return True
    return False


def heuristic_flags(file_path: str) -> list[str]:
    p = Path(file_path)
    name = p.name.lower()
    reasons = []

    parts = name.split(".")
    if len(parts) >= 3:
        risky = {"exe", "dll", "scr", "bat", "cmd", "ps1", "js", "vbs"}
        bait = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}
        if parts[-1] in risky and parts[-2] in bait:
            reasons.append("double-extension")

    if name.startswith("."):
        reasons.append("hidden-file")

    ext = p.suffix.lower().lstrip(".")
    if ext in {"scr", "ps1", "vbs", "js"}:
        reasons.append(f"suspicious-ext:{ext}")

    try:
        size = p.stat().st_size
        if ext in {"ps1", "js", "bat"} and size > 2_000_000:
            reasons.append("large-script")
    except:
        pass

    return reasons


def _progress(done, total):
    pct = (done / total) * 100 if total else 100
    print(f"\rScanning {done}/{total} ({pct:.1f}%)", end="")


def parallel_hash_scan(files, algorithms, threads=4, cache=None, use_cache=False):
    results = []

    def worker(fp):
        abs_path = str(Path(fp).resolve())
        if use_cache and cache is not None and abs_path in cache:
            cached_entry = cache[abs_path]
            cached_hashes = cached_entry.get("hashes", {})
            if all(algo in cached_hashes for algo in algorithms):
                try:
                    current_mtime = int(Path(fp).stat().st_mtime)
                    if current_mtime == cached_entry.get("mtime"):
                        return (fp, cached_hashes, True)
                except:
                    pass

        hashes = {}
        for algo in algorithms:
            hashes[algo] = compute_hash(fp, algo)

        if cache is not None:
            try:
                mtime = int(Path(fp).stat().st_mtime)
                cache[str(Path(fp).resolve())] = {"mtime": mtime, "hashes": hashes}
            except:
                pass

        return (fp, hashes, False)

    with ThreadPoolExecutor(max_workers=max(1, threads)) as ex:
        futures = {ex.submit(worker, f): f for f in files}

        done = 0
        total = len(files)

        for fut in as_completed(futures):
            done += 1
            _progress(done, total)

            try:
                result = fut.result()
                if len(result) == 3:
                    fp, hashes, cached = result
                    results.append((fp, hashes))
                else:
                    results.append(result)
            except Exception as e:
                results.append((futures[fut], {"error": str(e)}))

    print()
    return results
