import argparse
import os
import time
from pathlib import Path

from mal_guard.scanner.core import (
    scan_directory,
    load_signatures,
    parallel_hash_scan,
    signature_hit,
    heuristic_flags,
)
from mal_guard.scanner.utils import (
    ensure_directories,
    get_logger,
    quarantine_file,
    save_report,
    vt_lookup_file_report,
    load_cache,
    save_cache,
)


def main():
    parser = argparse.ArgumentParser(description="Signature based heuristic antivirus scanner")

    parser.add_argument("--path", required=True, help="Directory to scan")
    parser.add_argument("--recursive", action="store_true", help="Scan subfolders")
    parser.add_argument("--algo", choices=["sha256", "md5", "sha1"], default="sha256")
    parser.add_argument("--multi-hash", action="store_true", help="Use all hash algorithms")
    parser.add_argument("--threads", type=int, default=4)

    parser.add_argument("--signatures", help="Custom malware signature DB path")

    parser.add_argument("--heuristics", action="store_true", help="Enable heuristic detection")
    parser.add_argument("--vt", action="store_true", help="Enable VirusTotal lookup")
    parser.add_argument("--vt-api-key", help="VirusTotal API key")
    parser.add_argument("--vt-min-malicious", type=int, default=1)

    parser.add_argument("--quarantine", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--report", action="store_true")
    parser.add_argument("--incremental", action="store_true", help="Skip unchanged files")

    args = parser.parse_args()

    root = Path(__file__).resolve().parent.parent
    ensure_directories(root)

    logger = get_logger(root)

    vt_key = args.vt_api_key or os.getenv("VT_API_KEY")
    if args.vt and not vt_key:
        raise RuntimeError("VirusTotal enabled but API key not provided")

    sigs_by_algo = load_signatures(root, args.signatures)

    algorithms = ["sha256", "md5", "sha1"] if args.multi_hash else [args.algo]
    signature_sets = {a: sigs_by_algo.get(a, set()) for a in algorithms}

    files = scan_directory(args.path, args.recursive)
    quarantine_dir = root / "quarantine"

    logger.info("Scan started path=%s files=%d", args.path, len(files))

    results = {
        "scanned": 0,
        "infected": [],
        "suspicious": [],
        "vt_flagged": [],
        "errors": [],
        "config": vars(args),
    }

    start = time.time()

    cache = load_cache(root) if args.incremental else None
    scan_results = parallel_hash_scan(files, algorithms, args.threads, cache=cache, use_cache=args.incremental)

    for file_path, hash_data in scan_results:
        results["scanned"] += 1

        if "error" in hash_data:
            logger.error("HASH_FAIL %s", file_path)
            results["errors"].append({"file": file_path, "error": hash_data["error"]})
            continue

        infected = signature_hit(hash_data, signature_sets)

        heur = heuristic_flags(file_path) if args.heuristics else []

        vt_info = None
        vt_bad = False

        if args.vt:
            sha256 = hash_data.get("sha256")
            if sha256:
                vt_info = vt_lookup_file_report(sha256, vt_key)
                if vt_info and vt_info.get("malicious", 0) >= args.vt_min_malicious:
                    vt_bad = True

        if infected or vt_bad:
            print(f"[INFECTED] {file_path}")
            logger.warning("INFECTED %s", file_path)

            entry = {"file": file_path, "hashes": hash_data, "vt": vt_info}
            results["infected"].append(entry)

            if args.quarantine and not args.dry_run:
                try:
                    dest = quarantine_file(file_path, quarantine_dir)
                    entry["quarantined_to"] = dest
                except Exception as e:
                    results["errors"].append({"file": file_path, "error": str(e)})

        elif heur:
            print(f"[SUSPICIOUS] {file_path} :: {', '.join(heur)}")
            results["suspicious"].append({"file": file_path, "reasons": heur})

        else:
            print(f"[CLEAN] {file_path}")

    results["duration_seconds"] = round(time.time() - start, 3)

    if args.incremental and cache is not None:
        save_cache(root, cache)

    if args.report:
        save_report(root, results)
        print("Report saved to reports/last_scan.json")

    logger.info("Scan finished scanned=%d infected=%d suspicious=%d errors=%d",
                results["scanned"], len(results["infected"]), len(results["suspicious"]), len(results["errors"]))


if __name__ == "__main__":
    main()
