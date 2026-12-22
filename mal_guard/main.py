import argparse
import os
import sys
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


def main(argv=None):
    parser = argparse.ArgumentParser(prog="mal-guard", description="Signature based heuristic antivirus scanner")

    parser.add_argument("--path", required=True, help="File or directory to scan")
    parser.add_argument("--recursive", action="store_true", help="Scan subfolders")
    parser.add_argument("--algo", choices=["sha256", "md5", "sha1"], default="sha256")
    parser.add_argument("--multi-hash", action="store_true", help="Use all hash algorithms")
    parser.add_argument("--threads", type=int, default=4)

    parser.add_argument("--signatures", help="Custom malware signature DB path")

    parser.add_argument("--heuristics", action="store_true", help="Enable heuristic detection")
    parser.add_argument("--vt", action="store_true", help="Enable VirusTotal lookup")
    parser.add_argument("--vt-api-key", help="VirusTotal API key (default: VT_API_KEY env var)")
    parser.add_argument("--vt-min-malicious", type=int, default=1)

    parser.add_argument("--quarantine", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--report", action="store_true")
    parser.add_argument("--incremental", action="store_true", help="Skip unchanged files")
    parser.add_argument("--out", default=".malguard", help="Folder for logs, reports, quarantine and cache (default: ./.malguard)")

    args = parser.parse_args(argv)

    vt_key = args.vt_api_key or os.getenv("VT_API_KEY")
    if args.vt and not vt_key:
        parser.error("--vt needs an API key: set VT_API_KEY or pass --vt-api-key")

    try:
        files = scan_directory(args.path, args.recursive)
        sigs_by_algo = load_signatures(args.signatures)
    except (OSError, ValueError) as e:
        parser.error(str(e))

    root = Path(args.out).resolve()
    ensure_directories(root)
    logger = get_logger(root)

    algorithms = ["sha256", "md5", "sha1"] if args.multi_hash else [args.algo]
    signature_sets = {a: sigs_by_algo.get(a, set()) for a in algorithms}
    quarantine_dir = root / "quarantine"

    logger.info("Scan started path=%s files=%d", args.path, len(files))

    config = {k: v for k, v in vars(args).items() if k != "vt_api_key"}
    results = {
        "scanned": 0,
        "infected": [],
        "suspicious": [],
        "vt_flagged": [],
        "vt_skipped": [],
        "errors": [],
        "config": config,
    }

    start = time.time()

    cache = load_cache(root) if args.incremental else None
    scan_results = parallel_hash_scan(files, algorithms, args.threads, cache=cache, use_cache=args.incremental)

    for file_path, hash_data in scan_results:
        results["scanned"] += 1

        if "error" in hash_data:
            print(f"[ERROR] {file_path} :: {hash_data['error']}")
            logger.error("HASH_FAIL %s", file_path)
            results["errors"].append({"file": file_path, "error": hash_data["error"]})
            continue

        infected = signature_hit(hash_data, signature_sets)
        heur = heuristic_flags(file_path) if args.heuristics else []

        vt_info = None
        vt_bad = False
        if args.vt and "sha256" in hash_data:
            vt_info = vt_lookup_file_report(hash_data["sha256"], vt_key)
            if vt_info is None or vt_info.get("rate_limited"):
                reason = vt_info["error"] if vt_info else "VirusTotal request failed"
                results["vt_skipped"].append({"file": file_path, "reason": reason})
            elif vt_info.get("malicious", 0) >= args.vt_min_malicious:
                vt_bad = True
                results["vt_flagged"].append({"file": file_path, "vt": vt_info})

        if infected or vt_bad:
            print(f"[INFECTED] {file_path}")
            logger.warning("INFECTED %s", file_path)

            entry = {"file": file_path, "hashes": hash_data, "vt": vt_info}
            results["infected"].append(entry)

            if args.quarantine and not args.dry_run:
                try:
                    entry["quarantined_to"] = quarantine_file(file_path, quarantine_dir)
                    print(f"  -> quarantined to {entry['quarantined_to']}")
                except OSError as e:
                    results["errors"].append({"file": file_path, "error": str(e)})

        elif heur:
            print(f"[SUSPICIOUS] {file_path} :: {', '.join(heur)}")
            results["suspicious"].append({"file": file_path, "reasons": heur})

        else:
            print(f"[CLEAN] {file_path}")

    results["duration_seconds"] = round(time.time() - start, 3)

    if results["vt_skipped"]:
        print(f"Warning: {len(results['vt_skipped'])} file(s) skipped VirusTotal lookup (rate limit or request error)")

    if cache is not None:
        save_cache(root, cache)

    if args.report:
        report_file = save_report(root, results)
        print(f"Report saved to {report_file}")

    logger.info("Scan finished scanned=%d infected=%d suspicious=%d errors=%d",
                results["scanned"], len(results["infected"]), len(results["suspicious"]), len(results["errors"]))

    print(f"Scanned {results['scanned']} | infected {len(results['infected'])} | "
          f"suspicious {len(results['suspicious'])} | errors {len(results['errors'])}")

    return 1 if results["infected"] else 0


if __name__ == "__main__":
    sys.exit(main())
