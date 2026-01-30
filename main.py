import argparse
from pathlib import Path
import scanner as sc

def main():
    def ensure_directories(root: Path):
        for folder in ['logs', 'quarantine', 'reports']:
            dir_path = root / folder
            dir_path.mkdir(parents=True, exist_ok=True)

    parser = argparse.ArgumentParser(description = "A simple malware scanner tool.")
    parser.add_argument("--path", required = True, help = "Path to the file or directory to scan.")
    parser.add_argument("--recursive", action = "store_true", help = "Recursively scan directories.")
    parser.add_argument("--algo", choices = ['sha1', 'sha256', 'md5'], default = 'sha256', help = "Hashing algorithm to use for scanning.")
    parser.add_argument("--signatures", help = "Path to the malware signatures database (optional).")
    parser.add_argument("--dry-run", action = "store_true", help = "Perform a dry run without making any changes.")
    parser.add_argument("--quarantine", action = "store_true", help = "Quarantine detected malware files.")
    parser.add_argument("--report", action="store_true", help = "Generate a scan report after completion.")

    args = parser.parse_args()

    root = Path(__file__).resolve().parent
    logger = sc.get_logger(root)

    signatures_db = sc.load_signatures(root)
    signature_set = signatures_db.get(args.algo, set())

    quarantine_dir = root / "quarantine"

    files = sc.scan_directory(args.path, args.recursive)
    logger.info(f"Scanning {len(files)} files...\n")

    results = {
        "scanned": 0,
        "infected": [],
        "errors": []
    }

    for f in files:
        try:
            file_hash = sc.compute_hash(f, args.algo)
            results["scanned"] += 1
        except Exception as e:
            logger.error(f"Hash failed for {f}: {e}")
            results["errors"].append({"file": f, "error": str(e)})
            continue

        if sc.is_malicious(file_hash, signature_set):
            # print(f"[INFECTED] {f}")
            results["infected"].append(f)
            logger.warning(f"INFECTED: {f}")

            if args.quarantine and not args.dry_run:
                new_path = sc.quarantine_file(f, quarantine_dir)
                logger.info(f"Quarantined {f} -> {new_path}")

        else:
            # print(f"[CLEAN] {f}")
            logger.info(f"CLEAN: {f}")

    if args.report:
        sc.save_report(root, results)
        print("Report saved to reports/last_scan.json")


if __name__ == "__main__":
    main()