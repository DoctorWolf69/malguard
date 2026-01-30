import argparse
from pathlib import Path
from scanner.scanner import scan_directory
from scanner.hasher import compute_hash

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
    ensure_directories(root)

    files = scan_directory(args.path, args.recursive)
    print(f"Found {len(files)} files")

    for f in files:
        file_hash = compute_hash(f, args.algo)
        print(f"{f} -> {file_hash}")

if __name__ == "__main__":
    main()