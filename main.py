import argparse

def main():
    parser = argparse.ArgumentParser(description = "A simple malware scanner tool.")
    parser.add_argument("--path", required = True, help = "Path to the file or directory to scan.")
    parser.add_argument("--recursive", action = "store_true", help = "Recursively scan directories.")
    parser.add_argument("--algo", choices = ['sha1', 'sha256', 'md5'], default = 'sha256', help = "Hashing algorithm to use for scanning.")
    parser.add_argument("--signatures", help = "Path to the malware signatures database (optional).")
    parser.add_argument("--dry-run", action = "store_true", help = "Perform a dry run without making any changes.")
    parser.add_argument("--quarantine", action = "store_true", help = "Quarantine detected malware files.")
    parser.add_argument("--report", action="store_true", help = "Generate a scan report after completion.")

    args = parser.parse_args()

    print("Parsed arguments:")
    for k, v in vars(args).items():
        print(f"{k}: {v}")

if __name__ == "__main__":
    main()