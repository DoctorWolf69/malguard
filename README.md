# Mal Guard

A lightweight, signature-based antivirus scanner with heuristic detection and VirusTotal integration.

## Features

- **Multi-Algorithm Hash Scanning**: Supports SHA256, MD5, and SHA1 hashing
- **Parallel Processing**: Multi-threaded file scanning for improved performance
- **Signature Detection**: Hash-based malware detection using customizable signature database
- **Heuristic Analysis**: Detects suspicious file patterns including:
  - Double extensions
  - Hidden files
  - Suspicious file extensions (`.scr`, `.ps1`, `.vbs`, `.js`)
  - Large scripts
- **VirusTotal Integration**: Optional cloud-based threat intelligence lookup with rate limiting (4/min, 500/day)
- **Incremental Scanning**: Skip unchanged files using intelligent caching
- **Quarantine System**: Isolate infected files automatically
- **Detailed Reporting**: JSON-formatted scan reports with comprehensive metadata
- **Flexible Configuration**: Extensive CLI options for custom workflows

## Installation

### Prerequisites

- Python 3.10 or higher
- pip package manager

### Setup

1. Clone the repository:
```bash
git clone https://github.com/yourusername/mal-guard.git
cd mal-guard
```

2. Install the package:
```bash
pip install -e .
```

This will install `mal-guard` as a CLI tool along with its dependencies.

3. (Optional) Set up VirusTotal API key:
```bash
# Linux/Mac
export VT_API_KEY="your_api_key_here"

# Windows
set VT_API_KEY=your_api_key_here
```

## Usage

### Basic Scan

```bash
mal-guard --path /path/to/scan --recursive
```

### Advanced Examples

**Full scan with all features:**
```bash
mal-guard --path . --recursive --multi-hash --heuristics --vt --vt-api-key YOUR_KEY --quarantine --report
```

**Incremental scan (skip unchanged files):**
```bash
mal-guard --path . --recursive --incremental --report
```

**Dry-run with heuristics:**
```bash
mal-guard --path . --recursive --heuristics --dry-run --report
```

**Custom signature database:**
```bash
mal-guard --path . --signatures /path/to/custom_signatures.json --algo sha256
```

## CLI Options

| Option | Description |
|--------|-------------|
| `--path PATH` | Directory to scan (required) |
| `--recursive` | Scan subdirectories recursively |
| `--algo ALGO` | Hash algorithm: `sha256`, `md5`, or `sha1` (default: `sha256`) |
| `--multi-hash` | Use all hash algorithms |
| `--threads N` | Number of parallel threads (default: 4) |
| `--signatures PATH` | Custom malware signature database |
| `--heuristics` | Enable heuristic detection |
| `--vt` | Enable VirusTotal lookup |
| `--vt-api-key KEY` | VirusTotal API key (or use `VT_API_KEY` env var) |
| `--vt-min-malicious N` | Minimum malicious votes threshold (default: 1) |
| `--quarantine` | Move infected files to quarantine |
| `--dry-run` | Simulate actions without making changes |
| `--report` | Generate JSON report in `reports/last_scan.json` |
| `--incremental` | Skip unchanged files using cache |

## Project Structure

```
mal-guard/
├── pyproject.toml               # Package configuration
├── README.md                    # Documentation
└── mal_guard/                   # Main package
    ├── __init__.py
    ├── main.py                  # CLI entry point
    ├── scanner/
    │   ├── __init__.py          # Package exports
    │   ├── core.py              # Scanning and hashing logic
    │   └── utils.py             # Utilities (logging, reports, API, cache)
    └── signatures/
        ├── __init__.py
        └── malware_signatures.json  # Malware hash database

Runtime directories (created automatically):
├── logs/
│   └── scanner.log            # Scan logs
├── reports/
│   └── last_scan.json         # Latest scan report
├── quarantine/                # Quarantined files
└── .cache.json               # Incremental scan cache
```

## Signature Database Format

```json
{
  "sha256": [
    "hash1",
    "hash2"
  ],
  "md5": [
    "hash3",
    "hash4"
  ],
  "sha1": [
    "hash5"
  ]
}
```

## Report Format

Scan reports are generated in JSON format with the following structure:

```json
{
  "metadata": {
    "timestamp": 1769844982,
    "datetime": "2026-01-31T12:30:00",
    "version": "2.0"
  },
  "summary": {
    "total_scanned": 104,
    "total_infected": 0,
    "total_suspicious": 2,
    "total_vt_flagged": 0,
    "total_errors": 0,
    "clean_files": 102,
    "duration_seconds": 2.345
  },
  "results": {
    "infected": [],
    "suspicious": [],
    "vt_flagged": [],
    "errors": []
  },
  "config": {}
}
```

## Rate Limiting

VirusTotal API calls are automatically rate-limited to:
- **4 requests per minute**
- **500 requests per day**

When limits are exceeded, files are marked as skipped and scanning continues.

## Incremental Scanning

Incremental scanning uses `.cache.json` to track file modification times and hashes. Files are skipped if:
- Present in cache
- `st_mtime` unchanged since last scan

This dramatically improves scan times for large directories with few changes.

## Security Considerations

⚠️ **This is an educational project. Use in production environments at your own risk.**

- Signature-based detection is limited to known threats
- Heuristics may produce false positives
- VirusTotal API key should be kept secure
- Quarantined files are moved, not encrypted
- Always verify detections before taking action

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- VirusTotal for threat intelligence API
- Python community for excellent libraries

## Disclaimer

This software is provided for educational and research purposes only. The authors are not responsible for any misuse or damage caused by this program.
