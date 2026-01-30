from pathlib import Path

def scan_directory(root: Path, recursive: bool) -> list[str]:
    base_path = Path(root)

    if not base_path.exists():
        raise FileNotFoundError(f"The specified path {root} does not exist.")
    if not base_path.is_dir():
        raise NotADirectoryError(f"The specified path {root} is not a directory.")
    
    files = []
    if recursive:
        for file_path in base_path.rglob('*'):
            if file_path.is_file():
                files.append(str(file_path))
    else:
        for file_path in base_path.glob('*'):
            if file_path.is_file():
                files.append(str(file_path))
    return files