from pathlib import Path

ALLOWED = {"README.md", "data.txt"}


def read_public_file(name: str) -> str:
    if name not in ALLOWED:
        raise ValueError("unsupported file")
    return (Path(__file__).parent / name).read_text(encoding="utf-8")
