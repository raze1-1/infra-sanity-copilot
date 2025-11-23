import sys
from pathlib import Path


def _ensure_paths() -> None:
    root = Path(__file__).resolve().parents[2]
    src_dir = root / "src"
    for path in (root, src_dir):
        if str(path) not in sys.path:
            sys.path.insert(0, str(path))


_ensure_paths()

from cli.main import app  # noqa: E402  # pylint: disable=wrong-import-position
