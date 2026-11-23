"""Where LayerGuard keeps its files.

There is exactly ONE alert database, at a fixed place inside the project:

    <project folder>/data/alerts.db

Every mode (--pcap, --replay, --live), the one-command demo and the dashboard
all use this same file, no matter which folder you start them from and no
matter whether you use sudo. (Earlier, a relative path like "data/alerts.db"
was looked up from the CURRENT folder, and the live demo used a second file,
data/live_alerts.db, so LayerGuard and the dashboard could easily end up
looking at two different files.)
"""
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data"
DB_PATH = DATA_DIR / "alerts.db"


def in_project(path) -> Path:
    """Turn a relative path into one inside the project folder.

    "data/alerts.db" always means <project>/data/alerts.db, even if the command
    was started from another folder. Absolute paths are left unchanged.
    """
    path = Path(path).expanduser()
    return path if path.is_absolute() else PROJECT_ROOT / path


def short(path) -> str:
    """A path shown relative to the project when possible (shorter, and screenshots
    don't reveal your home folder name)."""
    path = Path(path).resolve()
    return str(path.relative_to(PROJECT_ROOT)) if path.is_relative_to(PROJECT_ROOT) else str(path)
