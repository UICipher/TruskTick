import os
from dataclasses import dataclass
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


ROOT = Path(__file__).resolve().parents[1]


def _load_dotenv(path: Path) -> None:
    # Keep configuration usable without python-dotenv in the offline demo.
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def validate_timezone(timezone_name: str) -> None:
    try:
        ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, ValueError, TypeError) as exc:
        raise RuntimeError(
            f"Timezone '{timezone_name}' not found. Install tzdata (pip install tzdata) or fix TRUSTTICK_DEFAULT_TZ."
        ) from exc


_load_dotenv(ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    llm_mode: str = os.getenv("TRUSTTICK_LLM_MODE", "mock").lower()
    gemini_api_key: str | None = os.getenv("GEMINI_API_KEY")
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    ledger_path: Path = Path(os.getenv("TRUSTTICK_LEDGER_PATH", str(ROOT / "data" / "ledger.csv")))
    state_db_path: Path = Path(os.getenv("TRUSTTICK_STATE_DB", str(ROOT / "data" / "trusttick.sqlite3")))
    max_image_bytes: int = int(os.getenv("TRUSTTICK_MAX_IMAGE_BYTES", "8000000"))
    default_timezone: str = os.getenv("TRUSTTICK_DEFAULT_TZ", "Asia/Karachi")
    cors_origins: str = os.getenv(
        "TRUSTTICK_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    )
    max_ledger_bytes: int = int(os.getenv("TRUSTTICK_MAX_LEDGER_BYTES", "2000000"))
    max_ledger_rows: int = int(os.getenv("TRUSTTICK_MAX_LEDGER_ROWS", "50000"))


settings = Settings()
