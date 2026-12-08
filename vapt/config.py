"""Runtime configuration, read from environment variables (prefix VAPT_)."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VAPT_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://vapt:vapt@db:5432/vapt"
    data_dir: Path = Path("/data")
    secret_key: str = "change-me"
    # Public base URL, used in reports and cookies (https in production).
    base_url: str = "http://localhost:8080"
    secure_cookies: bool = False

    # Upload limits (zip-bomb and abuse protection).
    max_upload_mb: int = 200
    max_extracted_mb: int = 1024
    max_files: int = 50_000
    max_compression_ratio: int = 100

    # Per-tool timeout in seconds.
    tool_timeout: int = 1800

    # Name of the shared Docker volume mounted at data_dir (needed by sibling
    # containers such as ZAP that write their reports into it).
    data_volume: str = "vapt_data"
    # ZAP writes its working files into /zap/wrk as uid 1000, so it gets a
    # dedicated scratch volume, mounted in the runtime worker at zap_dir.
    zap_volume: str = "vapt_zap"
    zap_dir: Path = Path("/zapwrk")
    zap_image: str = "zaproxy/zap-stable:latest"
    nuclei_image: str = "projectdiscovery/nuclei:latest"
    nuclei_volume: str = "vapt_nuclei"

    # Threat intelligence sources (free, public).
    kev_url: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    epss_url: str = "https://api.first.org/data/v1/epss"
    intel_enabled: bool = True

    # Self-hosted installs may scan localhost and private networks (your own
    # Docker apps). Set to false on a hosted deployment to block SSRF.
    allow_local_targets: bool = True

    # Optional file of extra hosts to block (same format as
    # vapt/data/blocklist.txt). It can only add entries, never remove them.
    extra_blocklist_file: Path | None = None

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def work_dir(self) -> Path:
        return self.data_dir / "work"

    @property
    def raw_dir(self) -> Path:
        return self.data_dir / "raw"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def letters_dir(self) -> Path:
        return self.data_dir / "authorisations"


@lru_cache
def get_settings() -> Settings:
    return Settings()
