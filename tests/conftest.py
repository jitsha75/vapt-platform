import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))


@pytest.fixture()
def settings(tmp_path, monkeypatch):
    from vapt import db
    from vapt.config import get_settings

    s = get_settings()
    monkeypatch.setattr(s, "data_dir", tmp_path / "data")
    monkeypatch.setattr(s, "intel_enabled", False)
    monkeypatch.setattr(s, "database_url", f"sqlite:///{tmp_path}/t.db")
    db.reset_engine()
    db.init_db()
    for d in (s.uploads_dir, s.work_dir, s.raw_dir, s.reports_dir, s.letters_dir):
        d.mkdir(parents=True, exist_ok=True)
    yield s
    db.reset_engine()
