import pytest
import app.main as m


@pytest.fixture(autouse=True)
def _env(tmp_path, monkeypatch):
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    for k in ("OBSYDRA_API_TOKEN", "RETENTION_DAYS"):
        monkeypatch.delenv(k, raising=False)
    m.limit.hits.clear()
    m.media_limit.hits.clear()
