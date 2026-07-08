import pytest
import os
from pathlib import Path
from src.utils.config_loader import settings
from src.db.dao import db
from src.utils.mitre_groups import mitre_groups

def test_config_loader():
    assert settings.config is not None
    assert settings.watchlist is not None
    # interest_profile이 로드되었는지 확인
    assert "interest_profile" in settings.config
    assert "regions" in settings.config["interest_profile"]

def test_database_tables():
    tables = db.fetchall("SELECT name FROM sqlite_master WHERE type='table'")
    table_names = {t["name"] for t in tables}
    expected_tables = {"reports", "iocs", "campaigns", "threat_actors", "reobservations", "decisions"}
    for table in expected_tables:
        assert table in table_names

def test_database_views():
    views = db.fetchall("SELECT name FROM sqlite_master WHERE type='view'")
    view_names = {v["name"] for v in views}
    assert "ioc_register" in view_names

def test_mitre_groups():
    # Zirconium (canonical) -> get_canonical_name
    # APT31은 Zirconium의 alias임
    canonical = mitre_groups.get_canonical_name("APT31")
    assert canonical.lower() == "zirconium"
