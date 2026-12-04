from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from zoneinfo import ZoneInfoNotFoundError

import app.config as config_module
import app.main as main_module


def test_startup_rejects_missing_timezone_with_tzdata_guidance(monkeypatch):
    bad_settings = replace(main_module.settings, default_timezone="Missing/Timezone")
    monkeypatch.setattr(main_module, "settings", bad_settings)
    app = main_module.create_app()

    with pytest.raises(RuntimeError, match=r"Timezone 'Missing/Timezone' not found.*pip install tzdata"):
        with TestClient(app):
            pass


def test_startup_reports_missing_timezone_database(monkeypatch):
    def no_timezone_data(name):
        raise ZoneInfoNotFoundError(name)

    monkeypatch.setattr(config_module, "ZoneInfo", no_timezone_data)
    app = main_module.create_app()

    with pytest.raises(RuntimeError, match=r"Timezone 'Asia/Karachi' not found.*pip install tzdata"):
        with TestClient(app):
            pass
