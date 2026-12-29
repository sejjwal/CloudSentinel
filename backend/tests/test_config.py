import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_cors_origins_single_and_multiple(monkeypatch):
    monkeypatch.setenv("CLOUDSENTINEL_JWT_SECRET", "a-valid-test-secret-with-32-characters")
    monkeypatch.setenv("CLOUDSENTINEL_CORS_ORIGINS", "https://one.example")
    assert Settings().cors_origins == ["https://one.example"]
    monkeypatch.setenv("CLOUDSENTINEL_CORS_ORIGINS", "https://one.example, http://localhost:8080")
    assert Settings().cors_origins == ["https://one.example", "http://localhost:8080"]


def test_cors_empty_is_empty_and_invalid_origin_rejected(monkeypatch):
    monkeypatch.setenv("CLOUDSENTINEL_JWT_SECRET", "a-valid-test-secret-with-32-characters")
    monkeypatch.setenv("CLOUDSENTINEL_CORS_ORIGINS", "")
    assert Settings().cors_origins == []
    monkeypatch.setenv("CLOUDSENTINEL_CORS_ORIGINS", "javascript:alert(1)")
    with pytest.raises(ValidationError):
        Settings()


