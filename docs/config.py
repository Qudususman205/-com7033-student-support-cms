import os
from datetime import timedelta
from cryptography.fernet import Fernet


class Config:
    """Base security and application configuration."""

    # Load secrets from environment; fallback generated only for local/test runs
    SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32).hex()
    FERNET_KEY = os.environ.get("FERNET_KEY") or Fernet.generate_key().decode("utf-8")

    # SQLite database configuration
    BASE_DIR = os.path.abspath(os.path.dirname(__file__))
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL",
        f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'support_cases.db')}",
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # CSRF & Session Cookie Hardening (STRIDE T-01, T-02)
    WTF_CSRF_ENABLED = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("FLASK_ENV") == "production"
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # Request payload cap to mitigate Denial of Service (STRIDE T-05)
    MAX_CONTENT_LENGTH = 1 * 1024 * 1024  # 1 MB


class TestConfig(Config):
    """Isolated in-memory database configuration for automated testing."""

    TESTING = True
    WTF_CSRF_ENABLED = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    FERNET_KEY = Fernet.generate_key().decode("utf-8")
