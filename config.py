import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "cloud-login-monitor-dev-secret-key-2026")
    DATABASE_PATH = os.environ.get(
        "DATABASE_PATH",
        os.path.join(BASE_DIR, "database", "cloud_monitor.db"),
    )
    SCHEMA_PATH = os.path.join(BASE_DIR, "database", "schema.sql")
    APP_NAME = "CloudGuard IAM Monitor"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    PER_PAGE = 15
