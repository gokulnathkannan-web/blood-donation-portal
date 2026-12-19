import json
import os
import secrets
from datetime import timedelta
from urllib.parse import quote_plus

from cryptography.fernet import Fernet
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))


def _load_or_create_local_secrets() -> dict:
    """Persist local development keys in instance/app_secrets.json when env vars are unset."""
    instance_dir = os.path.join(BASE_DIR, "instance")
    os.makedirs(instance_dir, exist_ok=True)
    secrets_path = os.path.join(instance_dir, "app_secrets.json")

    if os.path.exists(secrets_path):
        try:
            with open(secrets_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if data.get("SECRET_KEY") and data.get("AADHAR_ENCRYPTION_KEY"):
                return data
        except (OSError, ValueError):
            pass

    data = {
        "SECRET_KEY": secrets.token_hex(32),
        "AADHAR_ENCRYPTION_KEY": Fernet.generate_key().decode("utf-8"),
    }
    try:
        with open(secrets_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
    except OSError:
        pass
    return data


_LOCAL_SECRETS = _load_or_create_local_secrets()


def _build_mysql_uri() -> str:
    """Build the SQLAlchemy MySQL connection URI from environment variables."""
    explicit_uri = os.environ.get("DATABASE_URL", "").strip()
    if explicit_uri:
        return explicit_uri

    user = quote_plus(os.environ.get("MYSQL_USER", "root"))
    password = quote_plus(os.environ.get("MYSQL_PASSWORD", ""))
    host = os.environ.get("MYSQL_HOST", "127.0.0.1")
    port = os.environ.get("MYSQL_PORT", "3306")
    db_name = os.environ.get("MYSQL_DB", "blood_donation_db")
    return f"mysql+pymysql://{user}:{password}@{host}:{port}/{db_name}?charset=utf8mb4"


class Config:
    """Application configuration for the Blood Donation Portal."""

    SECRET_KEY = os.environ.get("SECRET_KEY") or _LOCAL_SECRETS["SECRET_KEY"]
    AADHAR_ENCRYPTION_KEY = (
        os.environ.get("AADHAR_ENCRYPTION_KEY")
        or _LOCAL_SECRETS["AADHAR_ENCRYPTION_KEY"]
    )

    SQLALCHEMY_DATABASE_URI = _build_mysql_uri()
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 280,
    }

    # File upload settings
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5 MB limit
    ALLOWED_EXTENSIONS = {"pdf", "jpg", "jpeg", "png"}

    # Session and security settings
    PERMANENT_SESSION_LIFETIME = timedelta(days=14)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("FLASK_ENV") == "production"
    WTF_CSRF_TIME_LIMIT = 3600

    # Optional Google OAuth 2.0 configuration
    GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()

    # Dedicated Admin Panel credentials
    ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "").strip().lower()
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
    ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH", "").strip()

    # Default blood donation venues (used before admin adds custom schedules)
    DONATION_VENUES = [
        "Red Cross Central Blood Bank - MG Road",
        "City Medical College & Hospital Blood Centre",
        "Apollo Lifeline Blood Donation Camp - Sector 14",
        "National Blood Transfusion Centre - Civil Lines",
        "St. Jude Community Hospital Blood Bank",
        "Metro Health Institute - Main Auditorium Camp",
    ]
