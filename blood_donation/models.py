from datetime import datetime, time, timezone
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()


def utcnow_naive() -> datetime:
    """Return current UTC timestamp as naive datetime for MySQL DATETIME compatibility."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(db.Model):
    """Registered portal user or administrator account."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    auth_provider = db.Column(db.String(30), nullable=False, default="local")
    role = db.Column(db.String(20), nullable=False, default="donor")
    is_approved = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow_naive)

    registrations = db.relationship(
        "DonorRegistration",
        back_populates="user",
        cascade="all, delete-orphan",
        order_by="DonorRegistration.created_at.desc()",
    )

    def set_password(self, raw_password: str) -> None:
        """Hash and store a user password using Werkzeug."""
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        """Verify a candidate password against the stored Werkzeug hash."""
        return check_password_hash(self.password_hash, raw_password)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_for_blood(self) -> bool:
        return self.role == "for_blood"

    def __repr__(self) -> str:
        return f"<User id={self.id} email={self.email!r} role={self.role!r}>"


class DonorRegistration(db.Model):
    """Blood donation appointment and donor medical registration record."""

    __tablename__ = "donor_registrations"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    registration_uid = db.Column(db.String(32), unique=True, nullable=False, index=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="CASCADE", onupdate="CASCADE"),
        nullable=False,
        index=True,
    )
    full_name = db.Column(db.String(120), nullable=False)
    phone_number = db.Column(db.String(10), nullable=False)
    age = db.Column(db.Integer, nullable=False)
    weight = db.Column(db.Numeric(5, 2), nullable=False)
    height = db.Column(db.Numeric(5, 2), nullable=False)
    blood_group = db.Column(db.String(10), nullable=False, default="Unknown")
    aadhar_number = db.Column(db.String(255), nullable=False)
    medical_issues = db.Column(db.String(10), nullable=False, default="No")
    medical_details = db.Column(db.Text, nullable=True)
    additional_medical_info = db.Column(db.Text, nullable=True)
    medical_certificate_path = db.Column(db.String(255), nullable=True)
    donation_date = db.Column(db.Date, nullable=False, index=True)
    donation_time = db.Column(db.Time, nullable=False)
    donation_venue = db.Column(db.String(255), nullable=False)
    registration_status = db.Column(db.String(50), nullable=False, default="Confirmed")
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow_naive)

    user = db.relationship("User", back_populates="registrations")

    def set_aadhar(self, raw_aadhar: str, fernet: Fernet) -> None:
        """Encrypt the 12-digit Aadhar number before persisting."""
        token = fernet.encrypt(raw_aadhar.encode("utf-8"))
        self.aadhar_number = token.decode("utf-8")

    def get_aadhar_decrypted(self, fernet: Fernet) -> Optional[str]:
        """Decrypt the stored Aadhar number when authorized."""
        try:
            return fernet.decrypt(self.aadhar_number.encode("utf-8")).decode("utf-8")
        except (InvalidToken, AttributeError, ValueError):
            return None

    def get_aadhar_masked(self, fernet: Fernet) -> str:
        """Return a masked Aadhar string (XXXX-XXXX-1234) for safe display."""
        decrypted = self.get_aadhar_decrypted(fernet)
        if decrypted and len(decrypted) == 12:
            return f"XXXX-XXXX-{decrypted[-4:]}"
        return "XXXX-XXXX-XXXX"

    def __repr__(self) -> str:
        return (
            f"<DonorRegistration uid={self.registration_uid!r} "
            f"status={self.registration_status!r}>"
        )


class DonationSchedule(db.Model):
    """Admin-configured blood donation drive schedule (month, date, venue)."""

    __tablename__ = "donation_schedules"
    __table_args__ = (
        db.UniqueConstraint("drive_date", "venue_name", name="uq_drive_date_venue"),
    )

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    drive_month = db.Column(db.String(7), nullable=False, index=True)
    drive_date = db.Column(db.Date, nullable=False, index=True)
    venue_name = db.Column(db.String(255), nullable=False)
    start_time = db.Column(db.Time, nullable=False, default=time(8, 0))
    end_time = db.Column(db.Time, nullable=False, default=time(18, 0))
    is_active = db.Column(db.Boolean, nullable=False, default=True, index=True)
    notes = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow_naive)

    def __repr__(self) -> str:
        return (
            f"<DonationSchedule month={self.drive_month!r} "
            f"date={self.drive_date} venue={self.venue_name!r}>"
        )
