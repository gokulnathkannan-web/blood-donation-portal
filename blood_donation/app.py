import csv
import io
import os
import re
import secrets
from datetime import date, datetime, time, timedelta
from functools import wraps
from typing import Optional, Tuple

from authlib.integrations.flask_client import OAuth
from cryptography.fernet import Fernet
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from flask_wtf.csrf import CSRFProtect
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import func, inspect, text
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from config import Config
from models import DonationSchedule, DonorRegistration, User, db

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
PHONE_REGEX = re.compile(r"^\d{10}$")
AADHAR_REGEX = re.compile(r"^\d{12}$")
MONTH_REGEX = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")

ALLOWED_REGISTRATION_STATUSES = {
    "Confirmed",
    "Pending Medical Review",
    "Completed",
    "Cancelled",
}

BLOOD_GROUPS = ("A+", "A-", "B+", "B-", "AB+", "AB-", "O+", "O-")

FILE_MAGIC_SIGNATURES = {
    "pdf": (b"%PDF-",),
    "jpg": (b"\xff\xd8\xff",),
    "jpeg": (b"\xff\xd8\xff",),
    "png": (b"\x89PNG\r\n\x1a\n",),
}

csrf = CSRFProtect()
oauth = OAuth()


def create_app(config_object=Config) -> Flask:
    """Application factory for the Blood Donation Registration Portal."""
    app = Flask(__name__)
    app.config.from_object(config_object)

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.instance_path, exist_ok=True)

    db.init_app(app)
    csrf.init_app(app)
    oauth.init_app(app)

    if app.config.get("GOOGLE_CLIENT_ID") and app.config.get("GOOGLE_CLIENT_SECRET"):
        oauth.register(
            name="google",
            client_id=app.config["GOOGLE_CLIENT_ID"],
            client_secret=app.config["GOOGLE_CLIENT_SECRET"],
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile"},
        )

    fernet = Fernet(app.config["AADHAR_ENCRYPTION_KEY"].encode("utf-8"))
    app.extensions["aadhar_fernet"] = fernet
    app.extensions["reset_serializer"] = URLSafeTimedSerializer(app.config["SECRET_KEY"])

    _register_hooks(app)
    _register_routes(app)
    _register_error_handlers(app)

    return app


def _get_fernet(app: Flask) -> Fernet:
    return app.extensions["aadhar_fernet"]


def _is_google_oauth_enabled(app: Flask) -> bool:
    return bool(
        app.config.get("GOOGLE_CLIENT_ID") and app.config.get("GOOGLE_CLIENT_SECRET")
    )


def _is_admin_configured(app: Flask) -> bool:
    email = (app.config.get("ADMIN_EMAIL") or "").strip().lower()
    has_secret = bool(
        app.config.get("ADMIN_PASSWORD_HASH") or app.config.get("ADMIN_PASSWORD")
    )
    return bool(email and has_secret)


def _sync_admin_user(app: Flask) -> Optional[User]:
    """Ensure the configured admin user exists in MySQL with role='admin'."""
    if not _is_admin_configured(app):
        return None

    admin_email = app.config["ADMIN_EMAIL"].strip().lower()
    raw_password = app.config.get("ADMIN_PASSWORD") or ""
    password_hash = app.config.get("ADMIN_PASSWORD_HASH") or ""

    admin_user = User.query.filter_by(email=admin_email).first()
    if not admin_user:
        admin_user = User(
            full_name="Portal Administrator",
            email=admin_email,
            auth_provider="local",
            role="admin",
        )
        if password_hash:
            admin_user.password_hash = password_hash
        else:
            admin_user.set_password(raw_password)
        db.session.add(admin_user)
    else:
        admin_user.role = "admin"
        if password_hash and admin_user.password_hash != password_hash:
            admin_user.password_hash = password_hash
        elif raw_password and not admin_user.check_password(raw_password):
            admin_user.set_password(raw_password)

    db.session.commit()
    return admin_user


def _get_donation_availability(app: Flask) -> dict:
    """Return the active admin-configured constant appointment, or fallback venues."""
    today = date.today()
    active_schedule = (
        DonationSchedule.query.filter(
            DonationSchedule.is_active.is_(True),
            DonationSchedule.drive_date >= today,
        )
        .order_by(DonationSchedule.id.desc())
        .first()
    )

    if active_schedule:
        fixed_item = {
            "id": active_schedule.id,
            "month": active_schedule.drive_month,
            "date": active_schedule.drive_date.isoformat(),
            "date_label": active_schedule.drive_date.strftime("%d %b %Y"),
            "time": active_schedule.start_time.strftime("%H:%M"),
            "time_label": active_schedule.start_time.strftime("%I:%M %p"),
            "end_time": active_schedule.end_time.strftime("%H:%M"),
            "venue": active_schedule.venue_name,
            "notes": active_schedule.notes or "",
        }
        return {
            "has_admin_schedules": True,
            "fixed_schedule": fixed_item,
            "venues": [active_schedule.venue_name],
            "months": [active_schedule.drive_month],
            "schedules": [active_schedule],
            "schedule_items": [fixed_item],
        }

    return {
        "has_admin_schedules": False,
        "fixed_schedule": None,
        "venues": app.config["DONATION_VENUES"],
        "months": [],
        "schedules": [],
        "schedule_items": [],
    }


def _generate_registration_uid() -> str:
    """Generate a unique human-readable registration ID such as BDR-20261216-A1B2C3."""
    date_part = datetime.now().strftime("%Y%m%d")
    for _ in range(10):
        candidate = f"BDR-{date_part}-{secrets.token_hex(3).upper()}"
        if not DonorRegistration.query.filter_by(registration_uid=candidate).first():
            return candidate
    return f"BDR-{date_part}-{secrets.token_hex(5).upper()}"


def _validate_password_strength(password: str) -> Optional[str]:
    if len(password) < 8:
        return "Password must be at least 8 characters long."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return "Password must include at least one letter and one number."
    return None


def _validate_and_save_certificate(
    file_storage, upload_folder: str, allowed_extensions: set
) -> Tuple[Optional[str], Optional[str]]:
    """Validate extension, magic bytes, and size, then persist securely."""
    if not file_storage or not file_storage.filename:
        return None, None

    original_name = secure_filename(file_storage.filename)
    if "." not in original_name:
        return None, "Medical certificate must have a valid file extension (PDF, JPG, PNG)."

    ext = original_name.rsplit(".", 1)[1].lower()
    if ext not in allowed_extensions:
        return None, "Invalid file format. Only PDF, JPG, JPEG, and PNG files are allowed."

    header = file_storage.stream.read(16)
    file_storage.stream.seek(0)
    expected_prefixes = FILE_MAGIC_SIGNATURES.get(ext, ())
    if not any(header.startswith(prefix) for prefix in expected_prefixes):
        return (
            None,
            "Uploaded file content does not match its extension. Please upload a valid PDF, JPG, or PNG.",
        )

    file_storage.stream.seek(0, os.SEEK_END)
    size_bytes = file_storage.stream.tell()
    file_storage.stream.seek(0)
    if size_bytes == 0:
        return None, "Uploaded medical certificate file is empty."
    if size_bytes > 5 * 1024 * 1024:
        return None, "Medical certificate size must not exceed 5 MB."

    stored_filename = f"{secrets.token_hex(16)}.{ext}"
    destination = os.path.join(upload_folder, stored_filename)
    file_storage.save(destination)
    return stored_filename, None


def _validate_donation_form(
    form_data: dict,
    availability: dict,
    require_disclaimer: bool = True,
) -> Tuple[dict, dict]:
    """Validate all appointment, personal, and medical fields. Returns (cleaned, errors)."""
    errors = {}
    cleaned = {}
    venues = availability["venues"]

    # 1. Donation Date
    raw_date = (form_data.get("donation_date") or "").strip()
    today = date.today()
    max_date = today + timedelta(days=365)
    parsed_date = None
    try:
        parsed_date = datetime.strptime(raw_date, "%Y-%m-%d").date()
        if parsed_date < today:
            errors["donation_date"] = "Donation date cannot be in the past."
        elif not availability["has_admin_schedules"] and parsed_date > max_date:
            errors["donation_date"] = "Donation date must be within the next 12 months."
        else:
            cleaned["donation_date"] = parsed_date
    except ValueError:
        errors["donation_date"] = "Please select a valid donation date."

    # 2. Donation Time
    raw_time = (form_data.get("donation_time") or "").strip()
    parsed_time = None
    try:
        parsed_time = datetime.strptime(raw_time, "%H:%M").time()
        if not availability["has_admin_schedules"] and (
            parsed_time < time(8, 0) or parsed_time > time(18, 0)
        ):
            errors["donation_time"] = (
                "Donation appointments are available between 08:00 and 18:00."
            )
        else:
            cleaned["donation_time"] = parsed_time
    except ValueError:
        errors["donation_time"] = "Please select a valid donation time."

    # 3. Donation Venue
    venue = (form_data.get("donation_venue") or "").strip()
    if venue not in venues:
        errors["donation_venue"] = "Please select a valid donation venue from the list."
    else:
        cleaned["donation_venue"] = venue

    # Cross-check against constant admin-configured appointment when active
    if availability["has_admin_schedules"]:
        fixed = availability["schedules"][0]
        if parsed_date is not None and parsed_date != fixed.drive_date:
            errors["donation_date"] = (
                "Donation date is fixed by the Administrator and cannot be changed."
            )
        if parsed_time is not None and parsed_time.strftime("%H:%M") != fixed.start_time.strftime("%H:%M"):
            errors["donation_time"] = (
                "Donation time is fixed by the Administrator and cannot be changed."
            )
        if venue != fixed.venue_name:
            errors["donation_venue"] = (
                "Donation venue is fixed by the Administrator and cannot be changed."
            )
        if (
            "donation_date" not in errors
            and "donation_time" not in errors
            and "donation_venue" not in errors
        ):
            cleaned["donation_date"] = fixed.drive_date
            cleaned["donation_time"] = fixed.start_time
            cleaned["donation_venue"] = fixed.venue_name

    # 4. Full Name
    full_name = (form_data.get("full_name") or "").strip()
    if len(full_name) < 2 or len(full_name) > 120:
        errors["full_name"] = "Full name must be between 2 and 120 characters."
    else:
        cleaned["full_name"] = full_name

    # 5. Phone Number (exactly 10 digits)
    phone = (form_data.get("phone_number") or "").strip()
    if not PHONE_REGEX.fullmatch(phone):
        errors["phone_number"] = "Phone number must contain exactly 10 numeric digits."
    else:
        cleaned["phone_number"] = phone

    # 6. Age
    raw_age = (form_data.get("age") or "").strip()
    try:
        age = int(raw_age)
        if age < 18 or age > 65:
            errors["age"] = "Eligible blood donors must be between 18 and 65 years old."
        else:
            cleaned["age"] = age
    except ValueError:
        errors["age"] = "Please enter a valid numeric age."

    # 7. Weight (kg)
    raw_weight = (form_data.get("weight") or "").strip()
    try:
        weight = round(float(raw_weight), 2)
        if weight < 45.0 or weight > 250.0:
            errors["weight"] = "Donor weight must be between 45 kg and 250 kg."
        else:
            cleaned["weight"] = weight
    except ValueError:
        errors["weight"] = "Please enter a valid weight in kilograms."

    # 8. Height (cm)
    raw_height = (form_data.get("height") or "").strip()
    try:
        height = round(float(raw_height), 2)
        if height < 100.0 or height > 250.0:
            errors["height"] = "Donor height must be between 100 cm and 250 cm."
        else:
            cleaned["height"] = height
    except ValueError:
        errors["height"] = "Please enter a valid height in centimeters."

    # 9. Blood Group
    blood_group = (form_data.get("blood_group") or "").strip().upper()
    if blood_group not in BLOOD_GROUPS:
        errors["blood_group"] = "Please select a valid blood group."
    else:
        cleaned["blood_group"] = blood_group

    # 9. Aadhar Number (exactly 12 digits)
    if "aadhar_number" in form_data:
        aadhar = (form_data.get("aadhar_number") or "").strip()
        if not AADHAR_REGEX.fullmatch(aadhar):
            errors["aadhar_number"] = "Aadhar number must contain exactly 12 numeric digits."
        else:
            cleaned["aadhar_number"] = aadhar

    # 10. Medical Issues (Yes / No)
    medical_issues = (form_data.get("medical_issues") or "").strip()
    if medical_issues not in {"Yes", "No"}:
        errors["medical_issues"] = "Please specify whether you have any medical issues."
    else:
        cleaned["medical_issues"] = medical_issues

    # 11. Medical Details
    medical_details = (form_data.get("medical_details") or "").strip()
    if medical_issues == "Yes" and len(medical_details) < 5:
        errors["medical_details"] = (
            "Please provide medical issue details (at least 5 characters) when selecting 'Yes'."
        )
    elif len(medical_details) > 1500:
        errors["medical_details"] = "Medical issue details must be 1500 characters or fewer."
    else:
        cleaned["medical_details"] = medical_details if medical_issues == "Yes" else ""

    # 13. Additional Medical Information (Optional)
    additional_info = (form_data.get("additional_medical_info") or "").strip()
    if len(additional_info) > 1500:
        errors["additional_medical_info"] = (
            "Additional medical information must be 1500 characters or fewer."
        )
    else:
        cleaned["additional_medical_info"] = additional_info

    # Medical eligibility disclaimer
    if require_disclaimer and not form_data.get("medical_disclaimer"):
        errors["medical_disclaimer"] = (
            "You must read and accept the medical eligibility disclaimer before submitting."
        )

    return cleaned, errors


def login_required(view_func):
    """Require an authenticated user session."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if g.current_user is None:
            flash("Please sign in to access that page.", "warning")
            return redirect(url_for("login", next=request.path))
        return view_func(*args, **kwargs)

    return wrapped


def admin_required(view_func):
    """Restrict access strictly to the authenticated Portal Administrator."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if g.current_user is None:
            flash("Please sign in with your administrator credentials.", "warning")
            return redirect(url_for("admin_login"))
        admin_email = (app_config_email() or "").lower()
        if (
            not session.get("is_admin")
            or not g.current_user.is_admin
            or not admin_email
            or g.current_user.email != admin_email
        ):
            abort(403)
        return view_func(*args, **kwargs)

    return wrapped


def for_blood_required(view_func):
    """Restrict access strictly to Admin-approved 'For Blood' panel accounts."""

    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if g.current_user is None:
            flash("Please sign in with your For Blood panel credentials.", "warning")
            return redirect(url_for("for_blood_login"))
        if (
            not session.get("is_for_blood")
            or not g.current_user.is_for_blood
            or not g.current_user.is_approved
        ):
            abort(403)
        return view_func(*args, **kwargs)

    return wrapped


def _apply_donor_search_filters(reg_query, args):
    """Apply Blood Group, Name, and Age search filters to a DonorRegistration query."""
    blood_group_filter = (args.get("blood_group") or "").strip().upper()
    name_filter = (args.get("name") or "").strip()
    age_filter = (args.get("age") or "").strip()

    if blood_group_filter in BLOOD_GROUPS:
        reg_query = reg_query.filter(
            DonorRegistration.blood_group == blood_group_filter
        )
    else:
        blood_group_filter = ""

    if name_filter:
        reg_query = reg_query.filter(
            DonorRegistration.full_name.ilike(f"%{name_filter}%")
        )

    if age_filter:
        try:
            parsed_age = int(age_filter)
            reg_query = reg_query.filter(DonorRegistration.age == parsed_age)
        except ValueError:
            age_filter = ""

    filters = {
        "blood_group": blood_group_filter,
        "name": name_filter,
        "age": age_filter,
    }
    return reg_query, filters


def app_config_email() -> str:
    from flask import current_app

    return (current_app.config.get("ADMIN_EMAIL") or "").strip().lower()


def _register_hooks(app: Flask) -> None:
    @app.before_request
    def load_current_user():
        user_id = session.get("user_id")
        g.current_user = db.session.get(User, user_id) if user_id else None
        if user_id and g.current_user is None:
            session.pop("user_id", None)
            session.pop("is_admin", None)
            session.pop("is_for_blood", None)

    @app.context_processor
    def inject_globals():
        admin_email = (app.config.get("ADMIN_EMAIL") or "").strip().lower()
        is_admin_session = bool(
            g.current_user
            and session.get("is_admin")
            and g.current_user.is_admin
            and admin_email
            and g.current_user.email == admin_email
        )
        is_for_blood_session = bool(
            g.current_user
            and session.get("is_for_blood")
            and g.current_user.is_for_blood
            and g.current_user.is_approved
        )
        return {
            "current_user": g.current_user,
            "is_admin_session": is_admin_session,
            "is_for_blood_session": is_for_blood_session,
            "google_oauth_enabled": _is_google_oauth_enabled(app),
            "current_year": datetime.now().year,
        }

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response


def _register_routes(app: Flask) -> None:
    @app.route("/")
    def index():
        if g.current_user:
            if session.get("is_admin") and g.current_user.is_admin:
                return redirect(url_for("admin_dashboard"))
            if (
                session.get("is_for_blood")
                and g.current_user.is_for_blood
                and g.current_user.is_approved
            ):
                return redirect(url_for("for_blood_dashboard"))
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.current_user:
            if session.get("is_admin") and g.current_user.is_admin:
                return redirect(url_for("admin_dashboard"))
            if (
                session.get("is_for_blood")
                and g.current_user.is_for_blood
                and g.current_user.is_approved
            ):
                return redirect(url_for("for_blood_dashboard"))
            return redirect(url_for("dashboard"))

        email_value = ""
        availability = _get_donation_availability(app)
        fixed_schedule = availability["fixed_schedule"]

        if request.method == "POST":
            email_value = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            remember_me = bool(request.form.get("remember_me"))

            if not email_value or not password:
                flash("Please enter both your email address and password.", "danger")
                return (
                    render_template(
                        "login.html",
                        email=email_value,
                        fixed_schedule=fixed_schedule,
                    ),
                    400,
                )

            admin_email = (app.config.get("ADMIN_EMAIL") or "").strip().lower()
            if admin_email and email_value == admin_email:
                flash(
                    "Administrator accounts must sign in through the dedicated Admin Panel Login.",
                    "warning",
                )
                return redirect(url_for("admin_login"))

            user = User.query.filter_by(email=email_value).first()
            if not user:
                flash("Invalid email address or password.", "danger")
                return (
                    render_template(
                        "login.html",
                        email=email_value,
                        fixed_schedule=fixed_schedule,
                    ),
                    401,
                )

            if user.is_for_blood:
                flash(
                    "For Blood panel accounts must sign in through the For Blood Panel Login.",
                    "warning",
                )
                return redirect(url_for("for_blood_login"))

            if user.auth_provider == "google" and not user.check_password(password):
                flash(
                    "This account uses Google Sign-In. Click 'Continue with Google' or use Forgot Password to set a portal password.",
                    "warning",
                )
                return (
                    render_template(
                        "login.html",
                        email=email_value,
                        fixed_schedule=fixed_schedule,
                    ),
                    401,
                )

            if not user.check_password(password):
                flash("Invalid email address or password.", "danger")
                return (
                    render_template(
                        "login.html",
                        email=email_value,
                        fixed_schedule=fixed_schedule,
                    ),
                    401,
                )

            session.clear()
            session["user_id"] = user.id
            session["is_admin"] = False
            session["is_for_blood"] = False
            session.permanent = remember_me
            flash(f"Welcome back, {user.full_name}!", "success")

            next_url = request.args.get("next", "")
            if next_url.startswith("/") and not next_url.startswith("//"):
                return redirect(next_url)
            return redirect(url_for("dashboard"))

        return render_template(
            "login.html", email=email_value, fixed_schedule=fixed_schedule
        )

    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        if g.current_user:
            return redirect(url_for("dashboard"))

        form_values = {"full_name": "", "email": ""}
        if request.method == "POST":
            full_name = (request.form.get("full_name") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            form_values = {"full_name": full_name, "email": email}
            errors = []

            if len(full_name) < 2 or len(full_name) > 120:
                errors.append("Full name must be between 2 and 120 characters.")
            if not EMAIL_REGEX.fullmatch(email):
                errors.append("Please enter a valid Gmail or email address.")
            pw_error = _validate_password_strength(password)
            if pw_error:
                errors.append(pw_error)
            if password != confirm_password:
                errors.append("Password and Confirm Password do not match.")

            admin_email = (app.config.get("ADMIN_EMAIL") or "").strip().lower()
            if admin_email and email == admin_email:
                errors.append("This email address is reserved for portal administration.")
            elif User.query.filter_by(email=email).first():
                errors.append("An account with this email address already exists.")

            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template("signup.html", form=form_values), 400

            try:
                user = User(
                    full_name=full_name,
                    email=email,
                    auth_provider="local",
                    role="donor",
                )
                user.set_password(password)
                db.session.add(user)
                db.session.commit()
            except SQLAlchemyError:
                db.session.rollback()
                flash("Unable to create your account right now. Please try again.", "danger")
                return render_template("signup.html", form=form_values), 500

            flash("Account created successfully! Please sign in to continue.", "success")
            return redirect(url_for("login"))

        return render_template("signup.html", form=form_values)

    @app.route("/auth/google")
    def google_login():
        if not _is_google_oauth_enabled(app):
            flash(
                "Google OAuth is not configured on this server yet. Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in .env to enable Gmail sign-in.",
                "info",
            )
            return redirect(url_for("login"))
        redirect_uri = url_for("google_callback", _external=True)
        return oauth.google.authorize_redirect(redirect_uri)

    @app.route("/auth/google/callback")
    def google_callback():
        if not _is_google_oauth_enabled(app):
            return redirect(url_for("login"))

        try:
            token = oauth.google.authorize_access_token()
            user_info = token.get("userinfo") or oauth.google.userinfo()
            email = (user_info.get("email") or "").strip().lower()
            full_name = (user_info.get("name") or email.split("@")[0]).strip()
            if not email or not user_info.get("email_verified", False):
                flash("Google account email could not be verified.", "danger")
                return redirect(url_for("login"))

            admin_email = (app.config.get("ADMIN_EMAIL") or "").strip().lower()
            if admin_email and email == admin_email:
                flash(
                    "Administrator access requires signing in at the Admin Panel Login.",
                    "warning",
                )
                return redirect(url_for("admin_login"))

            user = User.query.filter_by(email=email).first()
            if user and user.is_for_blood:
                flash(
                    "For Blood panel accounts must sign in through the For Blood Panel Login.",
                    "warning",
                )
                return redirect(url_for("for_blood_login"))

            if not user:
                user = User(
                    full_name=full_name[:120],
                    email=email,
                    auth_provider="google",
                    role="donor",
                )
                user.set_password(secrets.token_urlsafe(32))
                db.session.add(user)
                db.session.commit()

            session.clear()
            session["user_id"] = user.id
            session["is_admin"] = False
            session.permanent = True
            flash(f"Signed in with Google as {user.full_name}.", "success")
            return redirect(url_for("dashboard"))
        except Exception:
            db.session.rollback()
            flash("Google sign-in failed or was cancelled.", "danger")
            return redirect(url_for("login"))

    @app.route("/forgot-password", methods=["GET", "POST"])
    def forgot_password():
        reset_link = None
        if request.method == "POST":
            email = (request.form.get("email") or "").strip().lower()
            if not EMAIL_REGEX.fullmatch(email):
                flash("Please enter a valid email address.", "danger")
                return render_template("forgot_password.html"), 400

            admin_email = (app.config.get("ADMIN_EMAIL") or "").strip().lower()
            if admin_email and email == admin_email:
                flash(
                    "Administrator credentials are managed via server configuration (.env).",
                    "info",
                )
                return render_template("forgot_password.html")

            user = User.query.filter_by(email=email).first()
            if user:
                serializer = app.extensions["reset_serializer"]
                token = serializer.dumps(user.email, salt="password-reset-salt")
                reset_link = url_for("reset_password", token=token, _external=True)

            flash(
                "If an account exists for that email, a password reset link has been generated (valid for 15 minutes).",
                "info",
            )
        return render_template("forgot_password.html", reset_link=reset_link)

    @app.route("/reset-password/<token>", methods=["GET", "POST"])
    def reset_password(token: str):
        serializer = app.extensions["reset_serializer"]
        try:
            email = serializer.loads(token, salt="password-reset-salt", max_age=900)
        except (SignatureExpired, BadSignature):
            flash("This password reset link is invalid or has expired.", "danger")
            return redirect(url_for("forgot_password"))

        user = User.query.filter_by(email=email).first()
        if not user or user.is_admin:
            flash("User account not found.", "danger")
            return redirect(url_for("login"))

        if request.method == "POST":
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""
            pw_error = _validate_password_strength(password)
            if pw_error:
                flash(pw_error, "danger")
                return render_template("reset_password.html", token=token), 400
            if password != confirm_password:
                flash("Passwords do not match.", "danger")
                return render_template("reset_password.html", token=token), 400

            user.set_password(password)
            if user.auth_provider == "google":
                user.auth_provider = "local"
            db.session.commit()
            flash("Your password has been updated. You can now sign in.", "success")
            return redirect(url_for("login"))

        return render_template("reset_password.html", token=token)

    @app.route("/logout", methods=["GET", "POST"])
    def logout():
        was_admin = bool(session.get("is_admin"))
        was_for_blood = bool(session.get("is_for_blood"))
        session.clear()
        flash("You have been logged out securely.", "info")
        if was_admin:
            return redirect(url_for("admin_login"))
        if was_for_blood:
            return redirect(url_for("for_blood_login"))
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        if session.get("is_admin") and g.current_user.is_admin:
            return redirect(url_for("admin_dashboard"))
        if (
            session.get("is_for_blood")
            and g.current_user.is_for_blood
            and g.current_user.is_approved
        ):
            return redirect(url_for("for_blood_dashboard"))

        fernet = _get_fernet(app)
        registrations = (
            DonorRegistration.query.filter_by(user_id=g.current_user.id)
            .order_by(DonorRegistration.created_at.desc())
            .all()
        )
        registration_rows = [
            {
                "record": reg,
                "masked_aadhar": reg.get_aadhar_masked(fernet),
            }
            for reg in registrations
        ]
        active_count = sum(
            1 for r in registrations if r.registration_status != "Cancelled"
        )
        availability = _get_donation_availability(app)
        return render_template(
            "dashboard.html",
            registration_rows=registration_rows,
            total_count=len(registrations),
            active_count=active_count,
            fixed_schedule=availability["fixed_schedule"],
        )

    @app.route("/register-donation", methods=["GET", "POST"])
    @login_required
    def register_donation():
        availability = _get_donation_availability(app)
        venues = availability["venues"]

        if request.method == "GET":
            submission_token = secrets.token_urlsafe(24)
            session["donation_submission_token"] = submission_token
            default_form = {
                "full_name": g.current_user.full_name,
                "medical_issues": "No",
            }
            if availability["fixed_schedule"]:
                default_form["donation_date"] = availability["fixed_schedule"]["date"]
                default_form["donation_time"] = availability["fixed_schedule"]["time"]
                default_form["donation_venue"] = availability["fixed_schedule"]["venue"]
            return render_template(
                "donation_form.html",
                venues=venues,
                blood_groups=BLOOD_GROUPS,
                availability=availability,
                form=default_form,
                errors={},
                submission_token=submission_token,
                min_date=date.today().isoformat(),
                max_date=(date.today() + timedelta(days=365)).isoformat(),
            )

        submitted_token = request.form.get("submission_token", "")
        expected_token = session.get("donation_submission_token")
        if not expected_token or not secrets.compare_digest(submitted_token, expected_token):
            flash(
                "Duplicate or expired form submission detected. Please review and submit once.",
                "warning",
            )
            new_token = secrets.token_urlsafe(24)
            session["donation_submission_token"] = new_token
            return (
                render_template(
                    "donation_form.html",
                    venues=venues,
                    blood_groups=BLOOD_GROUPS,
                    availability=availability,
                    form=request.form,
                    errors={},
                    submission_token=new_token,
                    min_date=date.today().isoformat(),
                    max_date=(date.today() + timedelta(days=365)).isoformat(),
                ),
                409,
            )

        cleaned, errors = _validate_donation_form(
            request.form, availability, require_disclaimer=True
        )

        if "donation_date" in cleaned:
            existing_same_day = DonorRegistration.query.filter(
                DonorRegistration.user_id == g.current_user.id,
                DonorRegistration.donation_date == cleaned["donation_date"],
                DonorRegistration.registration_status != "Cancelled",
            ).first()
            if existing_same_day:
                errors["donation_date"] = (
                    f"You already have an active blood donation registration ({existing_same_day.registration_uid}) on this date."
                )

        cert_file = request.files.get("medical_certificate")
        stored_cert_name = None
        if not errors and cert_file and cert_file.filename:
            stored_cert_name, file_error = _validate_and_save_certificate(
                cert_file,
                app.config["UPLOAD_FOLDER"],
                app.config["ALLOWED_EXTENSIONS"],
            )
            if file_error:
                errors["medical_certificate"] = file_error
        elif cert_file and cert_file.filename:
            ext = cert_file.filename.rsplit(".", 1)[-1].lower() if "." in cert_file.filename else ""
            if ext not in app.config["ALLOWED_EXTENSIONS"]:
                errors["medical_certificate"] = (
                    "Invalid file format. Only PDF, JPG, JPEG, and PNG files are allowed."
                )

        if errors:
            new_token = secrets.token_urlsafe(24)
            session["donation_submission_token"] = new_token
            flash("Please correct the highlighted errors before submitting.", "danger")
            return (
                render_template(
                    "donation_form.html",
                    venues=venues,
                    blood_groups=BLOOD_GROUPS,
                    availability=availability,
                    form=request.form,
                    errors=errors,
                    submission_token=new_token,
                    min_date=date.today().isoformat(),
                    max_date=(date.today() + timedelta(days=365)).isoformat(),
                ),
                400,
            )

        session.pop("donation_submission_token", None)

        fernet = _get_fernet(app)
        status = (
            "Pending Medical Review"
            if cleaned["medical_issues"] == "Yes"
            else "Confirmed"
        )

        registration = DonorRegistration(
            registration_uid=_generate_registration_uid(),
            user_id=g.current_user.id,
            full_name=cleaned["full_name"],
            phone_number=cleaned["phone_number"],
            age=cleaned["age"],
            weight=cleaned["weight"],
            height=cleaned["height"],
            blood_group=cleaned["blood_group"],
            medical_issues=cleaned["medical_issues"],
            medical_details=cleaned["medical_details"] or None,
            additional_medical_info=cleaned["additional_medical_info"] or None,
            medical_certificate_path=stored_cert_name,
            donation_date=cleaned["donation_date"],
            donation_time=cleaned["donation_time"],
            donation_venue=cleaned["donation_venue"],
            registration_status=status,
        )
        registration.set_aadhar(cleaned["aadhar_number"], fernet)

        try:
            db.session.add(registration)
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
            if stored_cert_name:
                try:
                    os.remove(os.path.join(app.config["UPLOAD_FOLDER"], stored_cert_name))
                except OSError:
                    pass
            flash("Database error while saving your registration. Please try again.", "danger")
            new_token = secrets.token_urlsafe(24)
            session["donation_submission_token"] = new_token
            return (
                render_template(
                    "donation_form.html",
                    venues=venues,
                    blood_groups=BLOOD_GROUPS,
                    availability=availability,
                    form=request.form,
                    errors={},
                    submission_token=new_token,
                    min_date=date.today().isoformat(),
                    max_date=(date.today() + timedelta(days=365)).isoformat(),
                ),
                500,
            )

        return redirect(
            url_for("thank_you", registration_uid=registration.registration_uid)
        )

    @app.route("/thank-you/<registration_uid>")
    @login_required
    def thank_you(registration_uid: str):
        registration = DonorRegistration.query.filter_by(
            registration_uid=registration_uid
        ).first_or_404()
        if registration.user_id != g.current_user.id:
            abort(403)

        fernet = _get_fernet(app)
        return render_template(
            "thank_you.html",
            registration=registration,
            masked_aadhar=registration.get_aadhar_masked(fernet),
        )

    @app.route("/registrations/<registration_uid>/edit", methods=["GET", "POST"])
    @login_required
    def edit_registration(registration_uid: str):
        registration = DonorRegistration.query.filter_by(
            registration_uid=registration_uid
        ).first_or_404()
        if registration.user_id != g.current_user.id:
            abort(403)
        if registration.registration_status == "Cancelled":
            flash("Cancelled registrations cannot be edited.", "warning")
            return redirect(url_for("dashboard"))

        availability = _get_donation_availability(app)
        venues = availability["venues"]
        if request.method == "POST":
            form_payload = dict(request.form)
            cleaned, errors = _validate_donation_form(
                form_payload, availability, require_disclaimer=False
            )
            if "donation_date" in cleaned:
                conflict = DonorRegistration.query.filter(
                    DonorRegistration.user_id == g.current_user.id,
                    DonorRegistration.donation_date == cleaned["donation_date"],
                    DonorRegistration.id != registration.id,
                    DonorRegistration.registration_status != "Cancelled",
                ).first()
                if conflict:
                    errors["donation_date"] = (
                        f"Another active registration ({conflict.registration_uid}) already exists for this date."
                    )

            cert_file = request.files.get("medical_certificate")
            new_cert_name = None
            if not errors and cert_file and cert_file.filename:
                new_cert_name, file_error = _validate_and_save_certificate(
                    cert_file,
                    app.config["UPLOAD_FOLDER"],
                    app.config["ALLOWED_EXTENSIONS"],
                )
                if file_error:
                    errors["medical_certificate"] = file_error

            if errors:
                flash("Please fix the errors below.", "danger")
                return (
                    render_template(
                        "edit_registration.html",
                        registration=registration,
                        venues=venues,
                        blood_groups=BLOOD_GROUPS,
                        availability=availability,
                        form=request.form,
                        errors=errors,
                        min_date=date.today().isoformat(),
                        max_date=(date.today() + timedelta(days=365)).isoformat(),
                    ),
                    400,
                )

            registration.donation_date = cleaned["donation_date"]
            registration.donation_time = cleaned["donation_time"]
            registration.donation_venue = cleaned["donation_venue"]
            registration.full_name = cleaned["full_name"]
            registration.phone_number = cleaned["phone_number"]
            registration.age = cleaned["age"]
            registration.weight = cleaned["weight"]
            registration.height = cleaned["height"]
            registration.blood_group = cleaned["blood_group"]
            registration.medical_issues = cleaned["medical_issues"]
            registration.medical_details = cleaned["medical_details"] or None
            registration.additional_medical_info = cleaned["additional_medical_info"] or None
            registration.registration_status = (
                "Pending Medical Review"
                if cleaned["medical_issues"] == "Yes"
                else "Confirmed"
            )
            if new_cert_name:
                old_cert = registration.medical_certificate_path
                registration.medical_certificate_path = new_cert_name
                if old_cert:
                    try:
                        os.remove(os.path.join(app.config["UPLOAD_FOLDER"], old_cert))
                    except OSError:
                        pass

            db.session.commit()
            flash(
                f"Registration {registration.registration_uid} updated successfully.",
                "success",
            )
            return redirect(url_for("dashboard"))

        initial_form = {
            "donation_date": registration.donation_date.isoformat(),
            "donation_time": registration.donation_time.strftime("%H:%M"),
            "donation_venue": registration.donation_venue,
            "full_name": registration.full_name,
            "phone_number": registration.phone_number,
            "age": str(registration.age),
            "weight": str(float(registration.weight)),
            "height": str(float(registration.height)),
            "blood_group": registration.blood_group,
            "medical_issues": registration.medical_issues,
            "medical_details": registration.medical_details or "",
            "additional_medical_info": registration.additional_medical_info or "",
        }
        if availability["fixed_schedule"]:
            initial_form["donation_date"] = availability["fixed_schedule"]["date"]
            initial_form["donation_time"] = availability["fixed_schedule"]["time"]
            initial_form["donation_venue"] = availability["fixed_schedule"]["venue"]

        return render_template(
            "edit_registration.html",
            registration=registration,
            venues=venues,
            blood_groups=BLOOD_GROUPS,
            availability=availability,
            form=initial_form,
            errors={},
            min_date=date.today().isoformat(),
            max_date=(date.today() + timedelta(days=365)).isoformat(),
        )

    @app.route("/registrations/<registration_uid>/cancel", methods=["POST"])
    @login_required
    def cancel_registration(registration_uid: str):
        registration = DonorRegistration.query.filter_by(
            registration_uid=registration_uid
        ).first_or_404()
        if registration.user_id != g.current_user.id:
            abort(403)

        registration.registration_status = "Cancelled"
        db.session.commit()
        flash(
            f"Registration {registration.registration_uid} has been cancelled.",
            "info",
        )
        return redirect(url_for("dashboard"))

    @app.route("/registrations/<registration_uid>/delete", methods=["POST"])
    @login_required
    def delete_registration(registration_uid: str):
        registration = DonorRegistration.query.filter_by(
            registration_uid=registration_uid
        ).first_or_404()
        if registration.user_id != g.current_user.id:
            abort(403)

        cert_path = registration.medical_certificate_path
        db.session.delete(registration)
        db.session.commit()

        if cert_path:
            try:
                os.remove(os.path.join(app.config["UPLOAD_FOLDER"], cert_path))
            except OSError:
                pass

        flash(f"Registration {registration_uid} removed.", "info")
        return redirect(url_for("dashboard"))

    @app.route("/uploads/<registration_uid>")
    @login_required
    def download_certificate(registration_uid: str):
        registration = DonorRegistration.query.filter_by(
            registration_uid=registration_uid
        ).first_or_404()
        if registration.user_id != g.current_user.id:
            abort(403)
        if not registration.medical_certificate_path:
            abort(404)

        return send_from_directory(
            app.config["UPLOAD_FOLDER"],
            registration.medical_certificate_path,
            as_attachment=False,
        )

    # =========================================================================
    # ADMIN PANEL ROUTES (Restricted strictly to configured Admin account)
    # =========================================================================

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        admin_email = (app.config.get("ADMIN_EMAIL") or "").strip().lower()
        if (
            g.current_user
            and session.get("is_admin")
            and g.current_user.is_admin
            and admin_email
            and g.current_user.email == admin_email
        ):
            return redirect(url_for("admin_dashboard"))

        admin_configured = _is_admin_configured(app)
        email_value = ""

        if request.method == "POST":
            if not admin_configured:
                flash(
                    "Admin credentials are not configured in .env yet (ADMIN_EMAIL & ADMIN_PASSWORD).",
                    "danger",
                )
                return render_template(
                    "admin_login.html",
                    email=email_value,
                    admin_configured=admin_configured,
                ), 503

            email_value = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            remember_me = bool(request.form.get("remember_me"))

            admin_user = _sync_admin_user(app)
            if (
                not admin_user
                or email_value != admin_email
                or not admin_user.check_password(password)
            ):
                flash("Invalid administrator email or password.", "danger")
                return (
                    render_template(
                        "admin_login.html",
                        email=email_value,
                        admin_configured=admin_configured,
                    ),
                    401,
                )

            session.clear()
            session["user_id"] = admin_user.id
            session["is_admin"] = True
            session.permanent = remember_me
            flash("Signed in to the Admin Panel.", "success")
            return redirect(url_for("admin_dashboard"))

        return render_template(
            "admin_login.html",
            email=email_value,
            admin_configured=admin_configured,
        )

    @app.route("/admin")
    @admin_required
    def admin_dashboard():
        fernet = _get_fernet(app)
        reg_query = DonorRegistration.query.join(User)
        reg_query, filters = _apply_donor_search_filters(reg_query, request.args)

        registrations = reg_query.order_by(DonorRegistration.created_at.desc()).all()
        registration_rows = [
            {
                "record": reg,
                "account_email": reg.user.email,
                "masked_aadhar": reg.get_aadhar_masked(fernet),
            }
            for reg in registrations
        ]

        # Global KPI stats
        all_regs = DonorRegistration.query.all()
        stats = {
            "total": len(all_regs),
            "confirmed": sum(1 for r in all_regs if r.registration_status == "Confirmed"),
            "pending": sum(
                1 for r in all_regs if r.registration_status == "Pending Medical Review"
            ),
            "cancelled": sum(1 for r in all_regs if r.registration_status == "Cancelled"),
        }

        schedules = DonationSchedule.query.order_by(
            DonationSchedule.drive_date.asc(), DonationSchedule.venue_name.asc()
        ).all()

        # Count active bookings per (date, venue)
        slot_counts_rows = (
            db.session.query(
                DonorRegistration.donation_date,
                DonorRegistration.donation_venue,
                func.count(DonorRegistration.id),
            )
            .filter(DonorRegistration.registration_status != "Cancelled")
            .group_by(DonorRegistration.donation_date, DonorRegistration.donation_venue)
            .all()
        )
        slot_counts = {(d, v): c for d, v, c in slot_counts_rows}

        for_blood_accounts = (
            User.query.filter_by(role="for_blood")
            .order_by(User.is_approved.asc(), User.created_at.desc())
            .all()
        )
        pending_for_blood_count = sum(
            1 for acc in for_blood_accounts if not acc.is_approved
        )

        availability = _get_donation_availability(app)
        active_schedule_id = (
            availability["fixed_schedule"]["id"]
            if availability["fixed_schedule"]
            else None
        )

        return render_template(
            "admin_dashboard.html",
            registration_rows=registration_rows,
            stats=stats,
            schedules=schedules,
            active_schedule_id=active_schedule_id,
            slot_counts=slot_counts,
            blood_groups=BLOOD_GROUPS,
            default_venues=app.config["DONATION_VENUES"],
            statuses=sorted(ALLOWED_REGISTRATION_STATUSES),
            filters=filters,
            for_blood_accounts=for_blood_accounts,
            pending_for_blood_count=pending_for_blood_count,
            min_date=date.today().isoformat(),
            default_month=date.today().strftime("%Y-%m"),
        )

    @app.route("/admin/schedules/create", methods=["POST"])
    @admin_required
    def admin_create_schedule():
        drive_month = (request.form.get("drive_month") or "").strip()
        raw_date = (request.form.get("drive_date") or "").strip()
        venue_choice = (request.form.get("venue_choice") or "").strip()
        custom_venue = (request.form.get("custom_venue") or "").strip()
        venue_name = custom_venue if venue_choice == "__custom__" else venue_choice
        raw_start = (request.form.get("start_time") or "08:00").strip()
        raw_end = (request.form.get("end_time") or "18:00").strip()
        notes = (request.form.get("notes") or "").strip()

        try:
            drive_date = datetime.strptime(raw_date, "%Y-%m-%d").date()
        except ValueError:
            flash("Please provide a valid drive date.", "danger")
            return redirect(url_for("admin_dashboard"))

        if not drive_month:
            drive_month = drive_date.strftime("%Y-%m")
        elif not MONTH_REGEX.fullmatch(drive_month):
            flash("Please provide a valid month (YYYY-MM).", "danger")
            return redirect(url_for("admin_dashboard"))
        elif drive_date.strftime("%Y-%m") != drive_month:
            flash(
                "The selected date must fall inside the selected donation month.",
                "danger",
            )
            return redirect(url_for("admin_dashboard"))

        if len(venue_name) < 3 or len(venue_name) > 255:
            flash("Please select or enter a valid venue name (3-255 characters).", "danger")
            return redirect(url_for("admin_dashboard"))

        try:
            start_t = datetime.strptime(raw_start, "%H:%M").time()
            end_t = datetime.strptime(raw_end, "%H:%M").time()
        except ValueError:
            flash("Please provide valid start and end times.", "danger")
            return redirect(url_for("admin_dashboard"))

        if start_t >= end_t:
            flash("Start time must be earlier than end time.", "danger")
            return redirect(url_for("admin_dashboard"))

        existing = DonationSchedule.query.filter_by(
            drive_date=drive_date, venue_name=venue_name
        ).first()
        if existing:
            flash(
                f"A schedule already exists for {drive_date.strftime('%d %b %Y')} at {venue_name}.",
                "warning",
            )
            return redirect(url_for("admin_dashboard"))

        schedule = DonationSchedule(
            drive_month=drive_month,
            drive_date=drive_date,
            venue_name=venue_name,
            start_time=start_t,
            end_time=end_t,
            is_active=True,
            notes=notes[:255] if notes else None,
        )
        db.session.add(schedule)
        db.session.commit()
        flash(
            f"Donation schedule set for {drive_date.strftime('%d %b %Y')} ({drive_month}) at {venue_name}.",
            "success",
        )
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/schedules/<int:schedule_id>/toggle", methods=["POST"])
    @admin_required
    def admin_toggle_schedule(schedule_id: int):
        schedule = db.session.get(DonationSchedule, schedule_id)
        if not schedule:
            abort(404)
        schedule.is_active = not schedule.is_active
        db.session.commit()
        state_label = "activated" if schedule.is_active else "paused"
        flash(
            f"Schedule for {schedule.drive_date.strftime('%d %b %Y')} at {schedule.venue_name} {state_label}.",
            "info",
        )
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/schedules/<int:schedule_id>/delete", methods=["POST"])
    @admin_required
    def admin_delete_schedule(schedule_id: int):
        schedule = db.session.get(DonationSchedule, schedule_id)
        if not schedule:
            abort(404)
        db.session.delete(schedule)
        db.session.commit()
        flash("Donation schedule deleted.", "info")
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/registrations/<registration_uid>/status", methods=["POST"])
    @admin_required
    def admin_update_status(registration_uid: str):
        registration = DonorRegistration.query.filter_by(
            registration_uid=registration_uid
        ).first_or_404()
        new_status = (request.form.get("registration_status") or "").strip()
        if new_status not in ALLOWED_REGISTRATION_STATUSES:
            flash("Invalid registration status selected.", "danger")
            return redirect(url_for("admin_dashboard"))

        registration.registration_status = new_status
        db.session.commit()
        flash(
            f"Updated {registration.registration_uid} status to '{new_status}'.",
            "success",
        )
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/uploads/<registration_uid>")
    @admin_required
    def admin_download_certificate(registration_uid: str):
        registration = DonorRegistration.query.filter_by(
            registration_uid=registration_uid
        ).first_or_404()
        if not registration.medical_certificate_path:
            abort(404)

        return send_from_directory(
            app.config["UPLOAD_FOLDER"],
            registration.medical_certificate_path,
            as_attachment=False,
        )

    @app.route("/admin/for-blood-accounts/<int:user_id>/approve", methods=["POST"])
    @admin_required
    def admin_approve_for_blood_account(user_id: int):
        account = db.session.get(User, user_id)
        if not account or not account.is_for_blood:
            abort(404)
        account.is_approved = True
        db.session.commit()
        flash(
            f"Approved 'For Blood' panel access for {account.full_name} ({account.email}).",
            "success",
        )
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/for-blood-accounts/<int:user_id>/revoke", methods=["POST"])
    @admin_required
    def admin_revoke_for_blood_account(user_id: int):
        account = db.session.get(User, user_id)
        if not account or not account.is_for_blood:
            abort(404)
        account.is_approved = False
        db.session.commit()
        flash(
            f"Revoked 'For Blood' panel access for {account.full_name} ({account.email}).",
            "info",
        )
        return redirect(url_for("admin_dashboard"))

    @app.route("/admin/for-blood-accounts/<int:user_id>/delete", methods=["POST"])
    @admin_required
    def admin_delete_for_blood_account(user_id: int):
        account = db.session.get(User, user_id)
        if not account or not account.is_for_blood:
            abort(404)
        email = account.email
        db.session.delete(account)
        db.session.commit()
        flash(f"Removed 'For Blood' account ({email}).", "info")
        return redirect(url_for("admin_dashboard"))

    # =========================================================================
    # FOR BLOOD PANEL ROUTES (Admin-approved accounts; Completed donors only)
    # =========================================================================

    @app.route("/for-blood/signup", methods=["GET", "POST"])
    def for_blood_signup():
        if g.current_user:
            if (
                session.get("is_for_blood")
                and g.current_user.is_for_blood
                and g.current_user.is_approved
            ):
                return redirect(url_for("for_blood_dashboard"))
            if session.get("is_admin") and g.current_user.is_admin:
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("dashboard"))

        form_values = {"full_name": "", "email": ""}
        if request.method == "POST":
            full_name = (request.form.get("full_name") or "").strip()
            email = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            confirm_password = request.form.get("confirm_password") or ""

            form_values = {"full_name": full_name, "email": email}
            errors = []

            if len(full_name) < 2 or len(full_name) > 120:
                errors.append("Full name must be between 2 and 120 characters.")
            if not EMAIL_REGEX.fullmatch(email):
                errors.append("Please enter a valid email address.")
            pw_error = _validate_password_strength(password)
            if pw_error:
                errors.append(pw_error)
            if password != confirm_password:
                errors.append("Password and Confirm Password do not match.")

            admin_email = (app.config.get("ADMIN_EMAIL") or "").strip().lower()
            if admin_email and email == admin_email:
                errors.append("This email address is reserved for portal administration.")
            elif User.query.filter_by(email=email).first():
                errors.append("An account with this email address already exists.")

            if errors:
                for err in errors:
                    flash(err, "danger")
                return render_template("for_blood_signup.html", form=form_values), 400

            try:
                user = User(
                    full_name=full_name,
                    email=email,
                    auth_provider="local",
                    role="for_blood",
                    is_approved=False,
                )
                user.set_password(password)
                db.session.add(user)
                db.session.commit()
            except SQLAlchemyError:
                db.session.rollback()
                flash("Unable to submit your account request right now. Please try again.", "danger")
                return render_template("for_blood_signup.html", form=form_values), 500

            flash(
                "For Blood account created and sent for Administrator approval. You can log in once approved.",
                "info",
            )
            return redirect(url_for("for_blood_login"))

        return render_template("for_blood_signup.html", form=form_values)

    @app.route("/for-blood/login", methods=["GET", "POST"])
    def for_blood_login():
        if g.current_user:
            if (
                session.get("is_for_blood")
                and g.current_user.is_for_blood
                and g.current_user.is_approved
            ):
                return redirect(url_for("for_blood_dashboard"))
            if session.get("is_admin") and g.current_user.is_admin:
                return redirect(url_for("admin_dashboard"))
            return redirect(url_for("dashboard"))

        email_value = ""
        if request.method == "POST":
            email_value = (request.form.get("email") or "").strip().lower()
            password = request.form.get("password") or ""
            remember_me = bool(request.form.get("remember_me"))

            if not email_value or not password:
                flash("Please enter both your email address and password.", "danger")
                return render_template("for_blood_login.html", email=email_value), 400

            user = User.query.filter_by(email=email_value, role="for_blood").first()
            if not user or not user.check_password(password):
                flash("Invalid For Blood panel email or password.", "danger")
                return render_template("for_blood_login.html", email=email_value), 401

            if not user.is_approved:
                flash(
                    "Your 'For Blood' account is pending administrator approval. Please wait until the Admin approves your account.",
                    "warning",
                )
                return render_template("for_blood_login.html", email=email_value), 403

            session.clear()
            session["user_id"] = user.id
            session["is_admin"] = False
            session["is_for_blood"] = True
            session.permanent = remember_me
            flash(f"Signed in to the For Blood Panel as {user.full_name}.", "success")
            return redirect(url_for("for_blood_dashboard"))

        return render_template("for_blood_login.html", email=email_value)

    @app.route("/for-blood")
    @for_blood_required
    def for_blood_dashboard():
        fernet = _get_fernet(app)
        reg_query = DonorRegistration.query.join(User).filter(
            DonorRegistration.registration_status == "Completed"
        )
        reg_query, filters = _apply_donor_search_filters(reg_query, request.args)

        registrations = reg_query.order_by(DonorRegistration.created_at.desc()).all()
        registration_rows = [
            {
                "record": reg,
                "account_email": reg.user.email,
                "masked_aadhar": reg.get_aadhar_masked(fernet),
            }
            for reg in registrations
        ]
        completed_total = DonorRegistration.query.filter_by(
            registration_status="Completed"
        ).count()

        return render_template(
            "for_blood_dashboard.html",
            registration_rows=registration_rows,
            completed_total=completed_total,
            blood_groups=BLOOD_GROUPS,
            filters=filters,
        )

    @app.route("/for-blood/uploads/<registration_uid>")
    @for_blood_required
    def for_blood_download_certificate(registration_uid: str):
        registration = DonorRegistration.query.filter_by(
            registration_uid=registration_uid
        ).first_or_404()
        if (
            registration.registration_status != "Completed"
            or not registration.medical_certificate_path
        ):
            abort(404)

        return send_from_directory(
            app.config["UPLOAD_FOLDER"],
            registration.medical_certificate_path,
            as_attachment=False,
        )

    @app.route("/admin/export.csv")
    @admin_required
    def admin_export_csv():
        fernet = _get_fernet(app)
        registrations = (
            DonorRegistration.query.join(User)
            .order_by(DonorRegistration.created_at.desc())
            .all()
        )
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(
            [
                "Registration ID",
                "Donor Name",
                "Account Email",
                "Phone",
                "Age",
                "Weight (kg)",
                "Height (cm)",
                "Blood Group",
                "Aadhar (Masked)",
                "Donation Date",
                "Donation Time",
                "Donation Venue",
                "Medical Issues",
                "Medical Details",
                "Additional Medical Info",
                "Status",
                "Created At",
            ]
        )
        for reg in registrations:
            writer.writerow(
                [
                    reg.registration_uid,
                    reg.full_name,
                    reg.user.email,
                    reg.phone_number,
                    reg.age,
                    float(reg.weight),
                    float(reg.height),
                    reg.blood_group,
                    reg.get_aadhar_masked(fernet),
                    reg.donation_date.isoformat(),
                    reg.donation_time.strftime("%H:%M"),
                    reg.donation_venue,
                    reg.medical_issues,
                    reg.medical_details or "",
                    reg.additional_medical_info or "",
                    reg.registration_status,
                    reg.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                ]
            )

        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={
                "Content-Disposition": "attachment; filename=donor_registrations.csv"
            },
        )


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(400)
    def bad_request(error):
        return (
            render_template(
                "error.html",
                code=400,
                title="Bad Request",
                message="The request could not be processed. Please check your input and try again.",
            ),
            400,
        )

    @app.errorhandler(403)
    def forbidden(error):
        return (
            render_template(
                "error.html",
                code=403,
                title="Access Denied",
                message="You do not have permission to view or modify this resource.",
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found(error):
        return (
            render_template(
                "error.html",
                code=404,
                title="Page Not Found",
                message="The page or registration record you requested could not be found.",
            ),
            404,
        )

    @app.errorhandler(RequestEntityTooLarge)
    @app.errorhandler(413)
    def file_too_large(error):
        flash("Uploaded file exceeds the maximum allowed size of 5 MB.", "danger")
        return (
            render_template(
                "error.html",
                code=413,
                title="File Too Large",
                message="Medical certificate files must be 5 MB or smaller.",
            ),
            413,
        )

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return (
            render_template(
                "error.html",
                code=500,
                title="Unexpected Server Error",
                message="Something went wrong on our end. Please try again shortly.",
            ),
            500,
        )


def _ensure_schema_updates() -> None:
    """Ensure new columns exist on already-created tables (e.g. existing MySQL DB)."""
    insp = inspect(db.engine)
    if insp.has_table("users"):
        user_cols = {col["name"] for col in insp.get_columns("users")}
        if "is_approved" not in user_cols:
            db.session.execute(
                text(
                    "ALTER TABLE users "
                    "ADD COLUMN is_approved BOOLEAN NOT NULL DEFAULT 1"
                )
            )
            db.session.commit()
    if insp.has_table("donor_registrations"):
        cols = {col["name"] for col in insp.get_columns("donor_registrations")}
        if "blood_group" not in cols:
            db.session.execute(
                text(
                    "ALTER TABLE donor_registrations "
                    "ADD COLUMN blood_group VARCHAR(10) NOT NULL DEFAULT 'Unknown'"
                )
            )
            db.session.commit()


app = create_app()

if __name__ == "__main__":
    with app.app_context():
        try:
            db.create_all()
            _ensure_schema_updates()
            _sync_admin_user(app)
        except SQLAlchemyError as exc:
            print(f"[Startup Warning] Could not verify database tables automatically: {exc}")
    app.run(debug=True, host="127.0.0.1", port=5000)
