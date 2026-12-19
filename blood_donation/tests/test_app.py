import io
import os
import re
import sys
from datetime import date, timedelta

import pytest
from cryptography.fernet import Fernet

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from app import create_app  # noqa: E402
from config import Config  # noqa: E402
from models import DonationSchedule, DonorRegistration, User, db  # noqa: E402


class TestConfig(Config):
    TESTING = True
    WTF_CSRF_ENABLED = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    AADHAR_ENCRYPTION_KEY = Fernet.generate_key().decode("utf-8")
    SECRET_KEY = "test-secret-key"
    ADMIN_EMAIL = "portaladmin@gmail.com"
    ADMIN_PASSWORD = "AdminPortalPassword9"
    ADMIN_PASSWORD_HASH = ""


@pytest.fixture()
def app(tmp_path):
    class TempTestConfig(TestConfig):
        UPLOAD_FOLDER = str(tmp_path / "uploads")

    application = create_app(TempTestConfig)
    with application.app_context():
        db.create_all()
    yield application
    with application.app_context():
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def _extract_csrf(html_bytes: bytes) -> str:
    match = re.search(
        rb'name="csrf_token"[^>]*value="([^"]+)"', html_bytes
    )
    assert match is not None, "CSRF token not found in HTML"
    return match.group(1).decode("utf-8")


def _extract_submission_token(html_bytes: bytes) -> str:
    match = re.search(
        rb'name="submission_token"[^>]*value="([^"]+)"', html_bytes
    )
    assert match is not None, "Submission token not found in HTML"
    return match.group(1).decode("utf-8")


def _signup_and_login(client, email="donor@gmail.com", password="Password123"):
    page = client.get("/signup")
    csrf = _extract_csrf(page.data)
    res = client.post(
        "/signup",
        data={
            "csrf_token": csrf,
            "full_name": "Aarav Sharma",
            "email": email,
            "password": password,
            "confirm_password": password,
        },
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert b"Account created successfully" in res.data

    login_page = client.get("/login")
    login_csrf = _extract_csrf(login_page.data)
    res = client.post(
        "/login",
        data={
            "csrf_token": login_csrf,
            "email": email,
            "password": password,
            "remember_me": "1",
        },
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert b"Welcome, Aarav Sharma!" in res.data
    return res


def test_signup_hashes_password_and_prevents_duplicates(app, client):
    _signup_and_login(client)
    with app.app_context():
        user = User.query.filter_by(email="donor@gmail.com").first()
        assert user is not None
        assert user.password_hash != "Password123"
        assert user.check_password("Password123")

    page = client.get("/logout", follow_redirects=True)
    assert page.status_code == 200

    signup_page = client.get("/signup")
    csrf = _extract_csrf(signup_page.data)
    dup = client.post(
        "/signup",
        data={
            "csrf_token": csrf,
            "full_name": "Duplicate User",
            "email": "donor@gmail.com",
            "password": "Password123",
            "confirm_password": "Password123",
        },
    )
    assert dup.status_code == 400
    assert b"already exists" in dup.data


def test_protected_routes_require_login(client):
    res = client.get("/dashboard", follow_redirects=False)
    assert res.status_code == 302
    assert "/login" in res.headers["Location"]


def test_donation_registration_validation_and_encryption(app, client):
    _signup_and_login(client)

    form_page = client.get("/register-donation")
    assert form_page.status_code == 200
    csrf = _extract_csrf(form_page.data)
    sub_token = _extract_submission_token(form_page.data)
    tomorrow = (date.today() + timedelta(days=1)).isoformat()

    # Invalid phone & aadhar & missing disclaimer
    bad_res = client.post(
        "/register-donation",
        data={
            "csrf_token": csrf,
            "submission_token": sub_token,
            "donation_date": tomorrow,
            "donation_time": "10:30",
            "donation_venue": Config.DONATION_VENUES[0],
            "full_name": "Aarav Sharma",
            "phone_number": "12345",
            "age": "16",
            "weight": "40",
            "height": "170",
            "blood_group": "",
            "aadhar_number": "1234",
            "medical_issues": "No",
        },
    )
    assert bad_res.status_code == 400
    assert b"exactly 10 numeric digits" in bad_res.data
    assert b"exactly 12 numeric digits" in bad_res.data
    assert b"valid blood group" in bad_res.data

    # Extract refreshed tokens and submit valid registration with PDF certificate
    csrf2 = _extract_csrf(bad_res.data)
    sub_token2 = _extract_submission_token(bad_res.data)
    fake_pdf = (io.BytesIO(b"%PDF-1.4\n%Valid test PDF content"), "medical_clear.pdf")

    good_res = client.post(
        "/register-donation",
        data={
            "csrf_token": csrf2,
            "submission_token": sub_token2,
            "donation_date": tomorrow,
            "donation_time": "10:30",
            "donation_venue": Config.DONATION_VENUES[0],
            "full_name": "Aarav Sharma",
            "phone_number": "9876543210",
            "age": "26",
            "weight": "68.5",
            "height": "175",
            "blood_group": "O+",
            "aadhar_number": "123456789012",
            "medical_issues": "No",
            "additional_medical_info": "No allergies",
            "medical_disclaimer": "1",
            "medical_certificate": fake_pdf,
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert good_res.status_code == 200
    assert b"Thank You for Registering!" in good_res.data
    assert b"Your willingness to donate blood can help save lives." in good_res.data
    assert b"Registration Successful" in good_res.data
    assert b"O+" in good_res.data
    assert b"XXXX-XXXX-9012" in good_res.data
    assert b"123456789012" not in good_res.data

    with app.app_context():
        reg = DonorRegistration.query.first()
        assert reg is not None
        assert reg.blood_group == "O+"
        assert reg.aadhar_number != "123456789012"
        fernet = app.extensions["aadhar_fernet"]
        assert reg.get_aadhar_decrypted(fernet) == "123456789012"
        assert reg.medical_certificate_path is not None

        # Verify uploaded certificate download works for owner
        dl = client.get(f"/uploads/{reg.registration_uid}")
        assert dl.status_code == 200
        assert dl.data.startswith(b"%PDF-1.4")

    # Duplicate submission with stale token should be rejected
    dup_token_res = client.post(
        "/register-donation",
        data={
            "csrf_token": csrf2,
            "submission_token": sub_token2,
            "donation_date": tomorrow,
            "donation_time": "11:00",
            "donation_venue": Config.DONATION_VENUES[0],
            "full_name": "Aarav Sharma",
            "phone_number": "9876543210",
            "age": "26",
            "weight": "68.5",
            "height": "175",
            "blood_group": "O+",
            "aadhar_number": "123456789012",
            "medical_issues": "No",
            "medical_disclaimer": "1",
        },
    )
    assert dup_token_res.status_code == 409


def test_file_upload_rejects_spoofed_extension(client):
    _signup_and_login(client)
    form_page = client.get("/register-donation")
    csrf = _extract_csrf(form_page.data)
    sub_token = _extract_submission_token(form_page.data)
    tomorrow = (date.today() + timedelta(days=2)).isoformat()

    spoofed = (io.BytesIO(b"MZ_NOT_A_REAL_PDF"), "malicious.pdf")
    res = client.post(
        "/register-donation",
        data={
            "csrf_token": csrf,
            "submission_token": sub_token,
            "donation_date": tomorrow,
            "donation_time": "09:30",
            "donation_venue": Config.DONATION_VENUES[1],
            "full_name": "Aarav Sharma",
            "phone_number": "9876543210",
            "age": "24",
            "weight": "62",
            "height": "170",
            "blood_group": "A+",
            "aadhar_number": "987654321098",
            "medical_issues": "No",
            "medical_disclaimer": "1",
            "medical_certificate": spoofed,
        },
        content_type="multipart/form-data",
    )
    assert res.status_code == 400
    assert b"content does not match its extension" in res.data


def test_crud_edit_cancel_delete_and_isolation(app, client):
    _signup_and_login(client, email="user1@gmail.com")
    form_page = client.get("/register-donation")
    csrf = _extract_csrf(form_page.data)
    sub_token = _extract_submission_token(form_page.data)
    day1 = (date.today() + timedelta(days=3)).isoformat()
    day2 = (date.today() + timedelta(days=4)).isoformat()

    client.post(
        "/register-donation",
        data={
            "csrf_token": csrf,
            "submission_token": sub_token,
            "donation_date": day1,
            "donation_time": "10:00",
            "donation_venue": Config.DONATION_VENUES[0],
            "full_name": "Aarav Sharma",
            "phone_number": "9876543210",
            "age": "28",
            "weight": "70",
            "height": "176",
            "blood_group": "B+",
            "aadhar_number": "111122223333",
            "medical_issues": "No",
            "medical_disclaimer": "1",
        },
        follow_redirects=True,
    )

    with app.app_context():
        uid = DonorRegistration.query.first().registration_uid

    # Edit registration
    edit_page = client.get(f"/registrations/{uid}/edit")
    assert edit_page.status_code == 200
    edit_csrf = _extract_csrf(edit_page.data)
    edit_res = client.post(
        f"/registrations/{uid}/edit",
        data={
            "csrf_token": edit_csrf,
            "donation_date": day2,
            "donation_time": "14:00",
            "donation_venue": Config.DONATION_VENUES[2],
            "full_name": "Aarav Sharma",
            "phone_number": "9876543210",
            "age": "28",
            "weight": "71",
            "height": "176",
            "blood_group": "AB+",
            "medical_issues": "Yes",
            "medical_details": "Mild seasonal allergy",
            "additional_medical_info": "Updated note",
        },
        follow_redirects=True,
    )
    assert edit_res.status_code == 200
    assert b"updated successfully" in edit_res.data
    assert b"Pending Review" in edit_res.data

    # User 2 cannot access User 1's thank-you receipt
    client.get("/logout", follow_redirects=True)
    _signup_and_login(client, email="user2@gmail.com")
    forbidden = client.get(f"/thank-you/{uid}")
    assert forbidden.status_code == 403


def test_cancel_delete_and_same_day_duplicate_check(app, client):
    _signup_and_login(client, email="canceltest@gmail.com")
    form_page = client.get("/register-donation")
    csrf = _extract_csrf(form_page.data)
    sub_token = _extract_submission_token(form_page.data)
    target_day = (date.today() + timedelta(days=5)).isoformat()

    client.post(
        "/register-donation",
        data={
            "csrf_token": csrf,
            "submission_token": sub_token,
            "donation_date": target_day,
            "donation_time": "11:00",
            "donation_venue": Config.DONATION_VENUES[0],
            "full_name": "Aarav Sharma",
            "phone_number": "9876543210",
            "age": "25",
            "weight": "65",
            "height": "172",
            "blood_group": "O-",
            "aadhar_number": "555566667777",
            "medical_issues": "No",
            "medical_disclaimer": "1",
        },
        follow_redirects=True,
    )

    with app.app_context():
        reg = DonorRegistration.query.first()
        uid = reg.registration_uid

    # Same-day active booking should be rejected
    form_page2 = client.get("/register-donation")
    csrf2 = _extract_csrf(form_page2.data)
    sub_token2 = _extract_submission_token(form_page2.data)
    dup_day_res = client.post(
        "/register-donation",
        data={
            "csrf_token": csrf2,
            "submission_token": sub_token2,
            "donation_date": target_day,
            "donation_time": "15:00",
            "donation_venue": Config.DONATION_VENUES[1],
            "full_name": "Aarav Sharma",
            "phone_number": "9876543210",
            "age": "25",
            "weight": "65",
            "height": "172",
            "blood_group": "O-",
            "aadhar_number": "555566667777",
            "medical_issues": "No",
            "medical_disclaimer": "1",
        },
    )
    assert dup_day_res.status_code == 400
    assert b"already have an active blood donation registration" in dup_day_res.data

    # Cancel registration
    dash = client.get("/dashboard")
    dash_csrf = _extract_csrf(dash.data)
    cancel_res = client.post(
        f"/registrations/{uid}/cancel",
        data={"csrf_token": dash_csrf},
        follow_redirects=True,
    )
    assert cancel_res.status_code == 200
    assert b"Cancelled" in cancel_res.data

    # Delete registration
    dash2 = client.get("/dashboard")
    dash2_csrf = _extract_csrf(dash2.data)
    del_res = client.post(
        f"/registrations/{uid}/delete",
        data={"csrf_token": dash2_csrf},
        follow_redirects=True,
    )
    assert del_res.status_code == 200
    with app.app_context():
        assert DonorRegistration.query.filter_by(registration_uid=uid).first() is None


def test_error_page_and_google_oauth_unconfigured(client):
    not_found = client.get("/nonexistent-route")
    assert not_found.status_code == 404
    assert b"Page Not Found" in not_found.data

    oauth_res = client.get("/auth/google", follow_redirects=True)
    assert oauth_res.status_code == 200
    assert b"Google OAuth is not configured" in oauth_res.data


def _admin_login(client, email="portaladmin@gmail.com", password="AdminPortalPassword9"):
    page = client.get("/admin/login")
    assert page.status_code == 200
    csrf = _extract_csrf(page.data)
    return client.post(
        "/admin/login",
        data={
            "csrf_token": csrf,
            "email": email,
            "password": password,
        },
        follow_redirects=True,
    )


def test_admin_access_control_and_reserved_email(client):
    # Unauthenticated user redirected to /admin/login
    anon = client.get("/admin", follow_redirects=False)
    assert anon.status_code == 302
    assert "/admin/login" in anon.headers["Location"]

    # Regular donor gets 403 Forbidden on /admin
    _signup_and_login(client, email="normaldonor@gmail.com")
    donor_try = client.get("/admin")
    assert donor_try.status_code == 403
    client.get("/logout", follow_redirects=True)

    # Signup rejects reserved admin email
    signup_page = client.get("/signup")
    s_csrf = _extract_csrf(signup_page.data)
    res_reserved = client.post(
        "/signup",
        data={
            "csrf_token": s_csrf,
            "full_name": "Fake Admin",
            "email": "portaladmin@gmail.com",
            "password": "Password123",
            "confirm_password": "Password123",
        },
    )
    assert res_reserved.status_code == 400
    assert b"reserved for portal administration" in res_reserved.data

    # Wrong password on /admin/login is rejected
    bad_admin = _admin_login(client, password="WrongPassword1")
    assert bad_admin.status_code == 401
    assert b"Invalid administrator email or password" in bad_admin.data

    # Valid admin login succeeds
    good_admin = _admin_login(client)
    assert good_admin.status_code == 200
    assert b"Administrator Control Center" in good_admin.data


def test_admin_schedule_management_and_monitoring(app, client):
    _admin_login(client)
    dash = client.get("/admin")
    csrf = _extract_csrf(dash.data)

    drive_day = date.today() + timedelta(days=7)
    drive_month = drive_day.strftime("%Y-%m")
    custom_venue = "Central Community Blood Camp - Hall B"

    # Set month, date, and custom venue
    sched_res = client.post(
        "/admin/schedules/create",
        data={
            "csrf_token": csrf,
            "drive_month": drive_month,
            "drive_date": drive_day.isoformat(),
            "venue_choice": "__custom__",
            "custom_venue": custom_venue,
            "start_time": "09:00",
            "end_time": "16:00",
            "notes": "Morning & Afternoon Camp",
        },
        follow_redirects=True,
    )
    assert sched_res.status_code == 200
    assert custom_venue.encode("utf-8") in sched_res.data

    # Log out as admin, register as donor, verify donor sees fixed admin schedule and cannot change it
    client.get("/logout", follow_redirects=True)
    _signup_and_login(client, email="scheduleddonor@gmail.com")

    dash_donor = client.get("/dashboard")
    assert dash_donor.status_code == 200
    assert custom_venue.encode("utf-8") in dash_donor.data
    assert b"Fixed Drive Schedule" in dash_donor.data

    form_page = client.get("/register-donation")
    assert custom_venue.encode("utf-8") in form_page.data
    assert b"Constant Drive Schedule (Set by Administrator)" in form_page.data
    assert b"disabled" in form_page.data
    assert b'name="blood_group"' in form_page.data
    f_csrf = _extract_csrf(form_page.data)
    sub_token = _extract_submission_token(form_page.data)

    # Attempting to tamper with date, time, or venue is rejected while admin schedule is active
    wrong_day = (date.today() + timedelta(days=8)).isoformat()
    bad_date = client.post(
        "/register-donation",
        data={
            "csrf_token": f_csrf,
            "submission_token": sub_token,
            "donation_date": wrong_day,
            "donation_time": "10:00",
            "donation_venue": Config.DONATION_VENUES[0],
            "full_name": "Aarav Sharma",
            "phone_number": "9876543210",
            "age": "24",
            "weight": "65",
            "height": "172",
            "blood_group": "A-",
            "aadhar_number": "123412341234",
            "medical_issues": "No",
            "medical_disclaimer": "1",
        },
    )
    assert bad_date.status_code == 400
    assert b"Donation date is fixed by the Administrator and cannot be changed." in bad_date.data
    assert b"Donation time is fixed by the Administrator and cannot be changed." in bad_date.data
    assert b"Donation venue is fixed by the Administrator and cannot be changed." in bad_date.data

    # Valid submission using the constant admin-configured date, time, and venue succeeds
    f_csrf2 = _extract_csrf(bad_date.data)
    sub_token2 = _extract_submission_token(bad_date.data)
    good_reg = client.post(
        "/register-donation",
        data={
            "csrf_token": f_csrf2,
            "submission_token": sub_token2,
            "donation_date": drive_day.isoformat(),
            "donation_time": "09:00",
            "donation_venue": custom_venue,
            "full_name": "Aarav Sharma",
            "phone_number": "9876543210",
            "age": "24",
            "weight": "65",
            "height": "172",
            "blood_group": "A-",
            "aadhar_number": "123412341234",
            "medical_issues": "No",
            "medical_disclaimer": "1",
        },
        follow_redirects=True,
    )
    assert good_reg.status_code == 200
    assert b"Thank You for Registering!" in good_reg.data
    assert b"A-" in good_reg.data

    with app.app_context():
        uid = DonorRegistration.query.first().registration_uid

    # Edit page also locks date, time, venue and allows updating blood group
    edit_page = client.get(f"/registrations/{uid}/edit")
    assert edit_page.status_code == 200
    assert b"Constant Drive Schedule (Set by Administrator)" in edit_page.data
    e_csrf = _extract_csrf(edit_page.data)
    edit_res = client.post(
        f"/registrations/{uid}/edit",
        data={
            "csrf_token": e_csrf,
            "donation_date": drive_day.isoformat(),
            "donation_time": "09:00",
            "donation_venue": custom_venue,
            "full_name": "Aarav Sharma",
            "phone_number": "9876543210",
            "age": "24",
            "weight": "66",
            "height": "172",
            "blood_group": "AB-",
            "medical_issues": "No",
        },
        follow_redirects=True,
    )
    assert edit_res.status_code == 200
    assert b"AB-" in edit_res.data

    # Log back in as Admin to search by blood group, name, and age, update status, and export CSV
    client.get("/logout", follow_redirects=True)
    _admin_login(client)
    mon = client.get("/admin?blood_group=AB-&name=Aarav&age=24")
    assert mon.status_code == 200
    assert uid.encode("utf-8") in mon.data
    assert b"AB-" in mon.data
    assert b"XXXX-XXXX-1234" in mon.data
    assert b"123412341234" not in mon.data

    # Non-matching age/blood_group returns empty results
    mon_empty = client.get("/admin?blood_group=O%2B&age=40")
    assert mon_empty.status_code == 200
    assert uid.encode("utf-8") not in mon_empty.data

    m_csrf = _extract_csrf(mon.data)
    st_res = client.post(
        f"/admin/registrations/{uid}/status",
        data={"csrf_token": m_csrf, "registration_status": "Completed"},
        follow_redirects=True,
    )
    assert st_res.status_code == 200
    assert b"Completed" in st_res.data

    csv_res = client.get("/admin/export.csv")
    assert csv_res.status_code == 200
    assert b"Registration ID" in csv_res.data
    assert b"Blood Group" in csv_res.data
    assert b"AB-" in csv_res.data
    assert b"XXXX-XXXX-1234" in csv_res.data
    assert b"123412341234" not in csv_res.data


def test_forgot_and_reset_password_flow(client):
    _signup_and_login(client, email="resetme@gmail.com", password="OldPassword1")
    client.get("/logout", follow_redirects=True)

    fp_page = client.get("/forgot-password")
    csrf = _extract_csrf(fp_page.data)
    fp_res = client.post(
        "/forgot-password",
        data={"csrf_token": csrf, "email": "resetme@gmail.com"},
    )
    assert fp_res.status_code == 200
    match = re.search(rb'href="(http://[^"]+/reset-password/[^"]+)"', fp_res.data)
    assert match is not None
    reset_path = match.group(1).decode("utf-8").replace("http://localhost", "")

    rp_page = client.get(reset_path)
    assert rp_page.status_code == 200
    rp_csrf = _extract_csrf(rp_page.data)
    rp_res = client.post(
        reset_path,
        data={
            "csrf_token": rp_csrf,
            "password": "NewPassword9",
            "confirm_password": "NewPassword9",
        },
        follow_redirects=True,
    )
    assert rp_res.status_code == 200
    assert b"Your password has been updated" in rp_res.data

    login_page = client.get("/login")
    login_csrf = _extract_csrf(login_page.data)
    login_res = client.post(
        "/login",
        data={
            "csrf_token": login_csrf,
            "email": "resetme@gmail.com",
            "password": "NewPassword9",
        },
        follow_redirects=True,
    )
    assert login_res.status_code == 200
    assert b"Welcome, Aarav Sharma!" in login_res.data


def test_for_blood_panel_approval_and_completed_only(app, client):
    # Unauthenticated access redirects to /for-blood/login
    anon = client.get("/for-blood", follow_redirects=False)
    assert anon.status_code == 302
    assert "/for-blood/login" in anon.headers["Location"]

    # Create two donor registrations: one Completed (with certificate) and one Confirmed
    _signup_and_login(client, email="donor_fb@gmail.com")
    form1 = client.get("/register-donation")
    day1 = (date.today() + timedelta(days=1)).isoformat()
    fake_pdf = (io.BytesIO(b"%PDF-1.4\n%Completed cert"), "clear.pdf")
    client.post(
        "/register-donation",
        data={
            "csrf_token": _extract_csrf(form1.data),
            "submission_token": _extract_submission_token(form1.data),
            "donation_date": day1,
            "donation_time": "10:00",
            "donation_venue": Config.DONATION_VENUES[0],
            "full_name": "Completed Donor",
            "phone_number": "9876543210",
            "age": "29",
            "weight": "70",
            "height": "175",
            "blood_group": "O+",
            "aadhar_number": "123456789012",
            "medical_issues": "No",
            "medical_disclaimer": "1",
            "medical_certificate": fake_pdf,
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )

    form2 = client.get("/register-donation")
    day2 = (date.today() + timedelta(days=2)).isoformat()
    client.post(
        "/register-donation",
        data={
            "csrf_token": _extract_csrf(form2.data),
            "submission_token": _extract_submission_token(form2.data),
            "donation_date": day2,
            "donation_time": "11:00",
            "donation_venue": Config.DONATION_VENUES[0],
            "full_name": "Confirmed Only Donor",
            "phone_number": "9876543211",
            "age": "32",
            "weight": "68",
            "height": "172",
            "blood_group": "B-",
            "aadhar_number": "987654321098",
            "medical_issues": "No",
            "medical_disclaimer": "1",
        },
        follow_redirects=True,
    )

    # Regular donor cannot access /for-blood
    assert client.get("/for-blood").status_code == 403
    client.get("/logout", follow_redirects=True)

    # Mark first registration as Completed via Admin
    _admin_login(client)
    with app.app_context():
        completed_reg = DonorRegistration.query.filter_by(full_name="Completed Donor").first()
        confirmed_reg = DonorRegistration.query.filter_by(full_name="Confirmed Only Donor").first()
        completed_uid = completed_reg.registration_uid
        confirmed_uid = confirmed_reg.registration_uid

    admin_page = client.get("/admin")
    client.post(
        f"/admin/registrations/{completed_uid}/status",
        data={"csrf_token": _extract_csrf(admin_page.data), "registration_status": "Completed"},
        follow_redirects=True,
    )
    client.get("/logout", follow_redirects=True)

    # Request a For Blood account
    fb_signup = client.get("/for-blood/signup")
    assert fb_signup.status_code == 200
    req_res = client.post(
        "/for-blood/signup",
        data={
            "csrf_token": _extract_csrf(fb_signup.data),
            "full_name": "City Blood Bank",
            "email": "bloodbank@gmail.com",
            "password": "Password123",
            "confirm_password": "Password123",
        },
        follow_redirects=True,
    )
    assert req_res.status_code == 200
    assert b"Administrator approval" in req_res.data

    # Login before approval must fail with 403
    fb_login = client.get("/for-blood/login")
    unapproved = client.post(
        "/for-blood/login",
        data={
            "csrf_token": _extract_csrf(fb_login.data),
            "email": "bloodbank@gmail.com",
            "password": "Password123",
        },
    )
    assert unapproved.status_code == 403
    assert b"pending administrator approval" in unapproved.data

    # Admin approves the For Blood account
    _admin_login(client)
    with app.app_context():
        fb_user = User.query.filter_by(email="bloodbank@gmail.com").first()
        assert fb_user is not None
        assert fb_user.role == "for_blood"
        assert fb_user.is_approved is False
        fb_user_id = fb_user.id

    admin_dash = client.get("/admin")
    assert b"bloodbank@gmail.com" in admin_dash.data
    approve_res = client.post(
        f"/admin/for-blood-accounts/{fb_user_id}/approve",
        data={"csrf_token": _extract_csrf(admin_dash.data)},
        follow_redirects=True,
    )
    assert approve_res.status_code == 200
    assert b"Approved" in approve_res.data
    client.get("/logout", follow_redirects=True)

    # Once approved, logins are free
    fb_login2 = client.get("/for-blood/login")
    logged_in = client.post(
        "/for-blood/login",
        data={
            "csrf_token": _extract_csrf(fb_login2.data),
            "email": "bloodbank@gmail.com",
            "password": "Password123",
        },
        follow_redirects=True,
    )
    assert logged_in.status_code == 200
    assert b"Completed Donor Profiles Directory" in logged_in.data
    assert completed_uid.encode("utf-8") in logged_in.data
    assert b"Completed Donor" in logged_in.data
    assert confirmed_uid.encode("utf-8") not in logged_in.data
    assert b"Confirmed Only Donor" not in logged_in.data
    assert b"Status Control" not in logged_in.data

    # Search by blood_group, name, age works in For Blood panel
    search_hit = client.get("/for-blood?blood_group=O%2B&name=Completed&age=29")
    assert search_hit.status_code == 200
    assert completed_uid.encode("utf-8") in search_hit.data

    search_miss = client.get("/for-blood?blood_group=AB%2B")
    assert search_miss.status_code == 200
    assert completed_uid.encode("utf-8") not in search_miss.data

    # Certificate access works for Completed record, blocked for non-Completed
    assert client.get(f"/for-blood/uploads/{completed_uid}").status_code == 200
    assert client.get(f"/for-blood/uploads/{confirmed_uid}").status_code == 404

    # Logout & re-login works freely without needing re-approval
    client.get("/logout", follow_redirects=True)
    fb_login3 = client.get("/for-blood/login")
    relogin = client.post(
        "/for-blood/login",
        data={
            "csrf_token": _extract_csrf(fb_login3.data),
            "email": "bloodbank@gmail.com",
            "password": "Password123",
        },
        follow_redirects=True,
    )
    assert relogin.status_code == 200
    assert b"Completed Donor Profiles Directory" in relogin.data
