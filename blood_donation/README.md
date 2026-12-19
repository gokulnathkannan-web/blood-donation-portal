# Blood Donation Registration Management System

A full-stack, responsive **Blood Donation Portal** built with **Python Flask**, **Flask-SQLAlchemy**, **Bootstrap 5**, and **MySQL**.

## Features

- **Secure Authentication**: Email/password registration and login with **Werkzeug** password hashing, **Remember Me** sessions, **Forgot/Reset Password**, **CSRF protection**, and optional **Google OAuth 2.0** sign-in (never asks for or stores actual Gmail passwords).
- **Donor Profile Dashboard**: Displays donor profile details, blood donation awareness & eligibility guidelines, custom illustrations, quick registration CTA, and full history of registrations.
- **Blood Donation Registration Form**:
  - Appointment Date, Time (`08:00`–`18:00`), and Venue selection.
  - Personal Information with strict validation (10-digit Phone, Age 18–65, Weight 45–250 kg, Height 100–250 cm, 12-digit Aadhar).
  - Medical Information with conditional medical issue details, optional additional notes, and **PDF/JPG/PNG** certificate upload (magic-byte & 5 MB size validation).
  - Medical eligibility disclaimer and **duplicate submission prevention** (one-time form token + same-day active booking check).
- **Data Security**: Aadhar numbers are encrypted at rest with **Fernet (AES)** and displayed masked (`XXXX-XXXX-1234`). Uploaded medical certificates are stored outside `static/` and served only to the authenticated owner.
- **CRUD Operations**: View receipt/Thank You page, reschedule/edit registration details, cancel, or delete registrations.

## Project Structure

```text
blood_donation/
├── app.py
├── config.py
├── models.py
├── requirements.txt
├── .env.example
├── database/
│   └── blood_donation.sql
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── signup.html
│   ├── forgot_password.html
│   ├── reset_password.html
│   ├── dashboard.html
│   ├── donation_form.html
│   ├── edit_registration.html
│   ├── thank_you.html
│   └── error.html
├── static/
│   ├── css/style.css
│   ├── js/validation.js
│   └── images/
├── uploads/
└── tests/
    └── test_app.py
```

## Installation & MySQL Setup

### 1. Create the MySQL Database

Ensure **MySQL Server 8.0** is running, then execute `database/blood_donation.sql`:

```powershell
& "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe" -u root -p < database/blood_donation.sql
```

*(Or open `database/blood_donation.sql` in MySQL Workbench and run the script.)*

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and update your MySQL credentials and keys:

```powershell
Copy-Item .env.example .env
```

Generate a Fernet encryption key for Aadhar numbers:

```powershell
.\.venv\Scripts\python.exe -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Set `SECRET_KEY`, `AADHAR_ENCRYPTION_KEY`, `MYSQL_USER`, and `MYSQL_PASSWORD` in `.env`.

*(Optional)* To enable **Continue with Google**, create OAuth 2.0 Web credentials in Google Cloud Console with redirect URI `http://127.0.0.1:5000/auth/google/callback` and set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` in `.env`.

### 3. Install Python Dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Running in VS Code

1. Open the `blood_donation` folder in **VS Code** (`File -> Open Folder...`).
2. Press `Ctrl+Shift+P` -> **Python: Select Interpreter** -> choose `.\.venv\Scripts\python.exe`.
3. Open a VS Code terminal (`Ctrl+`` `) and run:

   ```powershell
   .\.venv\Scripts\python.exe app.py
   ```

4. Open **http://127.0.0.1:5000** in your browser.

## Running Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
