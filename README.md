# Communication_LTD — Cyber Security final project (HIT 65337)

Web information system for a fictional ISP, **Communication_LTD**, built to
cover the course project requirements:

- **Part A** — secure development principles (register, login, change password,
  customer screen, forgot password, password policy via config, HMAC+Salt
  storage, SHA-1 reset token).
- **Part B** — XSS + SQL-injection attacks and their defenses, delivered as
  **two versions**:
  - `vulnerable/` — contains the Stored-XSS and SQL-injection holes.
  - `secure/`     — the same app with the holes fixed.

Stack: **Python 3 + Flask + PostgreSQL** (DB choice allowed by the spec — it
lists SQL Express / MySQL only as examples; Postgres lets the secure build show
*both* parameterized queries and stored routines).

---

## 1. Requirements

- Python 3.10+
- PostgreSQL 12+ running locally
- `pip install -r requirements.txt`

## 2. Database setup

Copy `config/db_config.example.json` to `config/db_config.json`, set your
Postgres user/password in it (this file is gitignored — it is not committed),
create the DB, then load the schema (tables + the two stored routines):

```powershell
createdb communication_ltd
psql -U postgres -d communication_ltd -f schema.sql
```

## 3. Run

Each version runs on its own port. Run from **inside** the version folder.

Vulnerable build:
```powershell
cd vulnerable
python app.py      # http://127.0.0.1:5001
```

Secure build:
```powershell
cd secure
python app.py      # http://127.0.0.1:5002
```

Register a user, log in, then use the **System** screen to add customers.

> The "forgot password" flow simulates email: the reset code is written to
> `<version>/outbox/*.txt` and also shown on screen (dev convenience). Swap
> `send_email()` for `smtplib` to send real mail.

---

## 4. Part A — where each requirement lives

| Requirement | Location |
|---|---|
| Register new user | `/register` — `app.py: register()` |
| Complex password via **config file** | `config/password_policy.json` + `security.validate_password` |
| Password stored with **HMAC + Salt** | `security.hash_password` (HMAC-SHA256, per-user salt) |
| Change password | `/change-password` |
| Password **history** (last 3) | `password_history` table + `security.is_in_history` |
| **Dictionary** block | `config/common_passwords.txt` |
| Login + **attempt limit (3)** | `/login` — `failed_attempts` / `is_locked` |
| System screen: add + show customer | `/system`, `/add-customer` |
| Forgot password, random value via **SHA-1** | `security.generate_reset_token` |

Password policy knobs (admin-editable) are all in
`config/password_policy.json`: length, complexity classes, history count,
dictionary file, max login attempts.

## 5. Part B — attacks & defenses

Full walkthrough with copy-paste payloads and the exact code diffs:
see **[docs/PartB_Attacks_and_Defenses.md](docs/PartB_Attacks_and_Defenses.md)**.

Summary of the two versions:

| Screen (Part A §) | Hole in `vulnerable/` | Fix in `secure/` |
|---|---|---|
| Customer screen (§4) | **Stored XSS** — name rendered with `\|safe` | Output encoding (Jinja auto-escape) |
| Register (§1) | SQLi — string-concatenated INSERT | Parameterized query |
| Login (§3) | SQLi — string-concatenated SELECT | Stored procedure `sp_get_user_by_username` |
| Add customer (§4) | SQLi — string-concatenated INSERT | Stored procedure `sp_add_customer` |

## 6. Project layout

```
Communication_LTD_Project/
├── config/              # password policy, dictionary, DB connection
├── schema.sql           # tables + stored procedures
├── requirements.txt
├── vulnerable/          # Part B: vulnerable version
│   ├── app.py  db.py  security.py  templates/
├── secure/              # Part B: fixed version
│   ├── app.py  db.py  security.py  templates/
└── docs/
    ├── PartB_Attacks_and_Defenses.md
    └── Project_Report.md
```
