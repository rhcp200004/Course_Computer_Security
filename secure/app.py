"""
Communication_LTD  -  SECURE version.

Same features as the vulnerable build, with the Part B defenses applied:
  * SQL injection  -> parameterized queries + stored procedures (db.py)
  * Stored XSS     -> output encoding (Jinja2 auto-escaping, no |safe)

    pip install -r ../requirements.txt
    (start PostgreSQL, load ../schema.sql)
    python app.py        ->  http://127.0.0.1:5002
"""
import os
import datetime
from flask import (Flask, request, render_template, redirect, url_for,
                   session, flash)

import db
import security as sec

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
POLICY_PATH = os.path.join(ROOT, "config", "password_policy.json")
OUTBOX = os.path.join(HERE, "outbox")
os.makedirs(OUTBOX, exist_ok=True)

app = Flask(__name__)
app.secret_key = "dev-secret-secure"   # demo only; use a random secret in prod


def policy():
    p = sec.load_policy(POLICY_PATH)
    dict_path = os.path.join(ROOT, p["dictionary_blocklist_file"])
    return p, sec.load_dictionary(dict_path)


def send_email(to_addr, subject, body):
    fname = os.path.join(OUTBOX, datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f") + ".txt")
    with open(fname, "w", encoding="utf-8") as f:
        f.write(f"To: {to_addr}\nSubject: {subject}\n\n{body}\n")


# ----------------------------------------------------------------------
@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("system"))
    return redirect(url_for("login"))


# ---- Part A section 1 : Register -------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        email = request.form["email"]
        password = request.form["password"]

        pol, dictionary = policy()
        errors = sec.validate_password(password, pol, dictionary)
        if db.get_user_by_username(username):
            errors.append("Username already exists.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html", username=username, email=email)

        salt = sec.generate_salt()
        pwd_hash = sec.hash_password(password, salt)
        try:
            uid = db.create_user(username, email, pwd_hash, salt)
            db.add_history(uid, pwd_hash, salt)
        except Exception as ex:
            flash(f"DB error: {ex}", "error")
            return render_template("register.html", username=username, email=email)

        flash("Registration successful. Please log in.", "ok")
        return redirect(url_for("login"))
    return render_template("register.html")


# ---- Part A section 3 : Login ----------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        pol, _ = policy()

        rows = db.get_user_by_username(username)
        if not rows:
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=username)

        user = rows[0]
        if user.get("is_locked"):
            flash("Account locked after too many failed attempts.", "error")
            return render_template("login.html", username=username)

        if sec.verify_password(password, user["salt"], user["password_hash"]):
            db.set_failed_attempts(user["id"], 0, 0)
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            flash("Welcome, " + user["username"] + "!", "ok")
            return redirect(url_for("system"))
        else:
            attempts = user["failed_attempts"] + 1
            locked = 1 if attempts >= pol["max_login_attempts"] else 0
            db.set_failed_attempts(user["id"], attempts, locked)
            msg = "Account locked after too many failed attempts." if locked \
                else "Invalid username or password."
            flash(msg, "error")
            return render_template("login.html", username=username)
    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---- Part A section 2 : Change password ------------------------------
@app.route("/change-password", methods=["GET", "POST"])
def change_password():
    if not session.get("user_id"):
        return redirect(url_for("login"))
    if request.method == "POST":
        current = request.form["current_password"]
        new = request.form["new_password"]
        uid = session["user_id"]

        rows = db.get_user_by_username(session["username"])
        user = rows[0]
        if not sec.verify_password(current, user["salt"], user["password_hash"]):
            flash("Current password is incorrect.", "error")
            return render_template("change_password.html")

        pol, dictionary = policy()
        errors = sec.validate_password(new, pol, dictionary)
        hist = db.get_history(uid, pol["history_count"])
        if sec.is_in_history(new, hist):
            errors.append(f"Password was used in the last {pol['history_count']} passwords.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("change_password.html")

        salt = sec.generate_salt()
        pwd_hash = sec.hash_password(new, salt)
        db.update_password(uid, pwd_hash, salt)
        db.add_history(uid, pwd_hash, salt)
        flash("Password changed successfully.", "ok")
        return redirect(url_for("system"))
    return render_template("change_password.html")


# ---- Part A section 4 : System screen (add + show customer) ----------
@app.route("/system")
def system():
    if not session.get("user_id"):
        return redirect(url_for("login"))
    customers = db.get_customers()
    return render_template("system.html", customers=customers,
                           username=session.get("username"))


@app.route("/add-customer", methods=["POST"])
def add_customer():
    if not session.get("user_id"):
        return redirect(url_for("login"))
    name = request.form["name"]
    email = request.form.get("email", "")
    package = request.form.get("package", "")
    sector = request.form.get("sector", "")
    try:
        db.add_customer(name, email, package, sector)
        flash("Customer added: " + name, "ok")   # escaped in template
    except Exception as ex:
        flash(f"DB error: {ex}", "error")
    return redirect(url_for("system"))


# ---- Part A section 5 : Forgot password (SHA-1 token) ----------------
@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form["email"]
        user = db.get_user_by_email(email)
        token = sec.generate_reset_token()
        if user:
            expires = datetime.datetime.now() + datetime.timedelta(minutes=20)
            db.create_reset(user["id"], token, expires)
            send_email(email, "Communication_LTD password reset",
                       f"Your reset code is: {token}")
            flash("Reset code (dev only): " + token, "ok")
        else:
            flash("If the email exists, a reset code was sent.", "ok")
        return redirect(url_for("reset_password"))
    return render_template("forgot_password.html")


@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    if request.method == "POST":
        token = request.form["token"]
        new = request.form["new_password"]
        reset = db.get_valid_reset(token)
        if not reset:
            flash("Invalid or expired reset code.", "error")
            return render_template("reset_password.html")

        pol, dictionary = policy()
        errors = sec.validate_password(new, pol, dictionary)
        hist = db.get_history(reset["user_id"], pol["history_count"])
        if sec.is_in_history(new, hist):
            errors.append(f"Password was used in the last {pol['history_count']} passwords.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("reset_password.html")

        salt = sec.generate_salt()
        pwd_hash = sec.hash_password(new, salt)
        db.update_password(reset["user_id"], pwd_hash, salt)
        db.add_history(reset["user_id"], pwd_hash, salt)
        db.mark_reset_used(reset["id"])
        flash("Password reset. Please log in.", "ok")
        return redirect(url_for("login"))
    return render_template("reset_password.html")


if __name__ == "__main__":
    app.run(debug=True, port=5002)
