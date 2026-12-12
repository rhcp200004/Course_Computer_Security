"""
Communication_LTD  -  VULNERABLE version (Part B demonstrations).

This build intentionally contains:
  * Stored XSS   on the customer screen (Part A section 4)
  * SQL Injection on register / login / add-customer (sections 1, 3, 4)

Run it, perform the attacks in docs/PartB_Attacks_and_Defenses.md,
then compare with the /secure build.

    pip install -r ../requirements.txt
    (start PostgreSQL, load ../schema.sql)
    python app.py        ->  http://127.0.0.1:5001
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
app.secret_key = "dev-secret-vulnerable"   # demo only


def policy():
    p = sec.load_policy(POLICY_PATH)
    dict_path = os.path.join(ROOT, p["dictionary_blocklist_file"])
    return p, sec.load_dictionary(dict_path)


def send_email(to_addr, subject, body):
    """Simulated mail: write to an outbox file and flash the token in dev."""
    fname = os.path.join(OUTBOX, datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f") + ".txt")
    with open(fname, "w", encoding="utf-8") as f:
        f.write(f"To: {to_addr}\nSubject: {subject}\n\n{body}\n")
    # In a real system you would use smtplib here instead.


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
        # VULNERABLE existence check (string-concatenated query)
        if db.get_user_by_username_vuln(username):
            errors.append("Username already exists.")
        if errors:
            for e in errors:
                flash(e, "error")
            return render_template("register.html", username=username, email=email)

        salt = sec.generate_salt()
        pwd_hash = sec.hash_password(password, salt)
        try:
            uid = db.create_user_vuln(username, email, pwd_hash, salt)  # VULNERABLE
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

        rows = db.get_user_by_username_vuln(username)   # VULNERABLE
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
            msg = "Invalid username or password."
            if locked:
                msg = "Account locked after too many failed attempts."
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

        rows = db.get_user_by_username_vuln(session["username"])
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
        db.add_customer_vuln(name, email, package, sector)   # VULNERABLE (SQLi)
        # The name is shown back on the system page WITHOUT escaping -> Stored XSS
        flash("Customer added: " + name, "ok_raw")
    except Exception as ex:
        flash(f"DB error: {ex}", "error")
    return redirect(url_for("system"))


# ---- Part A section 5 : Forgot password (SHA-1 token) ----------------
@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form["email"]
        user = db.get_user_by_email(email)
        token = sec.generate_reset_token()      # random value via SHA-1
        if user:
            expires = datetime.datetime.now() + datetime.timedelta(minutes=20)
            db.create_reset(user["id"], token, expires)
            send_email(email, "Communication_LTD password reset",
                       f"Your reset code is: {token}")
            # Dev convenience: show the token so you can continue the flow.
            flash("Reset code (dev only): " + token, "ok")
        else:
            # Do not reveal whether the email exists.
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
    app.run(debug=True, port=5001)
