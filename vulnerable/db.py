"""
db.py  -  VULNERABLE data-access layer (PostgreSQL / psycopg2).

The queries on the Part-B target screens are built with string
concatenation on purpose, so SQL injection works:
  * register       (Part A section 1)
  * login          (Part A section 3)
  * add customer   (Part A section 4)

DO NOT use this style in real code. The /secure version shows the fix.
"""
import json
import os
import psycopg2
import psycopg2.extras

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DB_CONFIG_PATH = os.path.join(ROOT, "config", "db_config.json")


def _cfg():
    with open(DB_CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def get_conn():
    return psycopg2.connect(**_cfg())


def _dict_cur(conn):
    return conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)


# ======================================================================
#  VULNERABLE queries  (string concatenation)
# ======================================================================
def create_user_vuln(username, email, password_hash, salt):
    """Part A section 1 - register.  SQLi-vulnerable INSERT."""
    conn = get_conn()
    cur = conn.cursor()
    sql = (
        "INSERT INTO users (username, email, password_hash, salt) VALUES ("
        "'" + username + "', "
        "'" + email + "', "
        "'" + password_hash + "', "
        "'" + salt + "') RETURNING id"
    )
    cur.execute(sql)            # <-- injectable
    uid = cur.fetchone()[0]
    conn.commit()
    cur.close()
    conn.close()
    return uid


def get_user_by_username_vuln(username):
    """Part A section 3 - login / existence check.  SQLi-vulnerable SELECT."""
    conn = get_conn()
    cur = _dict_cur(conn)
    sql = "SELECT * FROM users WHERE username = '" + username + "'"
    cur.execute(sql)            # <-- injectable
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows                 # list, so UNION/OR injections are visible


def add_customer_vuln(name, email, package, sector):
    """Part A section 4 - add customer.  SQLi-vulnerable INSERT."""
    conn = get_conn()
    cur = conn.cursor()
    sql = (
        "INSERT INTO customers (name, email, package, sector) VALUES ("
        "'" + name + "', "
        "'" + email + "', "
        "'" + package + "', "
        "'" + sector + "')"
    )
    cur.execute(sql)            # <-- injectable
    conn.commit()
    cur.close()
    conn.close()


# ======================================================================
#  Supporting queries (not the Part-B targets)
# ======================================================================
def set_failed_attempts(user_id, attempts, is_locked):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "UPDATE users SET failed_attempts=%s, is_locked=%s WHERE id=%s",
        (attempts, is_locked, user_id),
    )
    conn.commit()
    cur.close()
    conn.close()


def update_password(user_id, password_hash, salt):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "UPDATE users SET password_hash=%s, salt=%s WHERE id=%s",
        (password_hash, salt, user_id),
    )
    conn.commit()
    cur.close()
    conn.close()


def add_history(user_id, password_hash, salt):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO password_history (user_id, password_hash, salt) VALUES (%s,%s,%s)",
        (user_id, password_hash, salt),
    )
    conn.commit()
    cur.close()
    conn.close()


def get_history(user_id, n):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT password_hash, salt FROM password_history "
        "WHERE user_id=%s ORDER BY id DESC LIMIT %s",
        (user_id, n),
    )
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows


def get_customers():
    conn = get_conn()
    cur = _dict_cur(conn)
    cur.execute("SELECT * FROM customers ORDER BY id DESC")
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows


def get_user_by_email(email):
    conn = get_conn()
    cur = _dict_cur(conn)
    cur.execute("SELECT * FROM users WHERE email=%s", (email,))
    row = cur.fetchone()
    cur.close()
    conn.close()
    return row


def create_reset(user_id, token_sha1, expires_at):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO password_resets (user_id, token_sha1, expires_at) VALUES (%s,%s,%s)",
        (user_id, token_sha1, expires_at),
    )
    conn.commit()
    cur.close()
    conn.close()


def get_valid_reset(token_sha1):
    conn = get_conn()
    cur = _dict_cur(conn)
    cur.execute(
        "SELECT * FROM password_resets WHERE token_sha1=%s AND used=0 "
        "AND expires_at > NOW() ORDER BY id DESC LIMIT 1",
        (token_sha1,),
    )
    row = cur.fetchone()
    cur.close()
    conn.close()
    return row


def mark_reset_used(reset_id):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("UPDATE password_resets SET used=1 WHERE id=%s", (reset_id,))
    conn.commit()
    cur.close()
    conn.close()
