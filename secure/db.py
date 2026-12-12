"""
db.py  -  SECURE data-access layer (PostgreSQL / psycopg2).

Part B, defense #4: every query on the target screens uses either
  * parameterized queries (prepared statements), or
  * stored routines (plpgsql FUNCTIONs that bind their parameters)
so user input is treated as *data*, never as SQL. Injection fails.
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
#  SECURE queries
# ======================================================================
def create_user(username, email, password_hash, salt):
    """Part A section 1 - register.  Parameterized INSERT."""
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO users (username, email, password_hash, salt) "
        "VALUES (%s, %s, %s, %s) RETURNING id",
        (username, email, password_hash, salt),
    )
    uid = cur.fetchone()[0]
    conn.commit()
    cur.close()
    conn.close()
    return uid


def get_user_by_username(username):
    """
    Part A section 3 - login / existence check.
    Uses the stored routine sp_get_user_by_username (Part B defense #4).
    """
    conn = get_conn()
    cur = _dict_cur(conn)
    cur.execute("SELECT * FROM sp_get_user_by_username(%s)", (username,))
    rows = cur.fetchall()
    cur.close()
    conn.close()
    return rows


def add_customer(name, email, package, sector):
    """
    Part A section 4 - add customer.
    Uses the stored routine sp_add_customer (Part B defense #4).
    """
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT sp_add_customer(%s, %s, %s, %s)", (name, email, package, sector))
    conn.commit()
    cur.close()
    conn.close()


# ======================================================================
#  Supporting queries (parameterized)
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
