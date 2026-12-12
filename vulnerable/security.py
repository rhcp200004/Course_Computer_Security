"""
security.py  -  shared security helpers (identical in both versions).

Covers Part A requirements:
  * Password stored with HMAC + Salt
  * Complex-password policy driven by a config file
  * Password history
  * Dictionary (common-password) blocking
  * Forgot-password random value generated with SHA-1
"""
import os
import re
import json
import hmac
import hashlib
import secrets

# App-level secret used as the HMAC *key* (a "pepper").
# In production keep this out of source control (env var / secrets manager).
PEPPER = b"Communication_LTD__change_this_pepper_in_production"


# ----------------------------------------------------------------------
# Config loading
# ----------------------------------------------------------------------
def load_policy(policy_path):
    with open(policy_path, "r", encoding="utf-8") as f:
        return json.load(f)


def load_dictionary(dict_path):
    try:
        with open(dict_path, "r", encoding="utf-8") as f:
            return {line.strip().lower() for line in f if line.strip()}
    except FileNotFoundError:
        return set()


# ----------------------------------------------------------------------
# Password hashing  -  HMAC-SHA256 + per-user random Salt
# ----------------------------------------------------------------------
def generate_salt():
    """16 random bytes as hex (32 chars)."""
    return secrets.token_hex(16)


def hash_password(password, salt):
    """
    HMAC-SHA256.
      key     = PEPPER (app secret)
      message = salt + password
    Returns 64-char hex digest.
    """
    message = (salt + password).encode("utf-8")
    return hmac.new(PEPPER, message, hashlib.sha256).hexdigest()


def verify_password(password, salt, stored_hash):
    """Constant-time comparison."""
    return hmac.compare_digest(hash_password(password, salt), stored_hash)


# ----------------------------------------------------------------------
# Password policy validation
# ----------------------------------------------------------------------
def validate_password(password, policy, dictionary):
    """Return a list of human-readable errors (empty list = OK)."""
    errors = []
    if len(password) < policy["min_length"]:
        errors.append(f"Password must be at least {policy['min_length']} characters.")
    if policy.get("require_uppercase") and not re.search(r"[A-Z]", password):
        errors.append("Password must contain an uppercase letter.")
    if policy.get("require_lowercase") and not re.search(r"[a-z]", password):
        errors.append("Password must contain a lowercase letter.")
    if policy.get("require_digits") and not re.search(r"[0-9]", password):
        errors.append("Password must contain a digit.")
    if policy.get("require_special") and not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Password must contain a special character.")
    if password.lower() in dictionary:
        errors.append("Password is too common (found in the dictionary blocklist).")
    return errors


def is_in_history(password, history_rows):
    """
    history_rows: iterable of (password_hash, salt) for this user's last N passwords.
    Returns True if `password` matches any of them.
    """
    for h, s in history_rows:
        if verify_password(password, s, h):
            return True
    return False


# ----------------------------------------------------------------------
# Forgot-password token  -  random value generated using SHA-1
# ----------------------------------------------------------------------
def generate_reset_token():
    """
    Generate a random value and hash it with SHA-1 (per project spec).
    Returns the 40-char hex SHA-1 token that is emailed to the user.
    """
    random_value = secrets.token_bytes(20)
    return hashlib.sha1(random_value).hexdigest()
