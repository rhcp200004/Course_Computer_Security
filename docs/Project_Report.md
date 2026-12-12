# Communication_LTD — Project report

**Course:** Computer Security 65337 · **System:** Communication_LTD (fictional ISP)
**Stack:** Python 3 / Flask / PostgreSQL.

## Part A — secure development

- **Register** (`/register`): new user + email; password validated against
  `config/password_policy.json` (length ≥10, upper/lower/digit/special,
  dictionary block). Password stored as **HMAC-SHA256 with a per-user random
  Salt** (`security.hash_password`); never stored in plaintext.
- **Change password** (`/change-password`): verifies current password, enforces
  policy, and rejects any of the **last 3** passwords (`password_history`).
- **Login** (`/login`): verifies HMAC; wrong password increments
  `failed_attempts`; after **3** attempts the account is locked.
- **System screen** (`/system`): add a customer and display the stored name.
- **Forgot password** (`/forgot-password`): generates a random value hashed with
  **SHA-1**, "emails" it (outbox file), user enters it to reach the reset page.

Password policy is fully config-driven so an admin changes rules without code
edits.

## Part B — attacks and defenses (two versions submitted)

Delivered as `vulnerable/` and `secure/`. Details + payloads in
`PartB_Attacks_and_Defenses.md`.

1. **Stored XSS** on the customer screen (§4): vulnerable build renders the name
   with `|safe`; payload `<script>alert(document.cookie)</script>` executes.
2. **SQL Injection** on register (§1), login (§3), add-customer (§4): queries
   built by string concatenation; e.g. login `' OR '1'='1' -- ` returns all
   users, lone `'` raises a SQL error.
3. **XSS defense** — special-character (output) encoding: secure build drops
   `|safe`; Jinja2 auto-escaping turns `<` `>` into `&lt;` `&gt;`.
4. **SQLi defense** — **parameterized queries** (register) and **stored
   procedures** `sp_get_user_by_username`, `sp_add_customer` (login,
   add-customer): input is bound as data, so injection fails.

## How to run

See `README.md`. Load `schema.sql`, set `config/db_config.json`,
run `vulnerable/app.py` (:5001) and `secure/app.py` (:5002).

## Testing evidence

- Rendering test: the XSS payload appears as raw `<script>` only in the
  vulnerable template; the secure template encodes it.
- Security helpers verified: salt 32-hex, HMAC 64-hex, verify true/false,
  policy rejects weak/common passwords, SHA-1 reset token is 40-hex.
