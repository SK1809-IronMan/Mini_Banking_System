"""Mini Banking System - Flask + SQLite + JWT.

Money is stored as integer paise to avoid floating point errors.
Transfers run inside one database transaction, so they either fully succeed or fully fail(it is
done to avoid the Transaction errors and comply with the  ACID properties.
"""
import csv
import io
import os
import secrets
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from functools import wraps

import jwt
from flask import Flask, Response, g, jsonify, request, send_from_directory
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "change-this-in-production")
app.config["DATABASE"] = os.environ.get("DATABASE", "bank.db")

ACCESS_MINUTES = 15
REFRESH_DAYS = 7
MAX_TXN_PAISE = 100_000_00
DAILY_OUT_LIMIT_PAISE = 200_000_00
ACCOUNT_TYPES = {"savings", "current"}


class ApiError(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.message, self.status = message, status
@app.errorhandler(ApiError)
def handle_api_error(e):
    return jsonify(error=e.message), e.status
@app.errorhandler(404)
def not_found(_):
    return jsonify(error="Route not found"), 404
@app.errorhandler(405)
def bad_method(_):
    return jsonify(error="Method not allowed"), 405
@app.errorhandler(500)
def server_error(_):
    return jsonify(error="Internal server error"), 500

# DATABASE
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"], isolation_level=None)
        g.db.row_factory = sqlite3.Row
    return g.db
@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()
@contextmanager
def transaction(db):
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except Exception:
        db.execute("ROLLBACK")
        raise
def init_db():
    db = sqlite3.connect(app.config["DATABASE"])
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'customer'
        );
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(id),
            account_number TEXT UNIQUE NOT NULL,
            account_type TEXT NOT NULL,
            balance_paise INTEGER NOT NULL DEFAULT 0 CHECK (balance_paise >= 0),
            status TEXT NOT NULL DEFAULT 'active',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_id INTEGER NOT NULL REFERENCES accounts(id),
            txn_type TEXT NOT NULL,
            amount_paise INTEGER NOT NULL,
            balance_after_paise INTEGER NOT NULL,
            counterparty TEXT,
            description TEXT,
            reference TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS revoked_tokens (jti TEXT PRIMARY KEY);
    """)
    db.commit()
    db.close()


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def to_paise(value):
    try:
        d = Decimal(str(value))
        if not d.is_finite() or d <= 0 or d != d.quantize(Decimal("0.01")):
            raise ValueError
        paise = int(d * 100)
    except (InvalidOperation, ValueError):
        raise ApiError("Amount must be a positive number with at most 2 decimal places")
    if paise > MAX_TXN_PAISE:
        raise ApiError(f"Amount exceeds per-transaction limit of Rs {MAX_TXN_PAISE // 100:,}")
    return paise
def rupees(paise):
    return f"{paise / 100:.2f}"
def account_json(row):
    return {
        "account_number": row["account_number"],
        "account_type": row["account_type"],
        "balance": rupees(row["balance_paise"]),
        "status": row["status"],
        "created_at": row["created_at"],
    }
def txn_json(row):
    return {
        "id": row["id"],
        "type": row["txn_type"],
        "amount": rupees(row["amount_paise"]),
        "balance_after": rupees(row["balance_after_paise"]),
        "counterparty": row["counterparty"],
        "description": row["description"],
        "reference": row["reference"],
        "created_at": row["created_at"],
    }
def json_body():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError("Request body must be a JSON object")
    return data
def new_account_number(db):
    for _ in range(10):
        number = "".join(secrets.choice("0123456789") for _ in range(10))
        if not db.execute("SELECT 1 FROM accounts WHERE account_number = ?", (number,)).fetchone():
            return number
    raise ApiError("Could not generate account number, try again", 500)

# JWT
def make_token(user, token_type, delta):
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user["id"]), "role": user["role"], "type": token_type,
        "jti": uuid.uuid4().hex, "iat": now, "exp": now + delta,
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")
def auth_required(role=None, token_type="access"):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            token = header[7:] if header.startswith("Bearer ") else None
            if not token:
                raise ApiError("Missing bearer token", 401)
            try:
                payload = jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
            except jwt.ExpiredSignatureError:
                raise ApiError("Token expired", 401)
            except jwt.InvalidTokenError:
                raise ApiError("Invalid token", 401)
            if payload.get("type") != token_type:
                raise ApiError("Wrong token type", 401)
            if get_db().execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (payload["jti"],)).fetchone():
                raise ApiError("Token revoked", 401)
            if role and payload["role"] != role:
                raise ApiError("Forbidden: insufficient role", 403)
            g.user_id, g.role, g.payload = int(payload["sub"]), payload["role"], payload
            return fn(*args, **kwargs)
        return wrapper
    return decorator

# Auth
@app.post("/api/register")
def register():
    data = json_body()
    username = str(data.get("username", "")).strip().lower()
    full_name = str(data.get("full_name", "")).strip()
    password = str(data.get("password", ""))
    if len(username) < 3 or not username.isalnum():
        raise ApiError("Username must be 3+ letters/digits")
    if not full_name:
        raise ApiError("Full name is required")
    if len(password) < 8:
        raise ApiError("Password must be at least 8 characters")
    db = get_db()
    is_first = db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    try:
        db.execute(
            "INSERT INTO users (username, full_name, password_hash, role) VALUES (?, ?, ?, ?)",
            (username, full_name, generate_password_hash(password), "admin" if is_first else "customer"),
        )
    except sqlite3.IntegrityError:
        raise ApiError("Username already taken", 409)
    return jsonify(message="Registered", role="admin" if is_first else "customer"), 201
@app.post("/api/login")
def login():
    data = json_body()
    user = get_db().execute(
        "SELECT * FROM users WHERE username = ?", (str(data.get("username", "")).strip().lower(),)
    ).fetchone()
    if not user or not check_password_hash(user["password_hash"], str(data.get("password", ""))):
        raise ApiError("Invalid username or password", 401)
    return jsonify(
        access_token=make_token(user, "access", timedelta(minutes=ACCESS_MINUTES)),
        refresh_token=make_token(user, "refresh", timedelta(days=REFRESH_DAYS)),
        role=user["role"], full_name=user["full_name"],
    )
@app.post("/api/refresh")
@auth_required(token_type="refresh")
def refresh():
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (g.user_id,)).fetchone()
    return jsonify(access_token=make_token(user, "access", timedelta(minutes=ACCESS_MINUTES)))
@app.post("/api/logout")
@auth_required()
def logout():
    get_db().execute("INSERT OR IGNORE INTO revoked_tokens (jti) VALUES (?)", (g.payload["jti"],))
    return jsonify(message="Logged out")

# Accounts
def load_account(number, owner_only=True):

    acc = get_db().execute("SELECT * FROM accounts WHERE account_number = ?", (number,)).fetchone()
    if not acc:
        raise ApiError("Account not found", 404)
    if acc["user_id"] != g.user_id and (owner_only or g.role != "admin"):
        raise ApiError("Account not found", 404)
    return acc

@app.post("/api/accounts")
@auth_required()
def open_account():
    data = json_body()
    acc_type = str(data.get("account_type", "savings")).lower()
    if acc_type not in ACCOUNT_TYPES:
        raise ApiError(f"account_type must be one of {sorted(ACCOUNT_TYPES)}")
    initial = to_paise(data["initial_deposit"]) if data.get("initial_deposit") not in (None, "", 0, "0") else 0
    db = get_db()
    if db.execute("SELECT COUNT(*) FROM accounts WHERE user_id = ?", (g.user_id,)).fetchone()[0] >= 5:
        raise ApiError("Maximum 5 accounts per customer")
    number = new_account_number(db)
    with transaction(db):
        cur = db.execute(
            "INSERT INTO accounts (user_id, account_number, account_type, balance_paise, created_at) "
            "VALUES (?, ?, ?, ?, ?)", (g.user_id, number, acc_type, initial, now_iso()))
        if initial:
            db.execute(
                "INSERT INTO transactions (account_id, txn_type, amount_paise, balance_after_paise, "
                "description, reference, created_at) VALUES (?, 'deposit', ?, ?, 'Initial deposit', ?, ?)",
                (cur.lastrowid, initial, initial, uuid.uuid4().hex[:12], now_iso()))
    return jsonify(account_json(load_account(number))), 201

@app.get("/api/accounts")
@auth_required()
def my_accounts():
    rows = get_db().execute(
        "SELECT * FROM accounts WHERE user_id = ? ORDER BY id", (g.user_id,)).fetchall()
    return jsonify(accounts=[account_json(r) for r in rows])

@app.get("/api/accounts/<number>")
@auth_required()
def account_detail(number):
    return jsonify(account_json(load_account(number, owner_only=False)))

# Money movement
def require_active(acc):
    if acc["status"] != "active":
        raise ApiError(f"Account {acc['account_number']} is {acc['status']}", 403)
def spent_today(db, account_id):
    today = datetime.now(timezone.utc).date().isoformat()
    row = db.execute(
        "SELECT COALESCE(SUM(amount_paise), 0) FROM transactions "
        "WHERE account_id = ? AND txn_type IN ('withdrawal', 'transfer_out') AND created_at >= ?",
        (account_id, today)).fetchone()
    return row[0]
def record(db, account_id, txn_type, amount, balance_after, counterparty, description, ref):
    db.execute(
        "INSERT INTO transactions (account_id, txn_type, amount_paise, balance_after_paise, "
        "counterparty, description, reference, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (account_id, txn_type, amount, balance_after, counterparty, description, ref, now_iso()))
@app.post("/api/accounts/<number>/deposit")
@auth_required()
def deposit(number):
    data = json_body()
    amount = to_paise(data.get("amount"))
    desc = str(data.get("description", "Deposit"))[:100]
    db = get_db()
    with transaction(db):
        acc = load_account(number)
        require_active(acc)
        new_bal = acc["balance_paise"] + amount
        db.execute("UPDATE accounts SET balance_paise = ? WHERE id = ?", (new_bal, acc["id"]))
        ref = uuid.uuid4().hex[:12]
        record(db, acc["id"], "deposit", amount, new_bal, None, desc, ref)
    return jsonify(message="Deposit successful", reference=ref, balance=rupees(new_bal))
@app.post("/api/accounts/<number>/withdraw")
@auth_required()
def withdraw(number):
    data = json_body()
    amount = to_paise(data.get("amount"))
    desc = str(data.get("description", "Withdrawal"))[:100]
    db = get_db()
    with transaction(db):
        acc = load_account(number)
        require_active(acc)
        if acc["balance_paise"] < amount:
            raise ApiError("Insufficient funds", 422)
        if spent_today(db, acc["id"]) + amount > DAILY_OUT_LIMIT_PAISE:
            raise ApiError("Daily outgoing limit exceeded", 422)
        new_bal = acc["balance_paise"] - amount
        db.execute("UPDATE accounts SET balance_paise = ? WHERE id = ?", (new_bal, acc["id"]))
        ref = uuid.uuid4().hex[:12]
        record(db, acc["id"], "withdrawal", amount, new_bal, None, desc, ref)
    return jsonify(message="Withdrawal successful", reference=ref, balance=rupees(new_bal))
@app.post("/api/transfer")
@auth_required()
def transfer():
    data = json_body()
    src_no, dst_no = str(data.get("from_account", "")), str(data.get("to_account", ""))
    amount = to_paise(data.get("amount"))
    desc = str(data.get("description", "Transfer"))[:100]
    if src_no == dst_no:
        raise ApiError("Cannot transfer to the same account")
    db = get_db()
    with transaction(db):
        src = load_account(src_no)
        dst = db.execute("SELECT * FROM accounts WHERE account_number = ?", (dst_no,)).fetchone()
        if not dst:
            raise ApiError("Destination account not found", 404)
        require_active(src)
        require_active(dst)
        if src["balance_paise"] < amount:
            raise ApiError("Insufficient funds", 422)
        if spent_today(db, src["id"]) + amount > DAILY_OUT_LIMIT_PAISE:
            raise ApiError("Daily outgoing limit exceeded", 422)
        src_bal, dst_bal = src["balance_paise"] - amount, dst["balance_paise"] + amount
        db.execute("UPDATE accounts SET balance_paise = ? WHERE id = ?", (src_bal, src["id"]))
        db.execute("UPDATE accounts SET balance_paise = ? WHERE id = ?", (dst_bal, dst["id"]))
        ref = uuid.uuid4().hex[:12]
        record(db, src["id"], "transfer_out", amount, src_bal, dst_no, desc, ref)
        record(db, dst["id"], "transfer_in", amount, dst_bal, src_no, desc, ref)
    return jsonify(message="Transfer successful", reference=ref, balance=rupees(src_bal))

# History & Statement
@app.get("/api/accounts/<number>/transactions")
@auth_required()
def history(number):
    acc = load_account(number, owner_only=False)
    page = max(request.args.get("page", 1, type=int), 1)
    per_page = min(max(request.args.get("per_page", 10, type=int), 1), 100)
    where, params = "WHERE account_id = ?", [acc["id"]]
    txn_type = request.args.get("type")
    if txn_type:
        if txn_type not in {"deposit", "withdrawal", "transfer_in", "transfer_out"}:
            raise ApiError("Invalid type filter")
        where += " AND txn_type = ?"
        params.append(txn_type)
    db = get_db()
    total = db.execute(f"SELECT COUNT(*) FROM transactions {where}", params).fetchone()[0]
    rows = db.execute(
        f"SELECT * FROM transactions {where} ORDER BY id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page]).fetchall()
    return jsonify(page=page, per_page=per_page, total=total, transactions=[txn_json(r) for r in rows])

@app.get("/api/accounts/<number>/statement.csv")
@auth_required()
def statement(number):
    acc = load_account(number, owner_only=False)
    rows = get_db().execute(
        "SELECT * FROM transactions WHERE account_id = ? ORDER BY id", (acc["id"],)).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Date", "Reference", "Type", "Amount", "Balance", "Counterparty", "Description"])
    for r in rows:
        w.writerow([r["created_at"], r["reference"], r["txn_type"], rupees(r["amount_paise"]),
                    rupees(r["balance_after_paise"]), r["counterparty"] or "", r["description"] or ""])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=statement_{number}.csv"})

# Admin
@app.get("/api/admin/summary")
@auth_required(role="admin")
def admin_summary():
    db = get_db()
    return jsonify(
        customers=db.execute("SELECT COUNT(*) FROM users WHERE role = 'customer'").fetchone()[0],
        accounts=db.execute("SELECT COUNT(*) FROM accounts").fetchone()[0],
        frozen_accounts=db.execute("SELECT COUNT(*) FROM accounts WHERE status = 'frozen'").fetchone()[0],
        total_deposits=rupees(db.execute("SELECT COALESCE(SUM(balance_paise), 0) FROM accounts").fetchone()[0]),
        transactions=db.execute("SELECT COUNT(*) FROM transactions").fetchone()[0],
    )
@app.get("/api/admin/accounts")
@auth_required(role="admin")
def admin_accounts():
    rows = get_db().execute(
        "SELECT a.*, u.username, u.full_name FROM accounts a JOIN users u ON u.id = a.user_id "
        "ORDER BY a.id DESC LIMIT 200").fetchall()
    return jsonify(accounts=[{**account_json(r), "username": r["username"], "full_name": r["full_name"]}
                             for r in rows])
def set_status(number, status):
    db = get_db()
    acc = db.execute("SELECT id FROM accounts WHERE account_number = ?", (number,)).fetchone()
    if not acc:
        raise ApiError("Account not found", 404)
    db.execute("UPDATE accounts SET status = ? WHERE id = ?", (status, acc["id"]))
    return jsonify(message=f"Account {number} is now {status}")
@app.post("/api/admin/accounts/<number>/freeze")
@auth_required(role="admin")
def freeze(number):
    return set_status(number, "frozen")

@app.post("/api/admin/accounts/<number>/unfreeze")
@auth_required(role="admin")
def unfreeze(number):
    return set_status(number, "active")

# Front end Connection. Connected index.html to the backend.
@app.get("/")
def index():
    return send_from_directory(os.path.join(app.root_path, "static"), "index.html")
init_db()
if __name__ == "__main__":
    app.run(debug=True)