from flask import Flask, g, jsonify, request
import hashlib
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone

DB_PATH = os.getenv("DB_PATH", "auth_system.db")
SESSION_TTL_HOURS = 24

app = Flask(__name__)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def hash_password(password: str, salt: str | None = None):
    actual_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), actual_salt.encode("utf-8"), 120000)
    return actual_salt, digest.hex()


def verify_password(password: str, salt: str, stored_hash: str):
    _salt, candidate = hash_password(password, salt)
    return candidate == stored_hash


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        first_name TEXT NOT NULL,
        last_name TEXT NOT NULL,
        middle_name TEXT,
        email TEXT NOT NULL UNIQUE,
        password_salt TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS roles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS user_roles (
        user_id INTEGER NOT NULL,
        role_id INTEGER NOT NULL,
        PRIMARY KEY (user_id, role_id),
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (role_id) REFERENCES roles(id)
    );

    CREATE TABLE IF NOT EXISTS resources (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS actions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS permissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        role_id INTEGER NOT NULL,
        resource_id INTEGER NOT NULL,
        action_id INTEGER NOT NULL,
        is_allowed INTEGER NOT NULL,
        UNIQUE(role_id, resource_id, action_id),
        FOREIGN KEY (role_id) REFERENCES roles(id),
        FOREIGN KEY (resource_id) REFERENCES resources(id),
        FOREIGN KEY (action_id) REFERENCES actions(id)
    );

    CREATE TABLE IF NOT EXISTS sessions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        token TEXT NOT NULL UNIQUE,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id)
    );
    """)

    role_count = db.execute("SELECT COUNT(*) AS c FROM roles").fetchone()["c"]
    if role_count == 0:
        db.executemany(
            "INSERT INTO roles(name, description) VALUES(?, ?)",
            [("admin", "System administrator"), ("user", "Regular user")],
        )

    action_count = db.execute("SELECT COUNT(*) AS c FROM actions").fetchone()["c"]
    if action_count == 0:
        db.executemany(
            "INSERT INTO actions(name, description) VALUES(?, ?)",
            [("read", "Read access"), ("write", "Write access"), ("manage", "Administrative management")],
        )

    resource_count = db.execute("SELECT COUNT(*) AS c FROM resources").fetchone()["c"]
    if resource_count == 0:
        db.executemany(
            "INSERT INTO resources(name, description) VALUES(?, ?)",
            [
                ("documents", "Mock documents resource"),
                ("reports", "Mock reports resource"),
                ("permissions", "Access control rules"),
            ],
        )

    user_role = db.execute("SELECT id FROM roles WHERE name='user'").fetchone()[0]
    admin_role = db.execute("SELECT id FROM roles WHERE name='admin'").fetchone()[0]

    resources = {r["name"]: r["id"] for r in db.execute("SELECT id, name FROM resources").fetchall()}
    actions = {a["name"]: a["id"] for a in db.execute("SELECT id, name FROM actions").fetchall()}

    defaults = [
        (user_role, resources["documents"], actions["read"], 1),
        (user_role, resources["documents"], actions["write"], 0),
        (user_role, resources["reports"], actions["read"], 0),
        (user_role, resources["reports"], actions["write"], 0),
        (user_role, resources["permissions"], actions["manage"], 0),
        (admin_role, resources["documents"], actions["read"], 1),
        (admin_role, resources["documents"], actions["write"], 1),
        (admin_role, resources["reports"], actions["read"], 1),
        (admin_role, resources["reports"], actions["write"], 1),
        (admin_role, resources["permissions"], actions["manage"], 1),
    ]

    for row in defaults:
        db.execute(
            "INSERT OR IGNORE INTO permissions(role_id, resource_id, action_id, is_allowed) VALUES(?, ?, ?, ?)",
            row,
        )

    admin_exists = db.execute("SELECT id FROM users WHERE email='admin@example.com'").fetchone()
    if admin_exists is None:
        salt, p_hash = hash_password("Admin123!")
        t = now_iso()
        cur = db.execute(
            "INSERT INTO users(first_name, last_name, middle_name, email, password_salt, password_hash, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
            ("System", "Admin", "", "admin@example.com", salt, p_hash, t, t),
        )
        user_id = cur.lastrowid
        db.execute("INSERT INTO user_roles(user_id, role_id) VALUES(?, ?)", (user_id, admin_role))

    db.commit()
    db.close()


def extract_token():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return auth[7:].strip()


def get_current_user():
    token = extract_token()
    if not token:
        return None
    db = get_db()
    row = db.execute(
        """
        SELECT u.*
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token = ?
          AND s.revoked_at IS NULL
          AND s.expires_at > ?
          AND u.is_active = 1
        """,
        (token, now_iso()),
    ).fetchone()
    return row


def require_auth():
    user = get_current_user()
    if user is None:
        return None, (jsonify({"error": "Unauthorized"}), 401)
    return user, None


def user_roles(user_id: int):
    db = get_db()
    rows = db.execute(
        """
        SELECT r.name
        FROM roles r
        JOIN user_roles ur ON ur.role_id = r.id
        WHERE ur.user_id = ?
        """,
        (user_id,),
    ).fetchall()
    return [r["name"] for r in rows]


def has_permission(user_id: int, resource_name: str, action_name: str):
    db = get_db()
    row = db.execute(
        """
        SELECT MAX(p.is_allowed) as allowed
        FROM user_roles ur
        JOIN permissions p ON p.role_id = ur.role_id
        JOIN resources res ON res.id = p.resource_id
        JOIN actions act ON act.id = p.action_id
        WHERE ur.user_id = ? AND res.name = ? AND act.name = ?
        """,
        (user_id, resource_name, action_name),
    ).fetchone()
    return bool(row and row["allowed"] == 1)


def require_permission(user_id: int, resource_name: str, action_name: str):
    if not has_permission(user_id, resource_name, action_name):
        return jsonify({"error": "Forbidden"}), 403
    return None


@app.post("/api/auth/register")
def register():
    data = request.get_json(silent=True) or {}
    required = ["first_name", "last_name", "email", "password", "password_repeat"]
    if any(not data.get(k) for k in required):
        return jsonify({"error": "Validation failed"}), 400
    if data["password"] != data["password_repeat"]:
        return jsonify({"error": "Passwords do not match"}), 400

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE email = ?", (data["email"].lower(),)).fetchone()
    if existing:
        return jsonify({"error": "Email already exists"}), 409

    salt, p_hash = hash_password(data["password"])
    t = now_iso()
    cur = db.execute(
        "INSERT INTO users(first_name, last_name, middle_name, email, password_salt, password_hash, is_active, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
        (
            data["first_name"],
            data["last_name"],
            data.get("middle_name", ""),
            data["email"].lower(),
            salt,
            p_hash,
            t,
            t,
        ),
    )
    role_id = db.execute("SELECT id FROM roles WHERE name='user'").fetchone()[0]
    db.execute("INSERT INTO user_roles(user_id, role_id) VALUES(?, ?)", (cur.lastrowid, role_id))
    db.commit()

    return jsonify({"message": "Registered"}), 201


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "").lower()
    password = data.get("password", "")
    if not email or not password:
        return jsonify({"error": "Validation failed"}), 400

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if user is None or user["is_active"] == 0:
        return jsonify({"error": "Invalid credentials"}), 401
    if not verify_password(password, user["password_salt"], user["password_hash"]):
        return jsonify({"error": "Invalid credentials"}), 401

    token = secrets.token_urlsafe(48)
    expires_at = (datetime.now(timezone.utc) + timedelta(hours=SESSION_TTL_HOURS)).isoformat()
    db.execute(
        "INSERT INTO sessions(user_id, token, expires_at, revoked_at, created_at) VALUES (?, ?, ?, NULL, ?)",
        (user["id"], token, expires_at, now_iso()),
    )
    db.commit()

    return jsonify({"access_token": token, "token_type": "Bearer", "expires_at": expires_at}), 200


@app.post("/api/auth/logout")
def logout():
    token = extract_token()
    if not token:
        return jsonify({"error": "Unauthorized"}), 401
    db = get_db()
    row = db.execute("SELECT id FROM sessions WHERE token = ? AND revoked_at IS NULL", (token,)).fetchone()
    if row is None:
        return jsonify({"error": "Unauthorized"}), 401
    db.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (now_iso(), row["id"]))
    db.commit()
    return jsonify({"message": "Logged out"}), 200


@app.get("/api/users/me")
def me():
    user, error = require_auth()
    if error:
        return error
    return jsonify(
        {
            "id": user["id"],
            "first_name": user["first_name"],
            "last_name": user["last_name"],
            "middle_name": user["middle_name"],
            "email": user["email"],
            "is_active": bool(user["is_active"]),
            "roles": user_roles(user["id"]),
        }
    )


@app.patch("/api/users/me")
def update_me():
    user, error = require_auth()
    if error:
        return error
    data = request.get_json(silent=True) or {}
    allowed = ["first_name", "last_name", "middle_name"]
    updates = {k: data[k] for k in allowed if k in data}
    if not updates:
        return jsonify({"error": "Nothing to update"}), 400

    set_clause = ", ".join([f"{k} = ?" for k in updates.keys()] + ["updated_at = ?"])
    params = list(updates.values()) + [now_iso(), user["id"]]

    db = get_db()
    db.execute(f"UPDATE users SET {set_clause} WHERE id = ?", params)
    db.commit()
    return jsonify({"message": "Profile updated"}), 200


@app.delete("/api/users/me")
def delete_me():
    user, error = require_auth()
    if error:
        return error
    db = get_db()
    t = now_iso()
    db.execute("UPDATE users SET is_active = 0, updated_at = ? WHERE id = ?", (t, user["id"]))
    db.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL", (t, user["id"]))
    db.commit()
    return jsonify({"message": "Account deactivated"}), 200


@app.get("/api/mock/documents")
def documents_read():
    user, error = require_auth()
    if error:
        return error
    denied = require_permission(user["id"], "documents", "read")
    if denied:
        return denied
    return jsonify({"resource": "documents", "items": ["Doc A", "Doc B", "Doc C"]}), 200


@app.post("/api/mock/documents")
def documents_write():
    user, error = require_auth()
    if error:
        return error
    denied = require_permission(user["id"], "documents", "write")
    if denied:
        return denied
    return jsonify({"resource": "documents", "message": "Document saved"}), 200


@app.get("/api/mock/reports")
def reports_read():
    user, error = require_auth()
    if error:
        return error
    denied = require_permission(user["id"], "reports", "read")
    if denied:
        return denied
    return jsonify({"resource": "reports", "items": ["Report 2025", "Report 2026"]}), 200


@app.post("/api/mock/reports")
def reports_write():
    user, error = require_auth()
    if error:
        return error
    denied = require_permission(user["id"], "reports", "write")
    if denied:
        return denied
    return jsonify({"resource": "reports", "message": "Report saved"}), 200


@app.get("/api/admin/permissions")
def list_permissions():
    user, error = require_auth()
    if error:
        return error
    denied = require_permission(user["id"], "permissions", "manage")
    if denied:
        return denied

    db = get_db()
    rows = db.execute(
        """
        SELECT p.id, r.name AS role, res.name AS resource, a.name AS action, p.is_allowed
        FROM permissions p
        JOIN roles r ON r.id = p.role_id
        JOIN resources res ON res.id = p.resource_id
        JOIN actions a ON a.id = p.action_id
        ORDER BY r.name, res.name, a.name
        """
    ).fetchall()
    return jsonify([
        {
            "id": row["id"],
            "role": row["role"],
            "resource": row["resource"],
            "action": row["action"],
            "is_allowed": bool(row["is_allowed"]),
        }
        for row in rows
    ])


@app.post("/api/admin/permissions")
def create_permission():
    user, error = require_auth()
    if error:
        return error
    denied = require_permission(user["id"], "permissions", "manage")
    if denied:
        return denied

    data = request.get_json(silent=True) or {}
    required = ["role", "resource", "action", "is_allowed"]
    if any(k not in data for k in required):
        return jsonify({"error": "Validation failed"}), 400

    db = get_db()
    role = db.execute("SELECT id FROM roles WHERE name = ?", (data["role"],)).fetchone()
    resource = db.execute("SELECT id FROM resources WHERE name = ?", (data["resource"],)).fetchone()
    action = db.execute("SELECT id FROM actions WHERE name = ?", (data["action"],)).fetchone()
    if not role or not resource or not action:
        return jsonify({"error": "Unknown role/resource/action"}), 400

    db.execute(
        "INSERT OR REPLACE INTO permissions(role_id, resource_id, action_id, is_allowed) VALUES (?, ?, ?, ?)",
        (role["id"], resource["id"], action["id"], 1 if data["is_allowed"] else 0),
    )
    db.commit()
    return jsonify({"message": "Permission upserted"}), 201


@app.patch("/api/admin/permissions/<int:permission_id>")
def update_permission(permission_id: int):
    user, error = require_auth()
    if error:
        return error
    denied = require_permission(user["id"], "permissions", "manage")
    if denied:
        return denied

    data = request.get_json(silent=True) or {}
    if "is_allowed" not in data:
        return jsonify({"error": "Validation failed"}), 400

    db = get_db()
    exists = db.execute("SELECT id FROM permissions WHERE id = ?", (permission_id,)).fetchone()
    if not exists:
        return jsonify({"error": "Not found"}), 404

    db.execute("UPDATE permissions SET is_allowed = ? WHERE id = ?", (1 if data["is_allowed"] else 0, permission_id))
    db.commit()
    return jsonify({"message": "Permission updated"}), 200


@app.delete("/api/admin/permissions/<int:permission_id>")
def delete_permission(permission_id: int):
    user, error = require_auth()
    if error:
        return error
    denied = require_permission(user["id"], "permissions", "manage")
    if denied:
        return denied

    db = get_db()
    exists = db.execute("SELECT id FROM permissions WHERE id = ?", (permission_id,)).fetchone()
    if not exists:
        return jsonify({"error": "Not found"}), 404
    db.execute("DELETE FROM permissions WHERE id = ?", (permission_id,))
    db.commit()
    return jsonify({"message": "Permission deleted"}), 200


@app.get("/api/health")
def health():
    return jsonify({"status": "ok"})


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "8000")), debug=False)
