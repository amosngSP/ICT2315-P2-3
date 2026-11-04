from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from pwdlib import PasswordHash

PASSWORDS = PasswordHash.recommended()

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
 id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, admin INTEGER NOT NULL DEFAULT 0,
 active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS sessions (
 token TEXT PRIMARY KEY, user_id TEXT NOT NULL, csrf TEXT NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts (address TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS cases (
 id TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS uploads (
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL, name TEXT NOT NULL, suffix TEXT NOT NULL,
 sha256 TEXT NOT NULL, size INTEGER NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS jobs (
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL, owner TEXT NOT NULL, status TEXT NOT NULL,
 spec TEXT NOT NULL, created REAL NOT NULL, updated REAL NOT NULL, completed INTEGER NOT NULL DEFAULT 0,
 total INTEGER NOT NULL, error TEXT NOT NULL DEFAULT '', cancelled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS results (
 id TEXT PRIMARY KEY, job_id TEXT NOT NULL, upload_id TEXT NOT NULL, model TEXT NOT NULL,
 config TEXT NOT NULL, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS requests (
 id TEXT PRIMARY KEY, job_id TEXT NOT NULL, reserved REAL NOT NULL, actual REAL,
 details TEXT NOT NULL DEFAULT '{}', created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS wallet (id INTEGER PRIMARY KEY CHECK(id=1), baseline REAL NOT NULL, checked REAL);
INSERT OR IGNORE INTO wallet VALUES (1,0,NULL);
CREATE TABLE IF NOT EXISTS file_actions (
 id TEXT PRIMARY KEY, upload_id TEXT NOT NULL, actor TEXT NOT NULL, previous TEXT NOT NULL,
 state TEXT NOT NULL, reason TEXT NOT NULL, created REAL NOT NULL);
"""


def new_id():
    return secrets.token_hex(12)


class Store:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.executescript(SCHEMA)
            if "review_state" not in {r["name"] for r in db.execute("PRAGMA table_info(uploads)")}:
                db.execute("ALTER TABLE uploads ADD COLUMN review_state TEXT NOT NULL DEFAULT 'normal'")

    def review_file(self, upload_id, actor, state, reason):
        if state not in ("normal", "flagged", "quarantined") or not 3 <= len(reason.strip()) <= 1000:
            raise ValueError("Choose a valid file state and provide a reason of 3–1,000 characters")
        with self.connection(immediate=True) as db:
            upload = db.execute("SELECT u.review_state FROM uploads u JOIN cases c ON c.id=u.case_id "
                                "WHERE u.id=? AND c.owner=?", (upload_id, actor)).fetchone()
            if not upload:
                raise ValueError("File not found")
            if upload["review_state"] == state:
                raise ValueError("File already has this review state")
            if upload["review_state"] == "quarantined" and state != "normal":
                raise ValueError("Restore the quarantined file before changing its flag")
            db.execute("INSERT INTO file_actions VALUES (?,?,?,?,?,?,?)",
                       (new_id(), upload_id, actor, upload["review_state"], state, reason.strip(), time.time()))
            db.execute("UPDATE uploads SET review_state=? WHERE id=?", (state, upload_id))

    @contextmanager
    def connection(self, immediate=False):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            if immediate:
                db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def rows(self, sql, args=()):
        with self.connection() as db:
            return [dict(r) for r in db.execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        rows = self.rows(sql, args)
        return rows[0] if rows else None

    def execute(self, sql, args=()):
        with self.connection() as db:
            db.execute(sql, args)

    def create_user(self, username, password, admin=False):
        if not 2 <= len(username) <= 64 or not username.replace("_", "").replace("-", "").isalnum():
            raise ValueError("Username must be 2–64 letters, numbers, underscores or hyphens")
        if not 12 <= len(password) <= 256:
            raise ValueError("Password must contain 12–256 characters")
        user_id = new_id()
        self.execute("INSERT INTO users(id,username,password,admin) VALUES (?,?,?,?)",
                     (user_id, username, PASSWORDS.hash(password), int(admin)))
        return user_id

    def authenticate(self, username, password, address):
        now = time.time()
        with self.connection(immediate=True) as db:
            db.execute("DELETE FROM login_attempts WHERE ts<?", (now - 300,))
            count = db.execute("SELECT COUNT(*) FROM login_attempts WHERE address=?", (address,)).fetchone()[0]
            if count >= 10:
                raise ValueError("Too many attempts. Try again in five minutes.")
            db.execute("INSERT INTO login_attempts VALUES (?,?)", (address, now))
        user = self.one("SELECT * FROM users WHERE username=? AND active=1", (username,))
        # A dummy hash avoids a fast unknown-user path.
        hashed = user["password"] if user else self.dummy_password
        if not PASSWORDS.verify(password, hashed) or not user:
            return None
        self.execute("DELETE FROM login_attempts WHERE address=?", (address,))
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.execute("INSERT INTO sessions VALUES (?,?,?,?)",
                     (hashlib.sha256(token.encode()).hexdigest(), user["id"], csrf, now + 8 * 3600))
        return token

    @property
    def dummy_password(self):
        if not hasattr(self, "_dummy"):
            self._dummy = PASSWORDS.hash(secrets.token_urlsafe(24))
        return self._dummy

    def session(self, token):
        if not token:
            return None
        return self.one("SELECT u.id,u.username,u.admin,s.csrf FROM sessions s JOIN users u ON u.id=s.user_id "
                        "WHERE s.token=? AND s.expires>? AND u.active=1",
                        (hashlib.sha256(token.encode()).hexdigest(), time.time()))

    def wallet(self):
        wallet = self.one("SELECT * FROM wallet WHERE id=1")
        request = self.one("SELECT COALESCE(SUM(COALESCE(actual,reserved)),0) AS accounted, "
                           "COALESCE(SUM(actual),0) AS reported, "
                           "COALESCE(SUM(CASE WHEN actual IS NULL THEN reserved ELSE 0 END),0) AS uncertain "
                           "FROM requests")
        return {**request, "baseline": wallet["baseline"], "checked": wallet["checked"],
                "accounted_total": wallet["baseline"] + request["accounted"]}

    def reconcile(self, usage):
        with self.connection(immediate=True) as db:
            known = db.execute("SELECT COALESCE(SUM(actual),0) FROM requests").fetchone()[0]
            db.execute("UPDATE wallet SET baseline=MAX(baseline,?),checked=? WHERE id=1",
                       (max(0, usage - known), time.time()))

    def reserve(self, job_id, amount, job_limit, total_limit):
        with self.connection(immediate=True) as db:
            job = db.execute("SELECT cancelled,status FROM jobs WHERE id=?", (job_id,)).fetchone()
            if not job or job["cancelled"] or job["status"] != "running":
                raise ValueError("Analysis cancelled or no longer running")
            local = db.execute("SELECT COALESCE(SUM(COALESCE(actual,reserved)),0) FROM requests WHERE job_id=?",
                               (job_id,)).fetchone()[0]
            total = db.execute("SELECT COALESCE(SUM(COALESCE(actual,reserved)),0) FROM requests").fetchone()[0]
            baseline = db.execute("SELECT baseline FROM wallet WHERE id=1").fetchone()[0]
            if local + amount > job_limit or baseline + total + amount > total_limit:
                raise ValueError("Spending allowance reached; no request sent")
            request_id = new_id()
            db.execute("INSERT INTO requests(id,job_id,reserved,created) VALUES (?,?,?,?)",
                       (request_id, job_id, amount, time.time()))
            return request_id

    def settle(self, request_id, cost, details):
        self.execute("UPDATE requests SET actual=?,details=? WHERE id=?", (cost, json.dumps(details), request_id))

    def recover(self):
        self.execute("UPDATE jobs SET status='interrupted',error='Server restarted; paid work was not repeated',"
                     "updated=? WHERE status IN ('queued','running')", (time.time(),))
