import os
import sqlite3
from datetime import datetime, timedelta
from flask import current_app, g
from werkzeug.security import generate_password_hash


def get_db():
    """Return a per-request SQLite connection with row access by column name."""
    if "db" not in g:
        db_path = current_app.config["DATABASE_PATH"]
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        conn = sqlite3.connect(db_path, detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        g.db = conn
    return g.db


def close_db(e=None):
    """Close the per-request database connection."""
    db = g.pop("db", None)
    if db is not None:
        db.close()


def get_standalone_connection(db_path):
    """Create a standalone SQLite connection outside a request context."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(app):
    """Initialize database schema and seed initial data if empty."""
    db_path = app.config["DATABASE_PATH"]
    schema_path = app.config["SCHEMA_PATH"]
    conn = get_standalone_connection(db_path)
    try:
        with open(schema_path, "r", encoding="utf-8") as f:
            conn.executescript(f.read())
        seed_initial_data(conn)
        conn.commit()
    finally:
        conn.close()


def seed_initial_data(conn):
    """Populate default settings, demo users, login logs, suspicious events, and alerts."""
    default_settings = [
        ("max_failed_attempts", "3", "Failed login threshold before flagging brute force"),
        ("failed_window_minutes", "15", "Time window in minutes for counting failed attempts"),
        ("high_risk_threshold", "60", "Risk score threshold (0-100) for generating high-priority alerts"),
        ("off_hours_start", "22", "Start hour (24h UTC) considered off-hours access"),
        ("off_hours_end", "6", "End hour (24h UTC) considered off-hours access"),
        ("auto_lock_on_brute_force", "1", "Automatically lock user account after brute force detection (1=Yes, 0=No)"),
        ("impossible_travel_enabled", "1", "Flag logins from different countries within 2 hours (1=Yes, 0=No)"),
        ("alert_email", "soc-alerts@cloudguard.local", "Primary security operations notification email"),
        ("retention_days", "90", "Number of days to retain detailed login telemetry"),
    ]
    for key, val, desc in default_settings:
        conn.execute(
            """
            INSERT OR IGNORE INTO security_settings (setting_key, setting_value, description)
            VALUES (?, ?, ?)
            """,
            (key, val, desc),
        )

    existing_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing_users > 0:
        return

    now = datetime.utcnow()

    def ts(days_ago=0, hours_ago=0, minutes_ago=0):
        dt = now - timedelta(days=days_ago, hours=hours_ago, minutes=minutes_ago)
        return dt.strftime("%Y-%m-%d %H:%M:%S")

    users_seed = [
        (
            "admin",
            "admin@cloudguard.io",
            generate_password_hash("Admin@123"),
            "Alex Mercer",
            "admin",
            "Cloud Security SOC",
            "active",
            1,
            "10.24.0.10,192.168.1.50,127.0.0.1",
            ts(days_ago=0, hours_ago=1),
        ),
        (
            "alice",
            "alice.chen@cloudguard.io",
            generate_password_hash("User@123"),
            "Alice Chen",
            "user",
            "Platform Engineering",
            "active",
            1,
            "172.16.40.12,34.201.88.14",
            ts(days_ago=0, hours_ago=2),
        ),
        (
            "bob",
            "bob.kumar@cloudguard.io",
            generate_password_hash("User@123"),
            "Bob Kumar",
            "analyst",
            "SecOps",
            "active",
            1,
            "192.168.10.44,52.14.99.201",
            ts(days_ago=0, hours_ago=4),
        ),
        (
            "charlie",
            "charlie.reyes@cloudguard.io",
            generate_password_hash("User@123"),
            "Charlie Reyes",
            "user",
            "Data Infrastructure",
            "locked",
            0,
            "10.10.5.21",
            ts(days_ago=1, hours_ago=3),
        ),
        (
            "diana",
            "diana.okafor@cloudguard.io",
            generate_password_hash("User@123"),
            "Diana Okafor",
            "user",
            "FinOps",
            "active",
            0,
            "198.51.100.25",
            ts(days_ago=0, hours_ago=6),
        ),
    ]

    conn.executemany(
        """
        INSERT INTO users (
            username, email, password_hash, full_name, role, department,
            status, mfa_enabled, trusted_ips, last_login_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        users_seed,
    )

    user_ids = {
        row["username"]: row["id"]
        for row in conn.execute("SELECT id, username FROM users").fetchall()
    }

    logs_seed = [
        # Normal activity over the past week
        (user_ids["admin"], "admin", "10.24.0.10", "San Francisco, US", "US", "MacBook Pro", "Chrome 131", "macOS 15", "success", "", 5, 0, "sso_mfa", ts(6, 3)),
        (user_ids["alice"], "alice", "34.201.88.14", "Virginia, US", "US", "Dell XPS 15", "Firefox 132", "Ubuntu 24.04", "success", "", 8, 0, "mfa", ts(6, 1)),
        (user_ids["bob"], "bob", "52.14.99.201", "Columbus, US", "US", "ThinkPad X1", "Edge 131", "Windows 11", "success", "", 10, 0, "mfa", ts(5, 5)),
        (user_ids["diana"], "diana", "198.51.100.25", "London, UK", "GB", "MacBook Air", "Safari 18", "macOS 15", "success", "", 12, 0, "password", ts(5, 2)),
        (user_ids["alice"], "alice", "34.201.88.14", "Virginia, US", "US", "Dell XPS 15", "Firefox 132", "Ubuntu 24.04", "success", "", 5, 0, "mfa", ts(4, 4)),
        (user_ids["charlie"], "charlie", "10.10.5.21", "New York, US", "US", "Surface Laptop", "Chrome 131", "Windows 11", "success", "", 10, 0, "password", ts(4, 1)),
        (user_ids["bob"], "bob", "52.14.99.201", "Columbus, US", "US", "ThinkPad X1", "Edge 131", "Windows 11", "failed", "Invalid TOTP token", 22, 0, "mfa", ts(3, 6)),
        (user_ids["bob"], "bob", "52.14.99.201", "Columbus, US", "US", "ThinkPad X1", "Edge 131", "Windows 11", "success", "", 8, 0, "mfa", ts(3, 5, 55)),
        (user_ids["admin"], "admin", "10.24.0.10", "San Francisco, US", "US", "MacBook Pro", "Chrome 131", "macOS 15", "success", "", 4, 0, "sso_mfa", ts(3, 2)),
        (user_ids["diana"], "diana", "198.51.100.25", "London, UK", "GB", "MacBook Air", "Safari 18", "macOS 15", "success", "", 10, 0, "password", ts(2, 7)),
        (user_ids["alice"], "alice", "172.16.40.12", "Virginia, US", "US", "Dell XPS 15", "Firefox 132", "Ubuntu 24.04", "success", "", 6, 0, "mfa", ts(2, 3)),
        # Suspicious event 1: Brute force burst on charlie -> locked
        (user_ids["charlie"], "charlie", "185.220.101.45", "Frankfurt, DE", "DE", "Linux Headless", "curl/8.6", "Linux", "failed", "Invalid password", 35, 0, "password", ts(1, 3, 12)),
        (user_ids["charlie"], "charlie", "185.220.101.45", "Frankfurt, DE", "DE", "Linux Headless", "curl/8.6", "Linux", "failed", "Invalid password", 55, 1, "password", ts(1, 3, 10)),
        (user_ids["charlie"], "charlie", "185.220.101.45", "Frankfurt, DE", "DE", "Linux Headless", "curl/8.6", "Linux", "blocked", "Account locked after brute force", 88, 1, "password", ts(1, 3, 8)),
        # Suspicious event 2: Impossible travel on diana (London -> Moscow in 18 mins)
        (user_ids["diana"], "diana", "198.51.100.25", "London, UK", "GB", "MacBook Air", "Safari 18", "macOS 15", "success", "", 10, 0, "password", ts(0, 6, 30)),
        (user_ids["diana"], "diana", "91.214.124.77", "Moscow, RU", "RU", "Unknown Android", "Chrome Mobile", "Android 14", "success", "", 82, 1, "password", ts(0, 6, 12)),
        # Suspicious event 3: Off-hours & untrusted IP on alice
        (user_ids["alice"], "alice", "203.0.113.89", "Singapore, SG", "SG", "Unknown Workstation", "Chrome 130", "Windows 10", "success", "", 64, 1, "mfa", ts(0, 4, 20)),
        # Recent normal activity
        (user_ids["bob"], "bob", "52.14.99.201", "Columbus, US", "US", "ThinkPad X1", "Edge 131", "Windows 11", "success", "", 6, 0, "mfa", ts(0, 3, 45)),
        (user_ids["alice"], "alice", "34.201.88.14", "Virginia, US", "US", "Dell XPS 15", "Firefox 132", "Ubuntu 24.04", "success", "", 5, 0, "mfa", ts(0, 2, 0)),
        (user_ids["admin"], "admin", "10.24.0.10", "San Francisco, US", "US", "MacBook Pro", "Chrome 131", "macOS 15", "success", "", 4, 0, "sso_mfa", ts(0, 1, 0)),
        # Failed unknown user probe
        (None, "root-adm", "45.155.205.91", "Bucharest, RO", "RO", "Scanner Bot", "Python-urllib/3.12", "Linux", "failed", "Unknown username", 70, 1, "password", ts(0, 0, 35)),
    ]

    inserted_log_ids = []
    for row in logs_seed:
        cur = conn.execute(
            """
            INSERT INTO login_logs (
                user_id, username, ip_address, location, country_code,
                device, browser, os, status, failure_reason,
                risk_score, is_suspicious, auth_method, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            row,
        )
        inserted_log_ids.append(cur.lastrowid)

    # Suspicious records tied to flagged log IDs
    suspicious_seed = [
        (
            inserted_log_ids[13],
            user_ids["charlie"],
            "charlie",
            "Brute Force Attack",
            "critical",
            88,
            "3+ consecutive failed password attempts from Tor exit node 185.220.101.45 within 4 minutes; account auto-locked.",
            "185.220.101.45",
            "Frankfurt, DE",
            "investigating",
            "admin",
            None,
            ts(1, 3, 8),
        ),
        (
            inserted_log_ids[15],
            user_ids["diana"],
            "diana",
            "Impossible Travel",
            "critical",
            82,
            "Login from Moscow, RU (91.214.124.77) just 18 minutes after a verified session in London, UK.",
            "91.214.124.77",
            "Moscow, RU",
            "open",
            "",
            None,
            ts(0, 6, 12),
        ),
        (
            inserted_log_ids[16],
            user_ids["alice"],
            "alice",
            "Untrusted IP & New Device",
            "high",
            64,
            "Authenticated from unrecognized IP 203.0.113.89 (Singapore, SG) on a previously unseen Windows 10 device.",
            "203.0.113.89",
            "Singapore, SG",
            "open",
            "",
            None,
            ts(0, 4, 20),
        ),
        (
            inserted_log_ids[20],
            None,
            "root-adm",
            "Privileged Account Enumeration",
            "high",
            70,
            "Automated probe targeting non-existent privileged account 'root-adm' from 45.155.205.91.",
            "45.155.205.91",
            "Bucharest, RO",
            "resolved",
            "bob",
            ts(0, 0, 20),
            ts(0, 0, 35),
        ),
    ]

    suspicious_ids = []
    for row in suspicious_seed:
        cur = conn.execute(
            """
            INSERT INTO suspicious_activities (
                log_id, user_id, username, rule_name, severity, risk_score,
                description, ip_address, location, status, resolved_by, resolved_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            row,
        )
        suspicious_ids.append(cur.lastrowid)

    alerts_seed = [
        (
            suspicious_ids[0],
            user_ids["charlie"],
            "Critical: Brute Force Blocked on charlie",
            "Account 'charlie' was automatically locked after repeated failed attempts from 185.220.101.45 (Frankfurt, DE).",
            "critical",
            "in_app",
            0,
            "active",
            ts(1, 3, 8),
        ),
        (
            suspicious_ids[1],
            user_ids["diana"],
            "Critical: Impossible Travel for diana",
            "Rapid geo-location jump detected from London, UK to Moscow, RU (91.214.124.77) in 18 minutes.",
            "critical",
            "email",
            0,
            "active",
            ts(0, 6, 12),
        ),
        (
            suspicious_ids[2],
            user_ids["alice"],
            "High: Untrusted IP Sign-in for alice",
            "New device login from Singapore, SG (203.0.113.89) exceeded the high-risk threshold (score 64).",
            "high",
            "in_app",
            0,
            "active",
            ts(0, 4, 20),
        ),
        (
            suspicious_ids[3],
            None,
            "High: Enumeration Probe (root-adm)",
            "Automated Python-urllib probe blocked from 45.155.205.91 (Bucharest, RO).",
            "high",
            "webhook",
            1,
            "acknowledged",
            ts(0, 0, 35),
        ),
    ]

    conn.executemany(
        """
        INSERT INTO alerts (
            suspicious_id, user_id, title, message, severity, channel, is_read, status, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        alerts_seed,
    )
