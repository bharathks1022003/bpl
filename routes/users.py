from flask import Blueprint, flash, redirect, render_template, request, url_for
from werkzeug.security import generate_password_hash

from database.db import get_db
from routes.auth import login_required, role_required

users_bp = Blueprint("users", __name__, url_prefix="/users")


@users_bp.route("/", methods=["GET", "POST"])
@login_required
@role_required("admin", "analyst")
def list_users():
    db = get_db()

    if request.method == "POST":
        action = request.form.get("action")

        if action == "create_user":
            username = request.form.get("username", "").strip().lower()
            email = request.form.get("email", "").strip().lower()
            full_name = request.form.get("full_name", "").strip()
            department = request.form.get("department", "Engineering").strip()
            role = request.form.get("role", "user").strip()
            password = request.form.get("password", "User@123")
            trusted_ips = request.form.get("trusted_ips", "").strip()
            mfa_enabled = 1 if request.form.get("mfa_enabled") == "on" else 0

            if not username or not email or not full_name:
                flash("Username, full name, and email are required.", "danger")
            else:
                try:
                    db.execute(
                        """
                        INSERT INTO users (
                            username, email, password_hash, full_name, role,
                            department, status, mfa_enabled, trusted_ips
                        ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, ?)
                        """,
                        (
                            username,
                            email,
                            generate_password_hash(password),
                            full_name,
                            role if role in ("admin", "analyst", "user") else "user",
                            department,
                            mfa_enabled,
                            trusted_ips,
                        ),
                    )
                    db.commit()
                    flash(f"Cloud identity '{username}' created.", "success")
                except Exception as exc:
                    flash(f"Could not create user: {exc}", "danger")

        elif action == "update_status":
            target_id = request.form.get("user_id", type=int)
            new_status = request.form.get("status", "active")
            if target_id and new_status in ("active", "locked", "suspended"):
                db.execute("UPDATE users SET status = ? WHERE id = ?", (new_status, target_id))
                db.commit()
                flash(f"User status updated to '{new_status}'.", "success")

        elif action == "toggle_mfa":
            target_id = request.form.get("user_id", type=int)
            if target_id:
                row = db.execute("SELECT mfa_enabled FROM users WHERE id = ?", (target_id,)).fetchone()
                if row:
                    db.execute(
                        "UPDATE users SET mfa_enabled = ? WHERE id = ?",
                        (0 if row["mfa_enabled"] else 1, target_id),
                    )
                    db.commit()
                    flash("User MFA setting updated.", "info")

        return redirect(url_for("users.list_users"))

    search = request.args.get("q", "").strip()
    role_filter = request.args.get("role", "all")
    status_filter = request.args.get("status", "all")

    query = """
        SELECT u.*,
            (SELECT COUNT(*) FROM login_logs l WHERE l.username = u.username) AS login_count,
            (SELECT COUNT(*) FROM suspicious_activities s WHERE s.username = u.username AND s.status IN ('open', 'investigating')) AS active_threats
        FROM users u
        WHERE 1=1
    """
    params = []
    if search:
        query += " AND (u.username LIKE ? OR u.full_name LIKE ? OR u.email LIKE ? OR u.department LIKE ?)"
        like_term = f"%{search}%"
        params.extend([like_term, like_term, like_term, like_term])
    if role_filter in ("admin", "analyst", "user"):
        query += " AND u.role = ?"
        params.append(role_filter)
    if status_filter in ("active", "locked", "suspended"):
        query += " AND u.status = ?"
        params.append(status_filter)

    query += " ORDER BY u.created_at DESC"
    users = db.execute(query, params).fetchall()

    return render_template(
        "users.html",
        users=users,
        search=search,
        role_filter=role_filter,
        status_filter=status_filter,
    )
