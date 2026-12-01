from functools import wraps
from flask import (
    Blueprint,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from database.db import get_db
from services.activity_logger import log_login_attempt

auth_bp = Blueprint("auth", __name__)


def login_required(view):
    """Redirect unauthenticated requests to the login page."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please sign in to access CloudGuard IAM Monitor.", "warning")
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


def role_required(*roles):
    """Restrict access to users holding one of the specified roles."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("auth.login"))
            if g.user["role"] not in roles:
                flash("You do not have permission to access that administrative page.", "danger")
                return redirect(url_for("auth.login_history"))
            return view(*args, **kwargs)

        return wrapped

    return decorator


@auth_bp.before_app_request
def load_logged_in_user():
    """Load current user into g.user for each request."""
    user_id = session.get("user_id")
    if user_id is None:
        g.user = None
    else:
        db = get_db()
        g.user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if g.user is None:
            session.clear()


@auth_bp.route("/")
def index():
    if g.user is None:
        return redirect(url_for("auth.login"))
    if g.user["role"] in ("admin", "analyst"):
        return redirect(url_for("dashboard.index"))
    return redirect(url_for("auth.login_history"))


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("auth.index"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        sim_location = request.form.get("location", "").strip() or "San Francisco, US"
        sim_country = request.form.get("country_code", "").strip().upper() or "US"
        sim_ip = request.form.get("simulated_ip", "").strip()
        ip_address = sim_ip or request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1")
        user_agent = request.headers.get("User-Agent", "")

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

        if user is None:
            log_login_attempt(
                db,
                username=username or "unknown",
                ip_address=ip_address,
                status="failed",
                location=sim_location,
                country_code=sim_country,
                user_agent=user_agent,
                failure_reason="Unknown username",
            )
            flash("Invalid username or password.", "danger")
            return render_template("login.html")

        if user["status"] != "active":
            log_login_attempt(
                db,
                username=username,
                ip_address=ip_address,
                status="blocked",
                location=sim_location,
                country_code=sim_country,
                user_agent=user_agent,
                failure_reason=f"Account is {user['status']}",
            )
            flash(f"Account '{username}' is currently {user['status']}. Contact an administrator.", "danger")
            return render_template("login.html")

        if not check_password_hash(user["password_hash"], password):
            result = log_login_attempt(
                db,
                username=username,
                ip_address=ip_address,
                status="failed",
                location=sim_location,
                country_code=sim_country,
                user_agent=user_agent,
                failure_reason="Invalid password",
            )
            if result["account_locked"]:
                flash(
                    "Multiple failed login attempts detected. Your account has been automatically locked.",
                    "danger",
                )
            else:
                flash("Invalid username or password.", "danger")
            return render_template("login.html")

        # Successful authentication
        auth_method = "mfa" if user["mfa_enabled"] else "password"
        result = log_login_attempt(
            db,
            username=username,
            ip_address=ip_address,
            status="success",
            location=sim_location,
            country_code=sim_country,
            user_agent=user_agent,
            auth_method=auth_method,
        )

        session.clear()
        session["user_id"] = user["id"]
        session["login_ip"] = ip_address
        session["login_location"] = sim_location

        if result["is_suspicious"]:
            flash(
                f"Signed in, but security telemetry flagged unusual activity (Risk Score: {result['risk_score']}).",
                "warning",
            )
        else:
            flash(f"Welcome back, {user['full_name']}.", "success")

        if user["role"] in ("admin", "analyst"):
            return redirect(url_for("dashboard.index"))
        return redirect(url_for("auth.login_history"))

    return render_template("login.html")


@auth_bp.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out securely.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/login-history")
@login_required
def login_history():
    db = get_db()
    status_filter = request.args.get("status", "all")
    query = """
        SELECT * FROM login_logs
        WHERE username = ?
    """
    params = [g.user["username"]]
    if status_filter in ("success", "failed", "blocked"):
        query += " AND status = ?"
        params.append(status_filter)
    query += " ORDER BY created_at DESC LIMIT 50"

    logs = db.execute(query, params).fetchall()
    stats = db.execute(
        """
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END) AS success_count,
            SUM(CASE WHEN status IN ('failed', 'blocked') THEN 1 ELSE 0 END) AS failed_count,
            SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious_count
        FROM login_logs WHERE username = ?
        """,
        (g.user["username"],),
    ).fetchone()

    return render_template(
        "login_history.html",
        logs=logs,
        stats=stats,
        status_filter=status_filter,
    )


@auth_bp.route("/account-security", methods=["GET", "POST"])
@login_required
def account_security():
    db = get_db()
    if request.method == "POST":
        action = request.form.get("action")

        if action == "toggle_mfa":
            new_mfa = 0 if g.user["mfa_enabled"] else 1
            db.execute("UPDATE users SET mfa_enabled = ? WHERE id = ?", (new_mfa, g.user["id"]))
            db.commit()
            flash(
                "Multi-Factor Authentication enabled." if new_mfa else "Multi-Factor Authentication disabled.",
                "success" if new_mfa else "warning",
            )
        elif action == "update_trusted_ips":
            trusted_ips = request.form.get("trusted_ips", "").strip()
            cleaned = ",".join(ip.strip() for ip in trusted_ips.split(",") if ip.strip())
            db.execute("UPDATE users SET trusted_ips = ? WHERE id = ?", (cleaned, g.user["id"]))
            db.commit()
            flash("Trusted IP allowlist updated.", "success")
        elif action == "change_password":
            current_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            confirm_pw = request.form.get("confirm_password", "")
            if not check_password_hash(g.user["password_hash"], current_pw):
                flash("Current password is incorrect.", "danger")
            elif len(new_pw) < 8:
                flash("New password must be at least 8 characters.", "danger")
            elif new_pw != confirm_pw:
                flash("New passwords do not match.", "danger")
            else:
                db.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (generate_password_hash(new_pw), g.user["id"]),
                )
                db.commit()
                flash("Password updated successfully.", "success")

        return redirect(url_for("auth.account_security"))

    trusted_list = [ip.strip() for ip in (g.user["trusted_ips"] or "").split(",") if ip.strip()]
    recent_alerts = db.execute(
        """
        SELECT * FROM alerts
        WHERE user_id = ?
        ORDER BY created_at DESC LIMIT 5
        """,
        (g.user["id"],),
    ).fetchall()

    return render_template(
        "account_security.html",
        trusted_list=trusted_list,
        recent_alerts=recent_alerts,
        current_ip=session.get("login_ip", request.remote_addr or "127.0.0.1"),
        current_location=session.get("login_location", "Local Network"),
    )
