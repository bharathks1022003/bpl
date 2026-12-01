from flask import Blueprint, jsonify, render_template, request
from database.db import get_db
from routes.auth import login_required, role_required
from services.activity_logger import log_login_attempt
from services.report_service import get_report_summary

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/dashboard")
@login_required
@role_required("admin", "analyst")
def index():
    db = get_db()
    summary = get_report_summary(db, days=7)

    kpi = db.execute(
        """
        SELECT
            (SELECT COUNT(*) FROM users) AS total_users,
            (SELECT COUNT(*) FROM users WHERE status = 'locked') AS locked_users,
            (SELECT COUNT(*) FROM login_logs) AS total_logs,
            (SELECT COUNT(*) FROM login_logs WHERE status = 'success') AS success_logs,
            (SELECT COUNT(*) FROM login_logs WHERE status IN ('failed', 'blocked')) AS failed_logs,
            (SELECT COUNT(*) FROM suspicious_activities WHERE status IN ('open', 'investigating')) AS open_threats,
            (SELECT COUNT(*) FROM alerts WHERE is_read = 0 AND status = 'active') AS unread_alerts
        """
    ).fetchone()

    recent_logs = db.execute(
        "SELECT * FROM login_logs ORDER BY created_at DESC LIMIT 8"
    ).fetchall()

    recent_suspicious = db.execute(
        "SELECT * FROM suspicious_activities ORDER BY created_at DESC LIMIT 5"
    ).fetchall()

    recent_alerts = db.execute(
        "SELECT * FROM alerts WHERE status = 'active' ORDER BY created_at DESC LIMIT 5"
    ).fetchall()

    all_users = db.execute(
        "SELECT username, full_name FROM users ORDER BY username ASC"
    ).fetchall()

    return render_template(
        "dashboard.html",
        kpi=kpi,
        summary=summary,
        recent_logs=recent_logs,
        recent_suspicious=recent_suspicious,
        recent_alerts=recent_alerts,
        all_users=all_users,
    )


@dashboard_bp.route("/api/dashboard-stats")
@login_required
@role_required("admin", "analyst")
def api_dashboard_stats():
    db = get_db()
    days = int(request.args.get("days", 7))
    summary = get_report_summary(db, days=days)
    return jsonify(summary)


@dashboard_bp.route("/api/simulate-login", methods=["POST"])
@login_required
@role_required("admin", "analyst")
def api_simulate_login():
    """Allow SOC admins to simulate a cloud login event to test real-time detection."""
    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "alice").strip()
    ip_address = (data.get("ip_address") or "185.220.101.99").strip()
    location = (data.get("location") or "Tokyo, JP").strip()
    country_code = (data.get("country_code") or "JP").strip().upper()
    status = (data.get("status") or "success").strip()
    device = (data.get("device") or "Simulated Cloud Host").strip()
    browser = (data.get("browser") or "Chrome 131").strip()
    os_name = (data.get("os") or "Linux").strip()
    failure_reason = "Simulated credential mismatch" if status == "failed" else ""

    db = get_db()
    result = log_login_attempt(
        db,
        username=username,
        ip_address=ip_address,
        status=status,
        location=location,
        country_code=country_code,
        device=device,
        browser=browser,
        os_name=os_name,
        failure_reason=failure_reason,
        auth_method="sso_mfa" if status == "success" else "password",
    )
    return jsonify({"ok": True, "result": result})
