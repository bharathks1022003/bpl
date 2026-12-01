from flask import Blueprint, flash, redirect, render_template, request, url_for
from database.db import get_db
from routes.auth import login_required, role_required
from services.alert_service import mark_all_read, update_alert_status

alerts_bp = Blueprint("alerts", __name__, url_prefix="/alerts")


@alerts_bp.route("/", methods=["GET", "POST"])
@login_required
@role_required("admin", "analyst")
def list_alerts():
    db = get_db()

    if request.method == "POST":
        action = request.form.get("action")
        if action == "mark_all_read":
            mark_all_read(db)
            flash("All active alerts marked as read.", "success")
        else:
            alert_id = request.form.get("alert_id", type=int)
            if alert_id and action in ("read", "acknowledge", "dismiss"):
                update_alert_status(db, alert_id, action)
                flash(f"Alert #{alert_id} updated ({action}).", "info")
        return redirect(url_for("alerts.list_alerts"))

    severity = request.args.get("severity", "all")
    status = request.args.get("status", "all")

    query = "SELECT * FROM alerts WHERE 1=1"
    params = []
    if severity in ("low", "medium", "high", "critical"):
        query += " AND severity = ?"
        params.append(severity)
    if status in ("active", "acknowledged", "dismissed"):
        query += " AND status = ?"
        params.append(status)
    query += " ORDER BY created_at DESC"

    alerts = db.execute(query, params).fetchall()
    return render_template(
        "alerts.html",
        alerts=alerts,
        severity=severity,
        status=status,
    )
