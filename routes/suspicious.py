from datetime import datetime
from flask import Blueprint, flash, g, redirect, render_template, request, url_for
from database.db import get_db
from routes.auth import login_required, role_required

suspicious_bp = Blueprint("suspicious", __name__, url_prefix="/suspicious")


@suspicious_bp.route("/", methods=["GET", "POST"])
@login_required
@role_required("admin", "analyst")
def list_suspicious():
    db = get_db()

    if request.method == "POST":
        item_id = request.form.get("suspicious_id", type=int)
        new_status = request.form.get("status", "investigating")
        lock_user = request.form.get("lock_user") == "1"

        if item_id and new_status in ("open", "investigating", "resolved", "false_positive"):
            resolved_at = (
                datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
                if new_status in ("resolved", "false_positive")
                else None
            )
            db.execute(
                """
                UPDATE suspicious_activities
                SET status = ?, resolved_by = ?, resolved_at = ?
                WHERE id = ?
                """,
                (new_status, g.user["username"], resolved_at, item_id),
            )
            if lock_user:
                sus = db.execute(
                    "SELECT user_id FROM suspicious_activities WHERE id = ?", (item_id,)
                ).fetchone()
                if sus and sus["user_id"]:
                    db.execute("UPDATE users SET status = 'locked' WHERE id = ?", (sus["user_id"],))
            db.commit()
            flash(f"Incident #{item_id} updated to '{new_status}'.", "success")

        return redirect(url_for("suspicious.list_suspicious"))

    severity = request.args.get("severity", "all")
    status = request.args.get("status", "all")

    query = """
        SELECT s.*, l.device, l.browser, l.os, l.auth_method
        FROM suspicious_activities s
        LEFT JOIN login_logs l ON s.log_id = l.id
        WHERE 1=1
    """
    params = []
    if severity in ("low", "medium", "high", "critical"):
        query += " AND s.severity = ?"
        params.append(severity)
    if status in ("open", "investigating", "resolved", "false_positive"):
        query += " AND s.status = ?"
        params.append(status)

    query += " ORDER BY s.created_at DESC"
    incidents = db.execute(query, params).fetchall()

    counts = db.execute(
        """
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS open_count,
            SUM(CASE WHEN status = 'investigating' THEN 1 ELSE 0 END) AS investigating_count,
            SUM(CASE WHEN severity = 'critical' AND status IN ('open', 'investigating') THEN 1 ELSE 0 END) AS critical_open
        FROM suspicious_activities
        """
    ).fetchone()

    return render_template(
        "suspicious.html",
        incidents=incidents,
        counts=counts,
        severity=severity,
        status=status,
    )
