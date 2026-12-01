from datetime import datetime
from flask import Blueprint, flash, redirect, render_template, request, url_for
from database.db import get_db
from routes.auth import login_required, role_required

settings_bp = Blueprint("settings", __name__, url_prefix="/settings")


@settings_bp.route("/", methods=["GET", "POST"])
@login_required
@role_required("admin")
def manage_settings():
    db = get_db()

    if request.method == "POST":
        keys = [
            "max_failed_attempts",
            "failed_window_minutes",
            "high_risk_threshold",
            "off_hours_start",
            "off_hours_end",
            "alert_email",
            "retention_days",
        ]
        now_str = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
        for k in keys:
            val = request.form.get(k, "").strip()
            if val:
                db.execute(
                    "UPDATE security_settings SET setting_value = ?, updated_at = ? WHERE setting_key = ?",
                    (val, now_str, k),
                )

        for toggle_key in ("auto_lock_on_brute_force", "impossible_travel_enabled"):
            val = "1" if request.form.get(toggle_key) == "on" else "0"
            db.execute(
                "UPDATE security_settings SET setting_value = ?, updated_at = ? WHERE setting_key = ?",
                (val, now_str, toggle_key),
            )

        db.commit()
        flash("Detection thresholds & SOC security policies saved.", "success")
        return redirect(url_for("settings.manage_settings"))

    rows = db.execute("SELECT * FROM security_settings ORDER BY id ASC").fetchall()
    settings_map = {r["setting_key"]: r["setting_value"] for r in rows}
    return render_template("settings.html", settings_rows=rows, settings=settings_map)
