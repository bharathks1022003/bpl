from flask import Blueprint, Response, jsonify, render_template, request
from database.db import get_db
from routes.auth import login_required, role_required
from services.report_service import export_logs_csv, get_report_summary

reports_bp = Blueprint("reports", __name__, url_prefix="/reports")


@reports_bp.route("/")
@login_required
@role_required("admin", "analyst")
def view_reports():
    db = get_db()
    days = request.args.get("days", 7, type=int)
    if days not in (7, 14, 30, 90):
        days = 7
    summary = get_report_summary(db, days=days)
    return render_template("reports.html", summary=summary, days=days)


@reports_bp.route("/export/csv")
@login_required
@role_required("admin", "analyst")
def export_csv():
    db = get_db()
    days = request.args.get("days", 30, type=int)
    csv_data = export_logs_csv(db, days=days)
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=cloud_login_audit_{days}d.csv"
        },
    )


@reports_bp.route("/export/json")
@login_required
@role_required("admin", "analyst")
def export_json():
    db = get_db()
    days = request.args.get("days", 30, type=int)
    summary = get_report_summary(db, days=days)
    return jsonify(summary)
