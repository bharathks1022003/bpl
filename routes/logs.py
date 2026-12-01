from flask import Blueprint, jsonify, render_template, request
from database.db import get_db
from routes.auth import login_required, role_required

logs_bp = Blueprint("logs", __name__, url_prefix="/logs")


def _query_logs(db, *, search="", status="all", suspicious_only=False, limit=100):
    query = "SELECT * FROM login_logs WHERE 1=1"
    params = []
    if search:
        query += " AND (username LIKE ? OR ip_address LIKE ? OR location LIKE ? OR device LIKE ?)"
        term = f"%{search}%"
        params.extend([term, term, term, term])
    if status in ("success", "failed", "blocked"):
        query += " AND status = ?"
        params.append(status)
    if suspicious_only:
        query += " AND is_suspicious = 1"
    query += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    return db.execute(query, params).fetchall()


@logs_bp.route("/")
@login_required
@role_required("admin", "analyst")
def view_logs():
    db = get_db()
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "all")
    suspicious_only = request.args.get("suspicious", "") == "1"

    logs = _query_logs(db, search=search, status=status, suspicious_only=suspicious_only, limit=150)
    return render_template(
        "login_logs.html",
        logs=logs,
        search=search,
        status=status,
        suspicious_only=suspicious_only,
    )


@logs_bp.route("/api")
@login_required
@role_required("admin", "analyst")
def api_logs():
    db = get_db()
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "all")
    suspicious_only = request.args.get("suspicious", "") == "1"
    logs = _query_logs(db, search=search, status=status, suspicious_only=suspicious_only, limit=150)
    return jsonify([dict(r) for r in logs])
