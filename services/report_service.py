import csv
import io
from datetime import datetime, timedelta


def get_report_summary(db, days=7):
    """Aggregate login telemetry, suspicious findings, and risk trends over N days."""
    cutoff = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")

    totals = db.execute(
        """
        SELECT
            COUNT(*) AS total_logins,
            SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END) AS success_count,
            SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed_count,
            SUM(CASE WHEN status = 'blocked' THEN 1 ELSE 0 END) AS blocked_count,
            SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious_count,
            ROUND(AVG(risk_score), 1) AS avg_risk
        FROM login_logs
        WHERE created_at >= ?
        """,
        (cutoff,),
    ).fetchone()

    daily_series = db.execute(
        """
        SELECT
            substr(created_at, 1, 10) AS day,
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'success' THEN 1 ELSE 0 END) AS success,
            SUM(CASE WHEN status IN ('failed', 'blocked') THEN 1 ELSE 0 END) AS failed,
            SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious
        FROM login_logs
        WHERE created_at >= ?
        GROUP BY substr(created_at, 1, 10)
        ORDER BY day ASC
        """,
        (cutoff,),
    ).fetchall()

    top_risky_users = db.execute(
        """
        SELECT
            username,
            COUNT(*) AS attempts,
            SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious_events,
            MAX(risk_score) AS max_risk,
            ROUND(AVG(risk_score), 1) AS avg_risk
        FROM login_logs
        WHERE created_at >= ?
        GROUP BY username
        ORDER BY suspicious_events DESC, max_risk DESC
        LIMIT 8
        """,
        (cutoff,),
    ).fetchall()

    top_locations = db.execute(
        """
        SELECT
            location,
            country_code,
            COUNT(*) AS count,
            SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious_count
        FROM login_logs
        WHERE created_at >= ?
        GROUP BY location, country_code
        ORDER BY count DESC
        LIMIT 8
        """,
        (cutoff,),
    ).fetchall()

    rule_breakdown = db.execute(
        """
        SELECT rule_name, severity, COUNT(*) AS count
        FROM suspicious_activities
        WHERE created_at >= ?
        GROUP BY rule_name, severity
        ORDER BY count DESC
        """,
        (cutoff,),
    ).fetchall()

    return {
        "days": days,
        "totals": dict(totals) if totals else {},
        "daily_series": [dict(r) for r in daily_series],
        "top_risky_users": [dict(r) for r in top_risky_users],
        "top_locations": [dict(r) for r in top_locations],
        "rule_breakdown": [dict(r) for r in rule_breakdown],
    }


def export_logs_csv(db, days=30):
    """Generate a CSV string of login logs for the specified period."""
    cutoff = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    rows = db.execute(
        """
        SELECT id, username, ip_address, location, country_code, device, browser,
               os, status, failure_reason, risk_score, is_suspicious, auth_method, created_at
        FROM login_logs
        WHERE created_at >= ?
        ORDER BY created_at DESC
        """,
        (cutoff,),
    ).fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "ID",
            "Username",
            "IP Address",
            "Location",
            "Country",
            "Device",
            "Browser",
            "OS",
            "Status",
            "Failure Reason",
            "Risk Score",
            "Suspicious",
            "Auth Method",
            "Timestamp (UTC)",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                r["id"],
                r["username"],
                r["ip_address"],
                r["location"],
                r["country_code"],
                r["device"],
                r["browser"],
                r["os"],
                r["status"],
                r["failure_reason"],
                r["risk_score"],
                "Yes" if r["is_suspicious"] else "No",
                r["auth_method"],
                r["created_at"],
            ]
        )
    return output.getvalue()
