from datetime import datetime
from services.alert_service import create_alert
from services.detection_engine import evaluate_login


def parse_user_agent(ua_string):
    """Lightweight parser extracting device, browser, and OS from User-Agent."""
    ua = ua_string or ""
    if "Windows" in ua:
        os_name = "Windows 11"
    elif "Mac OS" in ua or "Macintosh" in ua:
        os_name = "macOS"
    elif "Android" in ua:
        os_name = "Android"
    elif "iPhone" in ua or "iPad" in ua:
        os_name = "iOS"
    elif "Linux" in ua:
        os_name = "Linux"
    else:
        os_name = "Cloud CLI / API"

    if "Edg/" in ua:
        browser = "Edge"
    elif "Chrome/" in ua:
        browser = "Chrome"
    elif "Firefox/" in ua:
        browser = "Firefox"
    elif "Safari/" in ua:
        browser = "Safari"
    elif "curl" in ua.lower():
        browser = "curl"
    elif "python" in ua.lower():
        browser = "Python Client"
    else:
        browser = "Web Browser"

    if "Mobile" in ua or "Android" in ua or "iPhone" in ua:
        device = "Mobile Device"
    elif "curl" in ua.lower() or "python" in ua.lower():
        device = "Automated CLI Host"
    else:
        device = f"{os_name} Workstation"

    return device, browser, os_name


def log_login_attempt(
    db,
    *,
    username,
    ip_address,
    status,
    location="Local Network",
    country_code="US",
    device=None,
    browser=None,
    os_name=None,
    user_agent="",
    failure_reason="",
    auth_method="password",
):
    """
    Record a cloud login event, run anomaly detection, persist suspicious findings,
    lock user if policy requires, and dispatch alerts.
    Returns a summary dict with log_id, risk_score, is_suspicious, and findings.
    """
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    user_id = user["id"] if user else None

    if not device or not browser or not os_name:
        parsed_device, parsed_browser, parsed_os = parse_user_agent(user_agent)
        device = device or parsed_device
        browser = browser or parsed_browser
        os_name = os_name or parsed_os

    now_dt = datetime.utcnow()
    now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")

    evaluation = evaluate_login(
        db,
        user=user,
        username=username,
        ip_address=ip_address,
        location=location,
        country_code=country_code,
        device=device,
        status=status,
        event_time=now_dt,
    )

    effective_status = status
    effective_reason = failure_reason
    if evaluation["should_lock_user"] and user is not None:
        db.execute("UPDATE users SET status = 'locked' WHERE id = ?", (user["id"],))
        effective_status = "blocked"
        effective_reason = effective_reason or "Account auto-locked due to brute force threshold"

    if effective_status == "success" and user is not None:
        db.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_str, user["id"]))

    cur = db.execute(
        """
        INSERT INTO login_logs (
            user_id, username, ip_address, location, country_code,
            device, browser, os, status, failure_reason,
            risk_score, is_suspicious, auth_method, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            username,
            ip_address,
            location,
            country_code,
            device,
            browser,
            os_name,
            effective_status,
            effective_reason,
            evaluation["risk_score"],
            1 if evaluation["is_suspicious"] else 0,
            auth_method,
            now_str,
        ),
    )
    log_id = cur.lastrowid

    if evaluation["is_suspicious"]:
        primary_rule = (
            evaluation["findings"][0]["rule_name"]
            if evaluation["findings"]
            else "Elevated Risk Score"
        )
        combined_desc = " | ".join(f["description"] for f in evaluation["findings"]) or (
            f"Anomalous login score {evaluation['risk_score']} detected for '{username}'."
        )
        severity = evaluation["overall_severity"]

        sus_cur = db.execute(
            """
            INSERT INTO suspicious_activities (
                log_id, user_id, username, rule_name, severity, risk_score,
                description, ip_address, location, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?)
            """,
            (
                log_id,
                user_id,
                username,
                primary_rule,
                severity,
                evaluation["risk_score"],
                combined_desc,
                ip_address,
                location,
                now_str,
            ),
        )
        suspicious_id = sus_cur.lastrowid

        if evaluation["risk_score"] >= evaluation["high_risk_threshold"] or severity in ("high", "critical"):
            create_alert(
                db,
                suspicious_id=suspicious_id,
                user_id=user_id,
                title=f"{severity.capitalize()}: {primary_rule} ({username})",
                message=combined_desc,
                severity=severity,
                channel="in_app",
            )

    db.commit()
    return {
        "log_id": log_id,
        "risk_score": evaluation["risk_score"],
        "is_suspicious": evaluation["is_suspicious"],
        "findings": evaluation["findings"],
        "account_locked": evaluation["should_lock_user"],
    }
