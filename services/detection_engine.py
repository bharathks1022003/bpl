from datetime import datetime, timedelta


def load_settings(db):
    """Fetch security settings from DB as a typed dictionary."""
    rows = db.execute("SELECT setting_key, setting_value FROM security_settings").fetchall()
    raw = {row["setting_key"]: row["setting_value"] for row in rows}
    return {
        "max_failed_attempts": int(raw.get("max_failed_attempts", 3)),
        "failed_window_minutes": int(raw.get("failed_window_minutes", 15)),
        "high_risk_threshold": int(raw.get("high_risk_threshold", 60)),
        "off_hours_start": int(raw.get("off_hours_start", 22)),
        "off_hours_end": int(raw.get("off_hours_end", 6)),
        "auto_lock_on_brute_force": raw.get("auto_lock_on_brute_force", "1") == "1",
        "impossible_travel_enabled": raw.get("impossible_travel_enabled", "1") == "1",
        "alert_email": raw.get("alert_email", "soc-alerts@cloudguard.local"),
        "retention_days": int(raw.get("retention_days", 90)),
    }


def _is_off_hours(hour_utc, start_hour, end_hour):
    """Check if an hour (0-23) falls within configured off-hours range."""
    if start_hour > end_hour:
        return hour_utc >= start_hour or hour_utc < end_hour
    return start_hour <= hour_utc < end_hour


def _severity_for_score(score):
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 35:
        return "medium"
    return "low"


def evaluate_login(db, *, user, username, ip_address, location, country_code, device, status, event_time=None):
    """
    Evaluate a login event against security rules and return:
      {
        "risk_score": int (0-100),
        "is_suspicious": bool,
        "findings": list[dict],
        "should_lock_user": bool,
        "high_risk_threshold": int
      }
    """
    settings = load_settings(db)
    now = event_time or datetime.utcnow()
    risk_score = 0
    findings = []
    should_lock_user = False

    # Rule 1: Failed login / Brute-force detection
    window_start = (now - timedelta(minutes=settings["failed_window_minutes"])).strftime("%Y-%m-%d %H:%M:%S")
    failed_count = db.execute(
        """
        SELECT COUNT(*) FROM login_logs
        WHERE (username = ? OR ip_address = ?)
          AND status IN ('failed', 'blocked')
          AND created_at >= ?
        """,
        (username, ip_address, window_start),
    ).fetchone()[0]

    total_failed = failed_count + (1 if status in ("failed", "blocked") else 0)
    if total_failed >= settings["max_failed_attempts"]:
        risk_score += 45
        findings.append(
            {
                "rule_name": "Brute Force Attack",
                "severity": "critical",
                "description": (
                    f"{total_failed} failed/blocked attempts for '{username}' or IP {ip_address} "
                    f"within {settings['failed_window_minutes']} minutes."
                ),
            }
        )
        if settings["auto_lock_on_brute_force"] and user is not None:
            should_lock_user = True
    elif status == "failed":
        risk_score += 18

    # Rule 2: Unknown username probe
    if user is None:
        risk_score += 35
        findings.append(
            {
                "rule_name": "Unknown Account Enumeration",
                "severity": "high",
                "description": f"Login attempt for non-existent cloud identity '{username}' from {ip_address} ({location}).",
            }
        )

    # Rule 3: Untrusted IP address
    if user is not None:
        trusted_ips = [ip.strip() for ip in (user["trusted_ips"] or "").split(",") if ip.strip()]
        seen_before = db.execute(
            "SELECT 1 FROM login_logs WHERE username = ? AND ip_address = ? AND status = 'success' LIMIT 1",
            (username, ip_address),
        ).fetchone()
        if ip_address not in trusted_ips and seen_before is None and ip_address not in ("127.0.0.1", "::1"):
            risk_score += 25
            findings.append(
                {
                    "rule_name": "Untrusted IP Access",
                    "severity": "medium",
                    "description": f"Login from unrecognized IP {ip_address} ({location}) not in trusted IP allowlist.",
                }
            )

        # Rule 4: Impossible Travel (different country within 2 hours of a successful login)
        if settings["impossible_travel_enabled"] and country_code and country_code != "XX":
            two_hours_ago = (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
            recent_geo = db.execute(
                """
                SELECT country_code, location, ip_address, created_at
                FROM login_logs
                WHERE username = ? AND status = 'success'
                  AND country_code != 'XX' AND country_code != ?
                  AND created_at >= ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (username, country_code, two_hours_ago),
            ).fetchone()
            if recent_geo is not None:
                risk_score += 50
                findings.append(
                    {
                        "rule_name": "Impossible Travel",
                        "severity": "critical",
                        "description": (
                            f"Rapid country change for '{username}': {recent_geo['location']} "
                            f"({recent_geo['country_code']}) -> {location} ({country_code}) under 2 hours."
                        ),
                    }
                )

        # Rule 5: New Device fingerprint
        seen_device = db.execute(
            "SELECT 1 FROM login_logs WHERE username = ? AND device = ? AND status = 'success' LIMIT 1",
            (username, device),
        ).fetchone()
        if seen_device is None and device and device != "Unknown Device":
            risk_score += 15
            findings.append(
                {
                    "rule_name": "New Device Fingerprint",
                    "severity": "low",
                    "description": f"First-time authentication observed from device '{device}' for user '{username}'.",
                }
            )

    # Rule 6: Off-hours login check
    if _is_off_hours(now.hour, settings["off_hours_start"], settings["off_hours_end"]):
        risk_score += 20
        findings.append(
            {
                "rule_name": "Off-Hours Cloud Access",
                "severity": "medium",
                "description": (
                    f"Login occurred at {now.strftime('%H:%M')} UTC outside policy hours "
                    f"({settings['off_hours_end']:02d}:00-{settings['off_hours_start']:02d}:00 UTC)."
                ),
            }
        )

    risk_score = min(100, risk_score)
    is_suspicious = risk_score >= 40 or any(f["severity"] in ("high", "critical") for f in findings)

    # Adjust finding severities if overall risk score is elevated
    overall_severity = _severity_for_score(risk_score)
    for f in findings:
        if f["severity"] == "low" and overall_severity in ("high", "critical"):
            f["severity"] = "medium"

    return {
        "risk_score": risk_score,
        "is_suspicious": is_suspicious,
        "findings": findings,
        "should_lock_user": should_lock_user,
        "high_risk_threshold": settings["high_risk_threshold"],
        "overall_severity": overall_severity,
    }
