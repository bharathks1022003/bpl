def create_alert(db, *, suspicious_id=None, user_id=None, title, message, severity="medium", channel="in_app"):
    """Insert a new alert record and return its ID."""
    cur = db.execute(
        """
        INSERT INTO alerts (suspicious_id, user_id, title, message, severity, channel, is_read, status)
        VALUES (?, ?, ?, ?, ?, ?, 0, 'active')
        """,
        (suspicious_id, user_id, title, message, severity, channel),
    )
    return cur.lastrowid


def get_unread_alert_count(db):
    """Return total unread active alerts for badge display."""
    row = db.execute(
        "SELECT COUNT(*) FROM alerts WHERE is_read = 0 AND status = 'active'"
    ).fetchone()
    return row[0] if row else 0


def update_alert_status(db, alert_id, action):
    """Apply an action (read, acknowledge, dismiss) to a single alert."""
    if action == "read":
        db.execute("UPDATE alerts SET is_read = 1 WHERE id = ?", (alert_id,))
    elif action == "acknowledge":
        db.execute(
            "UPDATE alerts SET is_read = 1, status = 'acknowledged' WHERE id = ?",
            (alert_id,),
        )
    elif action == "dismiss":
        db.execute(
            "UPDATE alerts SET is_read = 1, status = 'dismissed' WHERE id = ?",
            (alert_id,),
        )
    db.commit()


def mark_all_read(db):
    """Mark all active alerts as read."""
    db.execute("UPDATE alerts SET is_read = 1 WHERE is_read = 0")
    db.commit()
