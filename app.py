from flask import Flask
from config import Config
from database.db import close_db, get_db, init_db
from routes.alerts import alerts_bp
from routes.auth import auth_bp
from routes.dashboard import dashboard_bp
from routes.logs import logs_bp
from routes.reports import reports_bp
from routes.settings import settings_bp
from routes.suspicious import suspicious_bp
from routes.users import users_bp
from services.alert_service import get_unread_alert_count


def create_app():
    """Application factory for Cloud Login Activity Monitoring."""
    app = Flask(__name__)
    app.config.from_object(Config)

    # Register teardown and initialize SQLite database + seed data
    app.teardown_appcontext(close_db)
    init_db(app)

    # Register route blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(logs_bp)
    app.register_blueprint(suspicious_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(settings_bp)

    @app.context_processor
    def inject_global_context():
        unread_alerts = 0
        open_incidents = 0
        try:
            db = get_db()
            unread_alerts = get_unread_alert_count(db)
            row = db.execute(
                "SELECT COUNT(*) FROM suspicious_activities WHERE status IN ('open', 'investigating')"
            ).fetchone()
            open_incidents = row[0] if row else 0
        except Exception:
            pass
        return {
            "app_name": app.config["APP_NAME"],
            "unread_alerts_count": unread_alerts,
            "open_incidents_count": open_incidents,
        }

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
