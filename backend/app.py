import os
import socket
import psycopg2
from flask import Flask, jsonify
from flask_cors import CORS
from blueprints.alerts import alerts_bp
from blueprints.detections import detections_bp
from blueprints.traffic import traffic_bp
from blueprints.auth import auth_bp
from blueprints.stats import stats_bp
from blueprints.config import config_bp
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from extensions import limiter

app = Flask(__name__)
CORS(app)
DB_URL = os.environ["DATABASE_URL"]
KAFKA_HOST = os.getenv("KAFKA_HOST", "kafka")
KAFKA_PORT = int(os.getenv("KAFKA_PORT", 9092))
FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")
CORS(app, origins=[FRONTEND_ORIGIN, "http://localhost:3000"])
limiter.init_app(app)
app.config["MAX_CONTENT_LENGTH"] = 1 * 1024 * 1024  # 1 MB limit

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["120 per minute"],
    storage_uri="memory://"
)

def parse_pagination(args, default_limit=50, max_limit=500):
    try:
        limit = int(args.get("limit", default_limit))
        offset = int(args.get("offset", 0))
    except (ValueError, TypeError):
        raise ValueError("Parameters 'limit' and 'offset' must be valid integers.")

    if limit < 1 or limit > max_limit:
        raise ValueError(f"'limit' must be between 1 and {max_limit}.")
    if offset < 0:
        raise ValueError("'offset' must be >= 0.")
    return limit, offset

def check_kafka(host, port, timeout=2):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "healthy"
    except OSError:
        return "unhealthy"

@app.errorhandler(ValueError)
def handle_validation_error(err):
    return {"error": str(err)}, 400

@app.route("/health", methods=["GET"])
def health():
    db_status = "healthy"
    try:
        conn = psycopg2.connect(DB_URL)
        conn.close()
    except Exception as e:
        db_status = f"unhealthy: {str(e)}"

    kafka_status = check_kafka(KAFKA_HOST, KAFKA_PORT)
    is_ok = db_status == "healthy" and kafka_status == "healthy"

    return jsonify({
        "status": "healthy" if is_ok else "degraded",
        "database": db_status,
        "kafka": kafka_status
    }), (200 if is_ok else 503)

# Register blueprints at module scope
app.register_blueprint(alerts_bp)
app.register_blueprint(detections_bp)
app.register_blueprint(traffic_bp)
app.register_blueprint(auth_bp)
app.register_blueprint(stats_bp)
app.register_blueprint(config_bp)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)