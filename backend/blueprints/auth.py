import hmac
import os
from functools import wraps
from extensions import limiter
from flask import Blueprint, jsonify, request
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')

# One administrator account. The password and the signing key come from .env.
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
SECRET_KEY = os.environ.get("SECRET_KEY", "")
TOKEN_MAX_AGE = 8 * 60 * 60   # seconds a login stays valid

_serializer = URLSafeTimedSerializer(SECRET_KEY, salt="netguard-admin-login")


def _make_token():
    return _serializer.dumps({"username": ADMIN_USERNAME})


def current_user():
    """Username from a valid 'Authorization: Bearer <token>' header, or None."""
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer ") or not SECRET_KEY:
        return None
    try:
        data = _serializer.loads(header[len("Bearer "):].strip(), max_age=TOKEN_MAX_AGE)
    except (BadSignature, SignatureExpired):   # forged, damaged or expired
        return None
    return data.get("username") if isinstance(data, dict) else None


SERVICE_TOKEN = os.environ.get("DETECTOR_API_TOKEN", "")


def is_service_request():
    header = request.headers.get("Authorization", "")
    return (bool(SERVICE_TOKEN) and header.startswith("Bearer ")
            and hmac.compare_digest(header[len("Bearer "):].strip(), SERVICE_TOKEN))


def require_admin_or_service(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() != ADMIN_USERNAME and not is_service_request():
            return jsonify({"error": "Login required"}), 401
        return view(*args, **kwargs)
    return wrapper


def require_admin(view):
    """Route decorator: answer 401 unless the request carries a valid admin token."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() != ADMIN_USERNAME:
            return jsonify({"error": "Login required"}), 401
        return view(*args, **kwargs)
    return wrapper


@auth_bp.route('/login', methods=['POST'])
@limiter.limit("5 per minute")
def login():
    data = request.get_json(silent=True)
    if not isinstance(data, dict) or not isinstance(data.get("username"), str) \
            or not isinstance(data.get("password"), str):
        return jsonify({"error": "username and password are required"}), 400

    # compare_digest takes the same time for every wrong password
    valid = (bool(ADMIN_PASSWORD) and bool(SECRET_KEY)
             and hmac.compare_digest(data["username"], ADMIN_USERNAME)
             and hmac.compare_digest(data["password"], ADMIN_PASSWORD))
    if not valid:
        return jsonify({"error": "Invalid username or password"}), 401

    return jsonify({"token": _make_token(), "username": ADMIN_USERNAME, "expiresIn": TOKEN_MAX_AGE})


@auth_bp.route('/me', methods=['GET'])
def me():
    user = current_user()
    if user is None:
        return jsonify({"error": "Login required"}), 401
    return jsonify({"username": user})
