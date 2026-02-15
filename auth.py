"""
Authentication routes: registration, login, token refresh, and user profile.
Demonstrates: Password hashing, JWT tokens, input validation, rate limiting.
"""

import re
from flask import Blueprint, request, jsonify
from flask_jwt_extended import (
    create_access_token,
    create_refresh_token,
    jwt_required,
    get_jwt_identity,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from models import db, User

auth_bp = Blueprint("auth", __name__)


# ---------------------------------------------------------------------------
# Helper: Password Validation
# ---------------------------------------------------------------------------
def validate_password(password):
    """
    Enforce password requirements:
    - At least 8 characters
    - At least one uppercase letter
    - At least one lowercase letter
    - At least one digit
    - At least one special character
    """
    errors = []
    if len(password) < 8:
        errors.append("Password must be at least 8 characters long.")
    if not re.search(r"[A-Z]", password):
        errors.append("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Password must contain at least one lowercase letter.")
    if not re.search(r"\d", password):
        errors.append("Password must contain at least one digit.")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        errors.append("Password must contain at least one special character.")
    return errors


def validate_email(email):
    """Basic email format validation."""
    pattern = r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
    return re.match(pattern, email) is not None


def sanitize_input(text):
    """
    Basic input sanitization — strip leading/trailing whitespace
    and remove HTML tags to prevent XSS.
    """
    if not isinstance(text, str):
        return text
    text = text.strip()
    text = re.sub(r"<[^>]*>", "", text)  # Strip HTML tags
    return text


# ---------------------------------------------------------------------------
# POST /register — User Registration
# ---------------------------------------------------------------------------
@auth_bp.route("/register", methods=["POST"])
def register():
    """
    Register a new user.
    Expects JSON: { "username": str, "email": str, "password": str }
    """
    data = request.get_json()

    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    username = sanitize_input(data.get("username", ""))
    email = sanitize_input(data.get("email", ""))
    password = data.get("password", "")

    # --- Input validation ---
    if not username or not email or not password:
        return jsonify({"error": "Username, email, and password are required."}), 400

    if len(username) < 3 or len(username) > 80:
        return jsonify({"error": "Username must be between 3 and 80 characters."}), 400

    if not validate_email(email):
        return jsonify({"error": "Invalid email format."}), 400

    # --- Password strength validation ---
    password_errors = validate_password(password)
    if password_errors:
        return jsonify({"error": "Password does not meet requirements.", "details": password_errors}), 400

    # --- Check for existing users ---
    if User.query.filter_by(username=username).first():
        return jsonify({"error": "Username already exists."}), 409

    if User.query.filter_by(email=email).first():
        return jsonify({"error": "Email already registered."}), 409

    # --- Create user ---
    new_user = User(username=username, email=email)
    new_user.set_password(password)  # Hashes password with bcrypt

    db.session.add(new_user)
    db.session.commit()

    return jsonify({
        "message": "User registered successfully.",
        "user": new_user.to_dict(),
    }), 201


# ---------------------------------------------------------------------------
# POST /login — User Login (returns JWT tokens)
# ---------------------------------------------------------------------------
@auth_bp.route("/login", methods=["POST"])
def login():
    """
    Authenticate user and return JWT access + refresh tokens.
    Expects JSON: { "username": str, "password": str }
    """
    data = request.get_json()

    if not data:
        return jsonify({"error": "Request body must be JSON"}), 400

    username = sanitize_input(data.get("username", ""))
    password = data.get("password", "")

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    # Look up user
    user = User.query.filter_by(username=username).first()

    if not user or not user.check_password(password):
        # Generic message to avoid revealing whether username exists
        return jsonify({"error": "Invalid username or password."}), 401

    # Create JWT tokens — identity is the user id (as a string)
    access_token = create_access_token(identity=str(user.id))
    refresh_token = create_refresh_token(identity=str(user.id))

    return jsonify({
        "message": "Login successful.",
        "access_token": access_token,
        "refresh_token": refresh_token,
        "user": user.to_dict(),
    }), 200


# ---------------------------------------------------------------------------
# POST /refresh — Token Refresh
# ---------------------------------------------------------------------------
@auth_bp.route("/refresh", methods=["POST"])
@jwt_required(refresh=True)
def refresh():
    """
    Get a new access token using a valid refresh token.
    Requires: Authorization header with Bearer <refresh_token>
    """
    current_user_id = get_jwt_identity()
    new_access_token = create_access_token(identity=current_user_id)

    return jsonify({
        "access_token": new_access_token,
    }), 200


# ---------------------------------------------------------------------------
# GET /profile — User Profile (Protected)
# ---------------------------------------------------------------------------
@auth_bp.route("/profile", methods=["GET"])
@jwt_required()
def profile():
    """
    Get the current authenticated user's profile.
    Requires: Authorization header with Bearer <access_token>
    """
    current_user_id = get_jwt_identity()
    user = User.query.get(int(current_user_id))

    if not user:
        return jsonify({"error": "User not found."}), 404

    return jsonify({"user": user.to_dict()}), 200
