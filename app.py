"""
Multi-User Blog API — Main Application Entry Point.

Week 4 Project: Authentication, Authorization & Security.
Demonstrates: Flask app factory, JWT setup, CORS, rate limiting,
              blueprint registration, and database initialization.
"""

from flask import Flask, jsonify
from flask_cors import CORS
from flask_jwt_extended import JWTManager
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from config import Config
from models import db, bcrypt


def create_app():
    """Application factory pattern."""
    app = Flask(__name__)
    app.config.from_object(Config)

    # ---- Initialize Extensions ----
    db.init_app(app)
    bcrypt.init_app(app)

    # JWT
    jwt = JWTManager(app)

    # CORS — allow all origins in development; restrict in production
    CORS(app, resources={r"/*": {"origins": "*"}})

    # Rate Limiting — protects against brute-force attacks
    limiter = Limiter(
        key_func=get_remote_address,
        app=app,
        default_limits=["200 per day", "50 per hour"],
        storage_uri="memory://",
    )

    # ---- Register Blueprints ----
    from auth import auth_bp
    from blog import blog_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(blog_bp)

    # Apply stricter rate limits to auth endpoints
    limiter.limit("30 per minute")(auth_bp)

    # ---- JWT Error Handlers ----
    @jwt.expired_token_loader
    def expired_token_callback(jwt_header, jwt_payload):
        return jsonify({"error": "Token has expired.", "type": "token_expired"}), 401

    @jwt.invalid_token_loader
    def invalid_token_callback(error):
        return jsonify({"error": "Invalid token.", "type": "token_invalid"}), 401

    @jwt.unauthorized_loader
    def missing_token_callback(error):
        return jsonify({"error": "Authorization token is missing.", "type": "token_missing"}), 401

    @jwt.revoked_token_loader
    def revoked_token_callback(jwt_header, jwt_payload):
        return jsonify({"error": "Token has been revoked.", "type": "token_revoked"}), 401

    # ---- Root / Health Check ----
    @app.route("/")
    def index():
        return jsonify({
            "message": "Welcome to the Multi-User Blog API",
            "version": "1.0.0",
            "endpoints": {
                "POST /register": "Register a new user",
                "POST /login": "Login and get JWT tokens",
                "POST /refresh": "Refresh access token",
                "GET  /profile": "Get user profile (auth required)",
                "GET  /posts": "View all posts (public)",
                "GET  /posts/<id>": "View a single post (public)",
                "POST /posts": "Create a post (auth required)",
                "PUT  /posts/<id>": "Update own post (auth required)",
                "DELETE /posts/<id>": "Delete post (owner or admin)",
            },
        }), 200

    # ---- Create Database Tables ----
    with app.app_context():
        db.create_all()
        print("✅ Database tables created successfully.")

    return app


# ---- Run the Application ----
if __name__ == "__main__":
    app = create_app()
    app.run(debug=True, port=5000, use_reloader=False)
