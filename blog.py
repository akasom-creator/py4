"""
Blog post routes: CRUD operations with authentication and authorization.
Demonstrates: Protected routes, RBAC, ownership-based access control.
"""

from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
from models import db, User, Post

blog_bp = Blueprint("blog", __name__)


# ---------------------------------------------------------------------------
# Helper: Admin Check Decorator
# ---------------------------------------------------------------------------
def admin_required(fn):
    """Custom decorator to restrict access to admin users only."""
    from functools import wraps

    @wraps(fn)
    @jwt_required()
    def wrapper(*args, **kwargs):
        current_user_id = get_jwt_identity()
        user = User.query.get(int(current_user_id))
        if not user or user.role != "admin":
            return jsonify({"error": "Admin access required."}), 403
        return fn(*args, **kwargs)

    return wrapper


def sanitize_input(text):
    """Basic input sanitization."""
    import re

    if not isinstance(text, str):
        return text
    text = text.strip()
    text = re.sub(r"<[^>]*>", "", text)
    return text


# ---------------------------------------------------------------------------
# GET /posts — Public: View All Posts
# ---------------------------------------------------------------------------
@blog_bp.route("/posts", methods=["GET"])
def get_posts():
    """
    Public endpoint — no authentication required.
    Returns all blog posts, newest first.
    Supports pagination via query params: ?page=1&per_page=10
    """
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 10, type=int)

    # Clamp per_page between 1 and 100
    per_page = max(1, min(per_page, 100))

    pagination = Post.query.order_by(Post.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return jsonify({
        "posts": [post.to_dict() for post in pagination.items],
        "total": pagination.total,
        "page": pagination.page,
        "pages": pagination.pages,
        "per_page": per_page,
    }), 200


# ---------------------------------------------------------------------------
# GET /posts/<id> — Public: View Single Post
# ---------------------------------------------------------------------------
@blog_bp.route("/posts/<int:post_id>", methods=["GET"])
def get_post(post_id):
    """Public endpoint — get a single post by ID."""
    post = Post.query.get(post_id)

    if not post:
        return jsonify({"error": "Post not found."}), 404

    return jsonify({"post": post.to_dict()}), 200


# ---------------------------------------------------------------------------
# POST /posts — Protected: Create a Post
# ---------------------------------------------------------------------------
@blog_bp.route("/posts", methods=["POST"])
@jwt_required()
def create_post():
    """
    Create a new blog post. Requires authentication.
    Expects JSON: { "title": str, "content": str }
    """
    current_user_id = get_jwt_identity()
    data = request.get_json()

    if not data:
        return jsonify({"error": "Request body must be JSON."}), 400

    title = sanitize_input(data.get("title", ""))
    content = sanitize_input(data.get("content", ""))

    if not title or not content:
        return jsonify({"error": "Title and content are required."}), 400

    if len(title) > 200:
        return jsonify({"error": "Title must be 200 characters or less."}), 400

    new_post = Post(
        title=title,
        content=content,
        author_id=int(current_user_id),
    )

    db.session.add(new_post)
    db.session.commit()

    return jsonify({
        "message": "Post created successfully.",
        "post": new_post.to_dict(),
    }), 201


# ---------------------------------------------------------------------------
# PUT /posts/<id> — Protected: Update Own Post
# ---------------------------------------------------------------------------
@blog_bp.route("/posts/<int:post_id>", methods=["PUT"])
@jwt_required()
def update_post(post_id):
    """
    Update an existing blog post. Only the author can update their own post.
    Expects JSON: { "title": str (optional), "content": str (optional) }
    """
    current_user_id = get_jwt_identity()
    post = Post.query.get(post_id)

    if not post:
        return jsonify({"error": "Post not found."}), 404

    # Authorization check: only the author can update
    if post.author_id != int(current_user_id):
        return jsonify({"error": "You can only update your own posts."}), 403

    data = request.get_json()
    if not data:
        return jsonify({"error": "Request body must be JSON."}), 400

    if "title" in data:
        title = sanitize_input(data["title"])
        if not title:
            return jsonify({"error": "Title cannot be empty."}), 400
        if len(title) > 200:
            return jsonify({"error": "Title must be 200 characters or less."}), 400
        post.title = title

    if "content" in data:
        content = sanitize_input(data["content"])
        if not content:
            return jsonify({"error": "Content cannot be empty."}), 400
        post.content = content

    db.session.commit()

    return jsonify({
        "message": "Post updated successfully.",
        "post": post.to_dict(),
    }), 200


# ---------------------------------------------------------------------------
# DELETE /posts/<id> — Protected: Delete Own Post (or any post if Admin)
# ---------------------------------------------------------------------------
@blog_bp.route("/posts/<int:post_id>", methods=["DELETE"])
@jwt_required()
def delete_post(post_id):
    """
    Delete a blog post.
    - Regular users can only delete their own posts.
    - Admin users can delete any post.
    Demonstrates: Role-Based Access Control (RBAC).
    """
    current_user_id = get_jwt_identity()
    user = User.query.get(int(current_user_id))
    post = Post.query.get(post_id)

    if not post:
        return jsonify({"error": "Post not found."}), 404

    # RBAC: admin can delete any post; regular users only their own
    if user.role != "admin" and post.author_id != int(current_user_id):
        return jsonify({"error": "You can only delete your own posts."}), 403

    db.session.delete(post)
    db.session.commit()

    return jsonify({"message": "Post deleted successfully."}), 200
