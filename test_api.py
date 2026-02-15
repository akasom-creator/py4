"""
Automated test script using Flask's built-in test client.
No need to run the server externally. Tests all endpoints:
registration, login, token refresh, profile, blog CRUD,
ownership enforcement, and admin RBAC.
"""

import json
import sys

# Add parent dir to path
sys.path.insert(0, ".")

from app import create_app
from models import db, User


def run_tests():
    """Run all tests using Flask's test client."""
    app = create_app()

    # Clean DB before running tests
    with app.app_context():
        db.drop_all()
        db.create_all()

    client = app.test_client()

    passed = 0
    failed = 0

    def test(name, response, expected_status, check_key=None):
        nonlocal passed, failed
        status = response.status_code
        try:
            body = response.get_json()
        except Exception:
            body = response.data.decode()

        if status == expected_status:
            if check_key and check_key not in (body if isinstance(body, dict) else {}):
                print(f"  ❌ {name} — status {status} OK but missing '{check_key}'")
                failed += 1
            else:
                print(f"  ✅ {name} — {status}")
                passed += 1
        else:
            print(f"  ❌ {name} — expected {expected_status}, got {status}")
            if isinstance(body, dict):
                print(f"     Response: {json.dumps(body, indent=2)[:300]}")
            failed += 1
        return body if isinstance(body, dict) else {}

    print("=" * 60)
    print("  Multi-User Blog API — Test Suite")
    print("=" * 60)

    # ------------------------------------------------------------------
    # 1. Health Check
    # ------------------------------------------------------------------
    print("\n--- Health Check ---")
    r = client.get("/")
    test("GET / (health check)", r, 200, "endpoints")

    # ------------------------------------------------------------------
    # 2. User Registration
    # ------------------------------------------------------------------
    print("\n--- User Registration ---")

    r = client.post("/register", json={
        "username": "testuser",
        "email": "test@example.com",
        "password": "weak",
    })
    test("Register with weak password (should fail)", r, 400, "error")

    r = client.post("/register", json={"username": "testuser"})
    test("Register with missing fields (should fail)", r, 400, "error")

    r = client.post("/register", json={
        "username": "alice",
        "email": "alice@example.com",
        "password": "StrongPass1!",
    })
    test("Register alice (valid)", r, 201, "user")

    r = client.post("/register", json={
        "username": "bob",
        "email": "bob@example.com",
        "password": "SecurePass2@",
    })
    test("Register bob (valid)", r, 201, "user")

    r = client.post("/register", json={
        "username": "alice",
        "email": "alice2@example.com",
        "password": "StrongPass1!",
    })
    test("Register duplicate username (should fail)", r, 409, "error")

    # ------------------------------------------------------------------
    # 3. User Login
    # ------------------------------------------------------------------
    print("\n--- User Login ---")

    r = client.post("/login", json={
        "username": "alice",
        "password": "WrongPassword1!",
    })
    test("Login with wrong password (should fail)", r, 401, "error")

    r = client.post("/login", json={
        "username": "alice",
        "password": "StrongPass1!",
    })
    alice_login = test("Login alice (valid)", r, 200, "access_token")
    alice_access = alice_login.get("access_token", "")
    alice_refresh = alice_login.get("refresh_token", "")

    r = client.post("/login", json={
        "username": "bob",
        "password": "SecurePass2@",
    })
    bob_login = test("Login bob (valid)", r, 200, "access_token")
    bob_access = bob_login.get("access_token", "")

    # ------------------------------------------------------------------
    # 4. Token Refresh
    # ------------------------------------------------------------------
    print("\n--- Token Refresh ---")

    r = client.post("/refresh", headers={
        "Authorization": f"Bearer {alice_refresh}",
    })
    test("Refresh token (valid)", r, 200, "access_token")

    r = client.post("/refresh", headers={
        "Authorization": f"Bearer {alice_access}",
    })
    test("Refresh with access token (should fail)", r, 401)

    # ------------------------------------------------------------------
    # 5. User Profile (Protected)
    # ------------------------------------------------------------------
    print("\n--- User Profile ---")

    r = client.get("/profile")
    test("GET /profile without token (should fail)", r, 401)

    r = client.get("/profile", headers={
        "Authorization": f"Bearer {alice_access}",
    })
    test("GET /profile with token (valid)", r, 200, "user")

    # ------------------------------------------------------------------
    # 6. Blog Posts — CRUD
    # ------------------------------------------------------------------
    print("\n--- Blog Posts ---")

    r = client.post("/posts", json={"title": "Test", "content": "Hello"})
    test("Create post without auth (should fail)", r, 401)

    r = client.post("/posts", json={
        "title": "Alice's First Post",
        "content": "Hello from Alice!",
    }, headers={"Authorization": f"Bearer {alice_access}"})
    alice_post = test("Alice creates a post", r, 201, "post")
    alice_post_id = alice_post.get("post", {}).get("id")

    r = client.post("/posts", json={
        "title": "Bob's First Post",
        "content": "Hello from Bob!",
    }, headers={"Authorization": f"Bearer {bob_access}"})
    bob_post = test("Bob creates a post", r, 201, "post")
    bob_post_id = bob_post.get("post", {}).get("id")

    r = client.get("/posts")
    test("GET /posts (public, no auth needed)", r, 200, "posts")

    r = client.get(f"/posts/{alice_post_id}")
    test("GET /posts/<id> (public)", r, 200, "post")

    r = client.put(f"/posts/{alice_post_id}", json={
        "title": "Alice's Updated Post",
    }, headers={"Authorization": f"Bearer {alice_access}"})
    test("Alice updates own post", r, 200, "post")

    r = client.put(f"/posts/{alice_post_id}", json={
        "title": "Hacked Title",
    }, headers={"Authorization": f"Bearer {bob_access}"})
    test("Bob tries to update Alice's post (should fail)", r, 403, "error")

    r = client.delete(f"/posts/{alice_post_id}", headers={
        "Authorization": f"Bearer {bob_access}",
    })
    test("Bob tries to delete Alice's post (should fail)", r, 403, "error")

    r = client.delete(f"/posts/{alice_post_id}", headers={
        "Authorization": f"Bearer {alice_access}",
    })
    test("Alice deletes own post", r, 200, "message")

    # ------------------------------------------------------------------
    # 7. Admin RBAC
    # ------------------------------------------------------------------
    print("\n--- Admin Role-Based Access Control ---")

    # Promote alice to admin in the database
    with app.app_context():
        alice = User.query.filter_by(username="alice").first()
        alice.role = "admin"
        db.session.commit()
        print("  [setup] Promoted alice to admin role")

    # Re-login alice to get a fresh token with admin context
    r = client.post("/login", json={
        "username": "alice",
        "password": "StrongPass1!",
    })
    admin_login = test("Admin alice re-login", r, 200, "access_token")
    admin_access = admin_login.get("access_token", "")

    # Admin deletes Bob's post
    r = client.delete(f"/posts/{bob_post_id}", headers={
        "Authorization": f"Bearer {admin_access}",
    })
    test("Admin alice deletes Bob's post", r, 200, "message")

    # Verify post is gone
    r = client.get(f"/posts/{bob_post_id}")
    test("Verify deleted post returns 404", r, 404, "error")

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------
    print("\n" + "=" * 60)
    print(f"  Results: {passed} passed, {failed} failed, {passed + failed} total")
    print("=" * 60)

    if failed > 0:
        sys.exit(1)


if __name__ == "__main__":
    run_tests()
