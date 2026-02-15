# 📝 Multi-User Blog API

A secure RESTful blog platform built with Flask, featuring JWT authentication, role-based access control, and security best practices.

**Week 4 Project** — Backend Engineering Fundamentals: Authentication, Authorization & Security.

---

## 🚀 Getting Started

### Prerequisites
- Python 3.10+

### Installation

```bash
# Install dependencies
pip install -r requirements.txt

# Start the server
python app.py
```

The API runs at `http://127.0.0.1:5000`

### Run Tests

```bash
python test_api.py
```

---

## 📡 API Endpoints

### Authentication

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/register` | ❌ | Register a new user |
| `POST` | `/login` | ❌ | Login → returns access + refresh JWT tokens |
| `POST` | `/refresh` | 🔄 Refresh Token | Get a new access token |
| `GET` | `/profile` | 🔒 Access Token | View current user's profile |

### Blog Posts

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/posts` | ❌ | View all posts (paginated) |
| `GET` | `/posts/<id>` | ❌ | View a single post |
| `POST` | `/posts` | 🔒 Access Token | Create a new post |
| `PUT` | `/posts/<id>` | 🔒 Owner Only | Update your own post |
| `DELETE` | `/posts/<id>` | 🔒 Owner / Admin | Delete a post |

---

## 🔐 Usage Examples

### Register a User

```bash
curl -X POST http://127.0.0.1:5000/register \
  -H "Content-Type: application/json" \
  -d '{"username": "alice", "email": "alice@example.com", "password": "StrongPass1!"}'
```

### Login

```bash
curl -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "alice", "password": "StrongPass1!"}'
```

**Response:**
```json
{
  "access_token": "eyJ...",
  "refresh_token": "eyJ...",
  "user": { "id": 1, "username": "alice", "role": "user" }
}
```

### Create a Blog Post (Authenticated)

```bash
curl -X POST http://127.0.0.1:5000/posts \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <access_token>" \
  -d '{"title": "My First Post", "content": "Hello World!"}'
```

### Refresh Token

```bash
curl -X POST http://127.0.0.1:5000/refresh \
  -H "Authorization: Bearer <refresh_token>"
```

---

## 🛡️ Security Features

| Feature | Implementation |
|---------|---------------|
| **Password Hashing** | bcrypt via Flask-Bcrypt |
| **Password Validation** | Min 8 chars, uppercase, lowercase, digit, special character |
| **JWT Tokens** | Access token (1hr) + Refresh token (30 days) |
| **Role-Based Access Control** | `user` and `admin` roles |
| **Input Sanitization** | HTML tag stripping, whitespace trimming |
| **SQL Injection Prevention** | SQLAlchemy ORM (parameterized queries) |
| **CORS** | Configured via Flask-CORS |
| **Rate Limiting** | 30 req/min on auth endpoints via Flask-Limiter |
| **Environment Variables** | Secrets loaded from `.env` via python-dotenv |

---

## 📁 Project Structure

```
py4/
├── app.py              # Application factory, extensions, blueprints
├── models.py           # User and Post database models
├── auth.py             # Registration, login, refresh, profile routes
├── blog.py             # Blog post CRUD routes
├── config.py           # Configuration from environment variables
├── .env                # Secret keys (do not commit to version control)
├── requirements.txt    # Python dependencies
└── test_api.py         # Automated test suite (25 tests)
```

---

## 🧪 Test Coverage

25 automated tests covering:

- ✅ Health check
- ✅ Registration with password validation (weak password, missing fields, duplicates)
- ✅ Login with credential verification
- ✅ JWT access & refresh token flow
- ✅ Protected profile endpoint
- ✅ Blog CRUD (create, read, update, delete)
- ✅ Ownership enforcement (users can only edit/delete their own posts)
- ✅ Admin RBAC (admin can delete any post)

---

## ⚙️ Tech Stack

- **Flask** — Web framework
- **Flask-SQLAlchemy** — ORM (SQLite database)
- **Flask-JWT-Extended** — JWT authentication
- **Flask-Bcrypt** — Password hashing
- **Flask-CORS** — Cross-Origin Resource Sharing
- **Flask-Limiter** — Rate limiting
- **python-dotenv** — Environment variable management
