# TestTask Authentication and Authorization Backend

Backend service with custom authentication and authorization system.

## Stack

- Python 3.13
- Flask
- SQLite
- Token-based sessions
Flask + SQLite was chosen instead of the recommended DRF + PostgreSQL stack in order to demonstrate a custom implementation of authentication and authorization without relying on built-in framework mechanisms.

## Database model

Authorization model is implemented with explicit ACL entities:

- `users`
  - Stores user profile and credentials (`password_salt`, `password_hash`)
  - Soft deletion flag `is_active`
- `roles`
  - Role dictionary (`admin`, `user`)
- `user_roles`
  - Many-to-many link between users and roles
- `resources`
  - Protected resources (`documents`, `reports`, `permissions`)
- `actions`
  - Allowed action types (`read`, `write`, `manage`)
- `permissions`
  - Core ACL rule: `role + resource + action -> is_allowed`
- `sessions`
  - Bearer tokens with expiration and revocation fields

## Access resolution logic

1. User authenticates via `/api/auth/login`.
2. System creates token in `sessions` and returns it.
3. Client sends token in `Authorization: Bearer <token>`.
4. System resolves active user by session token.
5. If token is missing/invalid/expired/revoked: `401 Unauthorized`.
6. If user exists but permission is not granted: `403 Forbidden`.
7. If rule allows action on resource: resource is returned.

## Seed data
Created automatically on first app start:

- Admin account:
  - email: `admin@example.com`
  - password: `Admin123!`
- Roles: `admin`, `user`
- Resources: `documents`, `reports`, `permissions`
- Actions: `read`, `write`, `manage`
- Default permissions:
  - `admin`: full access to all defined resources/actions
  - `user`: `documents:read` only

## API endpoints

### Auth and user

- `POST /api/auth/register`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/users/me`
- `PATCH /api/users/me`
- `DELETE /api/users/me`

### Mock business resources

- `GET /api/mock/documents`
- `POST /api/mock/documents`
- `GET /api/mock/reports`
- `POST /api/mock/reports`

### Admin ACL management

- `GET /api/admin/permissions`
- `POST /api/admin/permissions`
- `PATCH /api/admin/permissions/{permission_id}`
- `DELETE /api/admin/permissions/{permission_id}`

## Run locally without Docker

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Base URL: `http://127.0.0.1:8000`

## Run with Docker

### Option 1: docker build + docker run

```bash
docker build -t testtask-auth .
docker run --rm -p 8000:8000 -e DB_PATH=/data/auth_system.db -v "$(pwd)/data:/data" testtask-auth
```

### Option 2: docker compose

```bash
docker compose up --build
```

Container uses `DB_PATH=/data/auth_system.db`, so database is persisted in local `./data` directory.

## Test with curl

Set base URL:

```bash
BASE_URL="http://127.0.0.1:8000"
```

Health check:

```bash
curl -s "$BASE_URL/api/health"
```

### 1) Unauthorized example (must return 401)

```bash
curl -i "$BASE_URL/api/mock/documents"
```

### 2) Register regular user

```bash
curl -i -X POST "$BASE_URL/api/auth/register"   -H "Content-Type: application/json"   -d '{
    "first_name": "Ilyuha",
    "last_name": "Ivanov",
    "middle_name": "Ivanovich",
    "email": "ivan@example.com",
    "password": "StrongPass1!",
    "password_repeat": "StrongPass1!"
  }'
```

### 3) Login regular user and save token

```bash
USER_TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login"   -H "Content-Type: application/json"   -d '{"email":"ivan@example.com","password":"StrongPass1!"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

echo "$USER_TOKEN"
```

### 4) Access allowed resource (must return 200)

```bash
curl -i "$BASE_URL/api/mock/documents"   -H "Authorization: Bearer $USER_TOKEN"
```

### 5) Access forbidden resource (must return 403)

```bash
curl -i "$BASE_URL/api/mock/reports"   -H "Authorization: Bearer $USER_TOKEN"
```

### 6) Read own profile

```bash
curl -i "$BASE_URL/api/users/me"   -H "Authorization: Bearer $USER_TOKEN"
```

### 7) Update own profile

```bash
curl -i -X PATCH "$BASE_URL/api/users/me"   -H "Authorization: Bearer $USER_TOKEN"   -H "Content-Type: application/json"   -d '{"first_name":"Petr"}'
```

### 8) Login as admin and list permissions

```bash
ADMIN_TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login"   -H "Content-Type: application/json"   -d '{"email":"admin@example.com","password":"Admin123!"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

echo "$ADMIN_TOKEN"

curl -i "$BASE_URL/api/admin/permissions"   -H "Authorization: Bearer $ADMIN_TOKEN"
```

### 9) Admin changes permission example

Allow regular users to read reports:

```bash
curl -i -X POST "$BASE_URL/api/admin/permissions"   -H "Authorization: Bearer $ADMIN_TOKEN"   -H "Content-Type: application/json"   -d '{
    "role": "user",
    "resource": "reports",
    "action": "read",
    "is_allowed": true
  }'
```

Now user can access reports:

```bash
curl -i "$BASE_URL/api/mock/reports"   -H "Authorization: Bearer $USER_TOKEN"
```

### 10) Logout regular user

```bash
curl -i -X POST "$BASE_URL/api/auth/logout"   -H "Authorization: Bearer $USER_TOKEN"
```

### 11) Soft delete account and verify login blocked

Login again to get fresh token:

```bash
USER_TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login"   -H "Content-Type: application/json"   -d '{"email":"ivan@example.com","password":"StrongPass1!"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
```

Soft delete:

```bash
curl -i -X DELETE "$BASE_URL/api/users/me"   -H "Authorization: Bearer $USER_TOKEN"
```

Attempt login after deletion (must return 401):

```bash
curl -i -X POST "$BASE_URL/api/auth/login"   -H "Content-Type: application/json"   -d '{"email":"ivan@example.com","password":"StrongPass1!"}'
```
