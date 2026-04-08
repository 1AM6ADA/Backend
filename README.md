# TestTask Authentication and Authorization Backend

## English

### Project overview

Backend service with a custom authentication and authorization system.

### Stack

- Python 3.13
- Flask
- SQLite
- Token-based sessions

Flask + SQLite was chosen to demonstrate custom auth logic and explicit ACL control.

### Database model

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

### Access resolution logic

1. User authenticates via `/api/auth/login`.
2. System creates token in `sessions` and returns it.
3. Client sends token in `Authorization: Bearer <token>`.
4. System resolves active user by session token.
5. If token is missing/invalid/expired/revoked: `401 Unauthorized`.
6. If user exists but permission is not granted: `403 Forbidden`.
7. If a rule allows action on a resource: resource is returned.

### Seed data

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

### API endpoints

Auth and user:

- `POST /api/auth/register`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/users/me`
- `PATCH /api/users/me`
- `DELETE /api/users/me`

Mock business resources:

- `GET /api/mock/documents`
- `POST /api/mock/documents`
- `GET /api/mock/reports`
- `POST /api/mock/reports`

Admin ACL management:

- `GET /api/admin/permissions`
- `POST /api/admin/permissions`
- `PATCH /api/admin/permissions/{permission_id}`
- `DELETE /api/admin/permissions/{permission_id}`

### Run locally without Docker

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Base URL: `http://127.0.0.1:8000`

### Run with Docker

Option 1: docker build + docker run

```bash
docker build -t testtask-auth .
docker run --rm -p 8000:8000 -e DB_PATH=/data/auth_system.db -v "$(pwd)/data:/data" testtask-auth
```

Option 2: docker compose

```bash
docker compose up --build
```

Container uses `DB_PATH=/data/auth_system.db`, so database is persisted in local `./data` directory.

### Test with curl

Set base URL:

```bash
BASE_URL="http://127.0.0.1:8000"
```

Health check:

```bash
curl -s "$BASE_URL/api/health"
```

1) Unauthorized example (must return 401)

```bash
curl -i "$BASE_URL/api/mock/documents"
```

2) Register regular user

```bash
curl -i -X POST "$BASE_URL/api/auth/register"   -H "Content-Type: application/json"   -d '{
    "first_name": "Ivan",
    "last_name": "Ivanov",
    "middle_name": "Ivanovich",
    "email": "ivan@example.com",
    "password": "StrongPass1!",
    "password_repeat": "StrongPass1!"
  }'
```

3) Login regular user and save token

```bash
USER_TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login"   -H "Content-Type: application/json"   -d '{"email":"ivan@example.com","password":"StrongPass1!"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

echo "$USER_TOKEN"
```

4) Access allowed resource (must return 200)

```bash
curl -i "$BASE_URL/api/mock/documents"   -H "Authorization: Bearer $USER_TOKEN"
```

5) Access forbidden resource (must return 403)

```bash
curl -i "$BASE_URL/api/mock/reports"   -H "Authorization: Bearer $USER_TOKEN"
```

6) Read own profile

```bash
curl -i "$BASE_URL/api/users/me"   -H "Authorization: Bearer $USER_TOKEN"
```

7) Update own profile

```bash
curl -i -X PATCH "$BASE_URL/api/users/me"   -H "Authorization: Bearer $USER_TOKEN"   -H "Content-Type: application/json"   -d '{"first_name":"Petr"}'
```

8) Login as admin and list permissions

```bash
ADMIN_TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login"   -H "Content-Type: application/json"   -d '{"email":"admin@example.com","password":"Admin123!"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

echo "$ADMIN_TOKEN"

curl -i "$BASE_URL/api/admin/permissions"   -H "Authorization: Bearer $ADMIN_TOKEN"
```

9) Admin changes permission example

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

10) Logout regular user

```bash
curl -i -X POST "$BASE_URL/api/auth/logout"   -H "Authorization: Bearer $USER_TOKEN"
```

11) Soft delete account and verify login blocked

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

## Русский

### Обзор проекта

Backend-сервис с собственной системой аутентификации и авторизации.

### Технологии

- Python 3.13
- Flask
- SQLite
- Сессии на основе токенов

Flask + SQLite выбраны для демонстрации собственной реализации auth-логики и явной ACL-модели доступа.

### Модель базы данных

Модель авторизации реализована через явные ACL-сущности:

- `users`
  - Хранит профиль пользователя и учетные данные (`password_salt`, `password_hash`)
  - Флаг мягкого удаления `is_active`
- `roles`
  - Справочник ролей (`admin`, `user`)
- `user_roles`
  - Связь many-to-many между пользователями и ролями
- `resources`
  - Защищаемые ресурсы (`documents`, `reports`, `permissions`)
- `actions`
  - Типы действий (`read`, `write`, `manage`)
- `permissions`
  - Основное ACL-правило: `role + resource + action -> is_allowed`
- `sessions`
  - Bearer-токены с полями срока действия и отзыва

### Логика проверки доступа

1. Пользователь проходит аутентификацию через `/api/auth/login`.
2. Система создает токен в `sessions` и возвращает его.
3. Клиент отправляет токен в `Authorization: Bearer <token>`.
4. Система определяет активного пользователя по токену сессии.
5. Если токен отсутствует/невалиден/истек/отозван: `401 Unauthorized`.
6. Если пользователь определен, но права не выданы: `403 Forbidden`.
7. Если правило разрешает действие над ресурсом: возвращается ресурс.

### Тестовые данные

Создаются автоматически при первом запуске:

- Учетная запись администратора:
  - email: `admin@example.com`
  - password: `Admin123!`
- Роли: `admin`, `user`
- Ресурсы: `documents`, `reports`, `permissions`
- Действия: `read`, `write`, `manage`
- Базовые права:
  - `admin`: полный доступ ко всем ресурсам/действиям
  - `user`: только `documents:read`

### API endpoints

Аутентификация и пользователь:

- `POST /api/auth/register`
- `POST /api/auth/login`
- `POST /api/auth/logout`
- `GET /api/users/me`
- `PATCH /api/users/me`
- `DELETE /api/users/me`

Mock-ресурсы:

- `GET /api/mock/documents`
- `POST /api/mock/documents`
- `GET /api/mock/reports`
- `POST /api/mock/reports`

Админ-управление ACL:

- `GET /api/admin/permissions`
- `POST /api/admin/permissions`
- `PATCH /api/admin/permissions/{permission_id}`
- `DELETE /api/admin/permissions/{permission_id}`

### Запуск локально без Docker

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Базовый URL: `http://127.0.0.1:8000`

### Запуск через Docker

Вариант 1: docker build + docker run

```bash
docker build -t testtask-auth .
docker run --rm -p 8000:8000 -e DB_PATH=/data/auth_system.db -v "$(pwd)/data:/data" testtask-auth
```

Вариант 2: docker compose

```bash
docker compose up --build
```

Контейнер использует `DB_PATH=/data/auth_system.db`, поэтому база данных сохраняется в локальной папке `./data`.

### Тестирование через curl

Задайте базовый URL:

```bash
BASE_URL="http://127.0.0.1:8000"
```

Проверка health:

```bash
curl -s "$BASE_URL/api/health"
```

1) Пример неавторизованного запроса (должен вернуть 401)

```bash
curl -i "$BASE_URL/api/mock/documents"
```

2) Регистрация обычного пользователя

```bash
curl -i -X POST "$BASE_URL/api/auth/register"   -H "Content-Type: application/json"   -d '{
    "first_name": "Ivan",
    "last_name": "Ivanov",
    "middle_name": "Ivanovich",
    "email": "ivan@example.com",
    "password": "StrongPass1!",
    "password_repeat": "StrongPass1!"
  }'
```

3) Логин обычного пользователя и сохранение токена

```bash
USER_TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login"   -H "Content-Type: application/json"   -d '{"email":"ivan@example.com","password":"StrongPass1!"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

echo "$USER_TOKEN"
```

4) Доступ к разрешенному ресурсу (должен вернуть 200)

```bash
curl -i "$BASE_URL/api/mock/documents"   -H "Authorization: Bearer $USER_TOKEN"
```

5) Доступ к запрещенному ресурсу (должен вернуть 403)

```bash
curl -i "$BASE_URL/api/mock/reports"   -H "Authorization: Bearer $USER_TOKEN"
```

6) Чтение своего профиля

```bash
curl -i "$BASE_URL/api/users/me"   -H "Authorization: Bearer $USER_TOKEN"
```

7) Обновление профиля

```bash
curl -i -X PATCH "$BASE_URL/api/users/me"   -H "Authorization: Bearer $USER_TOKEN"   -H "Content-Type: application/json"   -d '{"first_name":"Petr"}'
```

8) Логин администратором и просмотр прав

```bash
ADMIN_TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login"   -H "Content-Type: application/json"   -d '{"email":"admin@example.com","password":"Admin123!"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

echo "$ADMIN_TOKEN"

curl -i "$BASE_URL/api/admin/permissions"   -H "Authorization: Bearer $ADMIN_TOKEN"
```

9) Пример изменения права администратором

Разрешить обычным пользователям чтение отчетов:

```bash
curl -i -X POST "$BASE_URL/api/admin/permissions"   -H "Authorization: Bearer $ADMIN_TOKEN"   -H "Content-Type: application/json"   -d '{
    "role": "user",
    "resource": "reports",
    "action": "read",
    "is_allowed": true
  }'
```

Теперь пользователь может читать отчеты:

```bash
curl -i "$BASE_URL/api/mock/reports"   -H "Authorization: Bearer $USER_TOKEN"
```

10) Logout обычного пользователя

```bash
curl -i -X POST "$BASE_URL/api/auth/logout"   -H "Authorization: Bearer $USER_TOKEN"
```

11) Мягкое удаление аккаунта и проверка блокировки логина

Снова логинимся, чтобы получить свежий токен:

```bash
USER_TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login"   -H "Content-Type: application/json"   -d '{"email":"ivan@example.com","password":"StrongPass1!"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
```

Мягкое удаление аккаунта:

```bash
curl -i -X DELETE "$BASE_URL/api/users/me"   -H "Authorization: Bearer $USER_TOKEN"
```

Попытка логина после удаления (должна вернуть 401):

```bash
curl -i -X POST "$BASE_URL/api/auth/login"   -H "Content-Type: application/json"   -d '{"email":"ivan@example.com","password":"StrongPass1!"}'
```
