# JWT Role Authorization API

Готовый пример ASP.NET Core Web API с Identity, ролями `Admin`, `Manager`, `User` и JWT Bearer.

## Запуск

Сначала создай базу PostgreSQL:

```sql
CREATE DATABASE identity_jwt;
```

Проверь строку подключения в `appsettings.json`:

```json
"DefaultConnection": "Host=localhost;Port=5432;Database=identity_jwt;Username=postgres;Password=28022001"
```

Потом запусти проект:

```bash
cd JwtRoleAuthApi
dotnet restore
dotnet run
```

Миграции применяются автоматически при старте через `Database.MigrateAsync()`.

Swagger:

```text
http://localhost:5000/swagger
```

Если запускаешь на другом порту, например:

```bash
dotnet run --urls http://localhost:5055
```

Swagger будет здесь:

```text
http://localhost:5055/swagger
```

## Основные endpoints

- `POST /api/auth/register` - регистрация пользователя с ролью
- `POST /api/auth/login` - получение JWT токена
- `POST /api/auth/change-password` - смена пароля текущим пользователем
- `GET /api/users` - список пользователей, только `Admin`
- `GET /api/users/{id}` - пользователь по ID, только `Admin`
- `POST /api/users` - создание пользователя, только `Admin`
- `PUT /api/users/{id}` - обновление пользователя, только `Admin`
- `DELETE /api/users/{id}` - удаление пользователя, только `Admin`
- `GET /api/admin/admin-data` - только `Admin`
- `GET /api/manager/manager-data` - `Admin` или `Manager`
- `GET /api/profile/me` - любой авторизованный пользователь

## Register пример

```json
{
  "userName": "admin",
  "email": "admin@test.com",
  "password": "Admin123",
  "role": "Admin"
}
```

## Login пример

```json
{
  "userName": "admin",
  "password": "Admin123"
}
```

После login скопируй `token` и отправляй его в Swagger/Postman:

```text
Authorization: Bearer ТВОЙ_TOKEN
```

## Проверка

- Admin token получает доступ к `/api/users` и `/api/admin/admin-data`.
- User token получает `403 Forbidden` на admin endpoints.
- Без token будет `401 Unauthorized`.
