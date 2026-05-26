# 🔐 Python Auth API

A **JWT Authentication API** built with FastAPI, PBKDF2 password hashing and SQLite.

## Features
- User registration with secure password hashing (PBKDF2-SHA256)
- JWT-based login (no external auth library needed)
- Protected routes with OAuth2 Bearer token
- SQLite database (zero configuration)
- Swagger UI docs

## Tech Stack
![Python](https://img.shields.io/badge/Python-3776AB?style=flat&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat&logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat&logo=sqlite&logoColor=white)

## Getting Started
```bash
pip install -r requirements.txt
uvicorn main:app --reload
```
Docs at **http://localhost:8000/docs**

## Endpoints
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/` | No | Welcome |
| POST | `/auth/register` | No | Register |
| POST | `/auth/login` | No | Login |
| GET | `/auth/me` | Yes | Current user |
| GET | `/users` | Yes | List users |

## Example
```bash
# Register
curl -X POST http://localhost:8000/auth/register \\
  -H "Content-Type: application/json" \\
  -d '{"username":"samuel","email":"s@email.com","password":"secret"}'
# Login
curl -X POST http://localhost:8000/auth/login \\
  -d "username=samuel&password=secret"
```

## License
MIT
