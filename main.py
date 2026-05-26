from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel
from typing import Optional
from datetime import datetime, timedelta
import sqlite3, hashlib, hmac, secrets, base64, json, os

app = FastAPI(title="Auth API", description="JWT Authentication API with FastAPI and SQLite.", version="1.0.0")
SECRET_KEY = os.getenv("SECRET_KEY", secrets.token_hex(32))
DB_PATH = "auth.db"
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.execute("""CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, email TEXT UNIQUE NOT NULL, hashed_password TEXT NOT NULL, created_at TEXT NOT NULL)""")
    conn.commit(); conn.close()

init_db()

def hash_password(password):
    salt = secrets.token_hex(16)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
    return f"{salt}:{base64.b64encode(hashed).decode()}"

def verify_password(password, hashed):
    salt, stored = hashed.split(":")
    check = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100000)
    return hmac.compare_digest(base64.b64encode(check).decode(), stored)

def create_token(data, expires_delta=None):
    payload = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=15))
    payload["exp"] = expire.isoformat()
    payload_b64 = base64.b64encode(json.dumps(payload).encode()).decode()
    sig = hmac.new(SECRET_KEY.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()
    return f"{payload_b64}.{sig}"

def decode_token(token):
    try:
        payload_b64, sig = token.rsplit(".", 1)
        expected = hmac.new(SECRET_KEY.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected): raise ValueError("Invalid signature")
        payload = json.loads(base64.b64decode(payload_b64).decode())
        if datetime.fromisoformat(payload["exp"]) < datetime.utcnow(): raise ValueError("Expired")
        return payload
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

class UserCreate(BaseModel):
    username: str
    email: str
    password: str

class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    created_at: str

class Token(BaseModel):
    access_token: str
    token_type: str

@app.get("/")
def root(): return {"message": "Auth API", "docs": "/docs"}

@app.post("/auth/register", response_model=UserResponse, status_code=201)
def register(user: UserCreate):
    conn = get_db()
    if conn.execute("SELECT id FROM users WHERE username=? OR email=?", (user.username, user.email)).fetchone():
        raise HTTPException(status_code=400, detail="Username or email already registered")
    hashed = hash_password(user.password)
    now = datetime.utcnow().isoformat()
    cur = conn.execute("INSERT INTO users (username, email, hashed_password, created_at) VALUES (?,?,?,?)", (user.username, user.email, hashed, now))
    conn.commit()
    row = conn.execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
    conn.close()
    return dict(row)

@app.post("/auth/login", response_model=Token)
def login(form: OAuth2PasswordRequestForm = Depends()):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username=?", (form.username,)).fetchone()
    conn.close()
    if not row or not verify_password(form.password, row["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_token({"sub": row["username"], "id": row["id"]}, timedelta(minutes=30))
    return {"access_token": token, "token_type": "bearer"}

def get_current_user(token: str = Depends(oauth2_scheme)):
    payload = decode_token(token)
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username=?", (payload["sub"],)).fetchone()
    conn.close()
    if not row: raise HTTPException(status_code=401, detail="User not found")
    return dict(row)

@app.get("/auth/me", response_model=UserResponse)
def me(current_user=Depends(get_current_user)): return current_user

@app.get("/users", response_model=list)
def list_users(current_user=Depends(get_current_user)):
    conn = get_db()
    rows = conn.execute("SELECT id, username, email, created_at FROM users").fetchall()
    conn.close()
    return [dict(r) for r in rows]
