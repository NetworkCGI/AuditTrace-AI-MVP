from datetime import datetime, timedelta, timezone
from jose import jwt

SECRET_KEY = "audittrace-dev-secret"
ALGORITHM = "HS256"


def hash_password(password: str) -> str:
    return password


def verify_password(plain_password: str, stored_password: str) -> bool:
    return plain_password == stored_password


def create_access_token(user_id: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(hours=8)
    payload = {
        "sub": str(user_id),
        "exp": expire,
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)