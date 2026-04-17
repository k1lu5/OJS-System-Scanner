import hashlib
import secrets
from fastapi import APIRouter, HTTPException, Depends
from sqlalchemy.orm import Session
from backend.database import get_db
from backend.models.user import User

router = APIRouter()


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


@router.post("/register")
def register(username: str, password: str, db: Session = Depends(get_db)):
    existing_user = db.query(User).filter(User.username == username).first()
    if existing_user:
        raise HTTPException(status_code=400, detail="Username already taken")

    token = secrets.token_urlsafe(32)
    user = User(username=username, password=hash_password(password), token=token)
    db.add(user)
    db.commit()
    db.refresh(user)

    return {"status": "success", "token": token}


@router.post("/login")
def login(username: str, password: str, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == username).first()
    if not user or user.password != hash_password(password):
        raise HTTPException(status_code=401, detail="Invalid credentials")

    if not user.token:
        user.token = secrets.token_urlsafe(32)
        db.commit()
        db.refresh(user)

    return {"status": "success", "token": user.token}