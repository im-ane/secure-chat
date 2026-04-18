from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from database.db import SessionLocal
from models.user import User
from security.hash import hash_password, verify_password
from jose import jwt
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
import os
from fastapi.security import OAuth2PasswordBearer
from fastapi import Header
router = APIRouter()
from security.rsa_key import generate_rsa_keys, load_private_key, load_public_key
load_dotenv()
from security.CA import issue_certificate, verify_certificate
from models.certificate import Certificate
from security.CA import issue_certificate, get_serial_number
from security.logger import log_event
from validation import validate_username, validate_password
SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM", "HS256")

if not SECRET_KEY:
    raise ValueError("SECRET_KEY is missing")
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@router.post("/register")
def register(username: str, password: str, db: Session = Depends(get_db)):
    validate_username(username)
    validate_password(password)
    user = db.query(User).filter(User.username == username).first()
    if user:
        raise HTTPException(status_code=400, detail="User exists")
    public_key_pem= generate_rsa_keys(username)
    certificate=issue_certificate(username, public_key_pem)
    
    new_user = User(
        username=username,
        password_hash=hash_password(password),
        public_key=public_key_pem,
        certificate=certificate
    )
    db.add(new_user)
    new_cert=Certificate(
        username=username,
        serial_number=get_serial_number(certificate),
        certificate_pem=certificate
    )
    db.add(new_cert)
    db.commit()
    log_event("REGISTER", username, "Nouveau user + certificat émis")
    return {"msg": "created"}

from pydantic import BaseModel

class LoginSchema(BaseModel):
    username: str
    password: str

@router.post("/login")
def login(data: LoginSchema, db: Session = Depends(get_db)):
    validate_username(username)
    user = db.query(User).filter(User.username == data.username).first()
    if not user or not verify_password(data.password, user.password_hash):
        log_event("LOGIN_FAILED", data.username, "Mauvais mot de passe")
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    payload = {
        "sub": user.username,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=30),
        "iat": datetime.now(timezone.utc)
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    log_event("LOGIN", data.username, "Connexion réussie")
    return {"access_token": token}

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")


def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        print(payload)   # maintenant payload existe
    except Exception as e:
        raise HTTPException(status_code=401, detail=str(e))
    return payload

# def get_current_user(authorization: str = Header(None)):

#     if authorization is None:
#         raise HTTPException(status_code=401, detail="No Authorization header")

#     if not authorization.startswith("Bearer "):
#         raise HTTPException(status_code=401, detail="Invalid format")

#     token = authorization.split(" ")[1]

#     try:
#         payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
#     except Exception as e:
#         raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")
#     return payload    
    
@router.get("/protected")
def protected_route( user: dict = Depends(get_current_user)):
    return {"message": "Access granted", "user": user}
