import re
from fastapi import HTTPException


USERNAME_REGEX = re.compile(r'^[a-zA-Z0-9_]{3,20}$')

MIN_PASSWORD_LENGTH = 6
MAX_PASSWORD_LENGTH = 72


def validate_username(username: str):
    if not USERNAME_REGEX.match(username):
        raise HTTPException(
            status_code=400,
            detail="Username invalide — uniquement lettres, chiffres, _ (3-20 caractères)"
        )


def validate_password(password: str):
    if len(password) < MIN_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=400,
            detail=f"Mot de passe trop court — minimum {MIN_PASSWORD_LENGTH} caractères"
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=400,
            detail="Mot de passe trop long"
        )
