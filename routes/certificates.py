from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from database.db import SessionLocal
from models.certificate import Certificate
from models.user import User
from security.CA import verify_certificate, get_serial_number
from routes.auth import get_current_user
from datetime import datetime
from security.logger import log_event

router = APIRouter()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.get("/")
def list_certificates(db: Session = Depends(get_db)):
    """Retourne tous les certificats avec leur statut"""
    certs = db.query(Certificate).all()
    return [
        {
            "username": c.username,
            "serial_number": c.serial_number,
            "issued_at": str(c.issued_at),
            "revoked": c.revoked,
            "revoked_at": str(c.revoked_at) if c.revoked_at else None
        }
        for c in certs
    ]


@router.get("/{username}")
def get_certificate(username: str, db: Session = Depends(get_db)):
    """Retourne le certificat d'un utilisateur"""
    cert = db.query(Certificate).filter(Certificate.username == username).first()
    if not cert:
        raise HTTPException(status_code=404, detail="Certificat introuvable")

    return {
        "username": username,
        "serial_number": cert.serial_number,
        "certificate": cert.certificate_pem,
        "issued_at": str(cert.issued_at),
        "revoked": cert.revoked,
        "valid": verify_certificate(cert.certificate_pem) and not cert.revoked
    }


@router.post("/revoke/{username}")
def revoke_user_certificate(
    username: str,
    db: Session = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    """Révoque le certificat d'un utilisateur"""
    cert = db.query(Certificate).filter(Certificate.username == username).first()
    if not cert:
        raise HTTPException(status_code=404, detail="Certificat introuvable")

    if cert.revoked:
        raise HTTPException(status_code=400, detail="Certificat déjà révoqué")

    # Mettre à jour en base
    cert.revoked = True
    cert.revoked_at = datetime.utcnow()
    log_event("REVOKE", username, f"Certificat révoqué par {user['sub']}")
    db.commit()

    return {"msg": f"Certificat de {username} révoqué", "serial": cert.serial_number}


@router.get("/crl/list")
def show_crl(db: Session = Depends(get_db)):
    """Retourne la CRL — liste des certificats révoqués"""
    revoked = db.query(Certificate).filter(Certificate.revoked == True).all()
    return {
        "crl": [
            {
                "username": c.username,
                "serial_number": c.serial_number,
                "revoked_at": str(c.revoked_at)
            }
            for c in revoked
        ]
    }