from fastapi import WebSocket, WebSocketDisconnect
from jose import jwt
from datetime import datetime
from database.db import SessionLocal
from models.message import Message
from models.user import User
from security.encryption import decrypt
from security.rsa_cipher import decrypt_aes_key, verify_message_signature
from config import SECRET_KEY, ALGORITHM, MAX_MESSAGE_LENGTH
import json
from models.certificate import Certificate
from security.logger import log_event

connected_clients: dict = {}
db = SessionLocal()

async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()

    token = websocket.query_params.get("token")
    if not token:
        await websocket.close(code=1008)
        return

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username = payload["sub"]
    except Exception:
        await websocket.close(code=1008)
        return

    connected_clients[username] = websocket

    messages = db.query(Message).filter(
        Message.recipient == username
    ).order_by(Message.timestamp.asc()).limit(50).all()

    for msg in messages:
        await websocket.send_text(json.dumps({
            "sender": msg.sender,
            "message_encrypted": msg.content,
            "aes_key_encrypted": msg.aes_key_encrypted,
            "signature": msg.signature,
            "timestamp": str(msg.timestamp)
        }))

    try:
        while True:
            raw = await websocket.receive_text()

            try:
                data = json.loads(raw)
            except Exception:
                await websocket.send_text("Format invalide, JSON attendu")
                continue

            recipient         = data.get("recipient", "")
            message_encrypted = data.get("message_encrypted", "")
            aes_key_encrypted = data.get("aes_key_encrypted", "")
            signature         = data.get("signature", "")

            if not all([recipient, message_encrypted, aes_key_encrypted, signature]):
                await websocket.send_text("Champs manquants")
                continue

            user_receiver = db.query(User).filter(User.username == recipient).first()
            if not user_receiver:
                await websocket.send_text(f"Utilisateur {recipient} introuvable")
                continue

            try:
                aes_key = decrypt_aes_key(aes_key_encrypted, recipient)
            except Exception:
                await websocket.send_text("Échec déchiffrement clé AES")
                continue

            try:
                message_clair = decrypt(message_encrypted, aes_key)
            except Exception:
                await websocket.send_text("Échec déchiffrement message")
                continue

            if len(message_clair) > MAX_MESSAGE_LENGTH:
                await websocket.send_text("Message trop long")
                continue

            user_sender = db.query(User).filter(User.username == username).first()
            if not verify_message_signature(message_clair, signature, user_sender.public_key):
                log_event("ATTACK", username, f"Signature invalide — message vers {recipient} rejeté")
                await websocket.send_text("Signature invalide — message rejeté")
                continue
            user_sender_cert = db.query(Certificate).filter(Certificate.username == username).first()
            user_receiver_cert   = db.query(Certificate).filter(Certificate.username == recipient).first()

            if user_sender_cert and user_sender_cert.revoked:
                log_event("BLOCKED", username, f"Certificat révoqué — message vers {recipient} bloqué")
                await websocket.send_text("Votre certificat est révoqué — envoi bloqué")
                continue

            if user_receiver_cert and user_receiver_cert.revoked:
                await websocket.send_text(f"Certificat de {recipient} révoqué — message bloqué")
                continue
            new_msg = Message(
                sender=username,
                recipient=recipient,
                content=message_encrypted,
                aes_key_encrypted=aes_key_encrypted,
                signature=signature,
                timestamp=datetime.utcnow()
            )
            db.add(new_msg)
            db.commit()
            log_event("MESSAGE", username, f"Message envoyé à {recipient}")

            if recipient in connected_clients:
                await connected_clients[recipient].send_text(json.dumps({
                    "sender": username,
                    "message_encrypted": message_encrypted,
                    "aes_key_encrypted": aes_key_encrypted,
                    "signature": signature
                }))

    except WebSocketDisconnect:
        connected_clients.pop(username, None)
        print(f"{username} déconnecté")
