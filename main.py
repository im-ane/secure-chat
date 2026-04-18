from fastapi import FastAPI
from routes import auth, certificates
from websocket import chatws as chat_ws
from database.db import engine
from database.db import Base
from models.user import User
from security.CA import init_ca
from models.certificate import Certificate
Base.metadata.create_all(bind=engine)
from routes import certificates

#cree la CA au demarrage de l'application si elle n'existe pas deja
init_ca()

app = FastAPI()
# routes REST
app.include_router(auth.router, prefix="/auth")
#certificates
app.include_router(certificates.router, prefix="/certificates")
# websocket
app.add_api_websocket_route("/ws", chat_ws.websocket_endpoint)

