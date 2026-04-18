from sqlalchemy import Column, Integer, String, Text, DateTime
from sqlalchemy.orm import relationship
from database.db import Base
from datetime import datetime

class Message(Base):
    __tablename__ = "messages"
   
    id = Column(Integer, primary_key=True, index=True)
    sender = Column(String, nullable=False)
    recipient = Column(String, nullable=False)       
    content = Column(Text, nullable=False)           # message chiffré AES
    aes_key_encrypted = Column(Text, nullable=False) # clé AES chiffrée RSA
    signature = Column(Text, nullable=False)         # signature RSA de l'expéditeur
    timestamp = Column(DateTime, default=datetime.utcnow)