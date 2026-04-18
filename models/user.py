from sqlalchemy import Column, Integer, String, Text
from database.db import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True)
    password_hash = Column(String)
    public_key = Column(Text, nullable=True)
    certificate = Column(Text, nullable=True) #certificat x.509 de l'utilisateur, signé par la CA