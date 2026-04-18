from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime
from database.db import Base
from datetime import datetime

class Certificate(Base):
    __tablename__ = "certificates"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, nullable=False)
    serial_number = Column(String, unique=True, nullable=False)
    certificate_pem = Column(Text, nullable=False)
    issued_at = Column(DateTime, default=datetime.utcnow)
    revoked = Column(Boolean, default=False)
    revoked_at = Column(DateTime, nullable=True)