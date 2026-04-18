import hmac
import hashlib
from config import SECRET_KEY

def generate_signature(message: str) -> str:
    return hmac.new(
        key=SECRET_KEY.encode(),
        msg=message.encode(),
        digestmod=hashlib.sha256
    ).hexdigest()

def verify_signature(message: str, signature: str) -> bool:
    expected = generate_signature(message)
    return hmac.compare_digest(expected, signature)