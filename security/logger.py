# security/logger.py
import logging

logging.basicConfig(
    filename="security.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

def log_event(event_type: str, username: str, detail: str):
    logging.info(f"[{event_type}] user={username} | {detail}")