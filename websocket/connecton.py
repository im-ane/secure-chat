from fastapi import WebSocket

active_connections: dict[str, WebSocket] = {}

async def connect_user(username: str, websocket: WebSocket):
    await websocket.accept()
    active_connections[username] = websocket

def disconnect_user(username: str):
    if username in active_connections:
        del active_connections[username]

async def broadcast_message(message: str):
    for ws in active_connections.values():
        await ws.send_text(message)