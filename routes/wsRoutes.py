from fastapi import WebSocket, WebSocketDisconnect
from fastapi import APIRouter

router = APIRouter(prefix="/ws", tags=["WebSocket"])
    
@router.websocket("/test")
async def websocket_test(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            data = await websocket.receive_text()
            # Just echo back the received message
            await websocket.send_text(f"Message received: {data}")
    except WebSocketDisconnect:
        print("Client disconnected from websocket test")
