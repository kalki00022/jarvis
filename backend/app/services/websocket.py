from fastapi import WebSocket
from typing import Dict, List
import json
import logging
import asyncio

logger = logging.getLogger(__name__)


class WebSocketManager:
    """Manages WebSocket connections for real-time updates"""
    
    def __init__(self):
        self.active_connections: Dict[str, WebSocket] = {}
        self.user_connections: Dict[str, List[str]] = {}  # user_id -> list of client_ids
        
    async def connect(self, websocket: WebSocket, client_id: str):
        """Accept a new WebSocket connection"""
        await websocket.accept()
        self.active_connections[client_id] = websocket
        logger.info(f"WebSocket client {client_id} connected")
        
    def disconnect(self, client_id: str):
        """Remove a WebSocket connection"""
        if client_id in self.active_connections:
            del self.active_connections[client_id]
        
        # Remove from user connections
        for user_id, client_ids in self.user_connections.items():
            if client_id in client_ids:
                client_ids.remove(client_id)
                if not client_ids:
                    del self.user_connections[user_id]
                break
        
        logger.info(f"WebSocket client {client_id} disconnected")
    
    def register_user_connection(self, user_id: str, client_id: str):
        """Register a client connection for a specific user"""
        if user_id not in self.user_connections:
            self.user_connections[user_id] = []
        
        if client_id not in self.user_connections[user_id]:
            self.user_connections[user_id].append(client_id)
    
    async def send_personal_message(self, message: dict, client_id: str):
        """Send a message to a specific client"""
        if client_id in self.active_connections:
            try:
                websocket = self.active_connections[client_id]
                await websocket.send_text(json.dumps(message))
            except Exception as e:
                logger.error(f"Error sending message to client {client_id}: {e}")
                self.disconnect(client_id)
    
    async def send_user_message(self, message: dict, user_id: str):
        """Send a message to all connections of a specific user"""
        if user_id in self.user_connections:
            client_ids = self.user_connections[user_id].copy()
            for client_id in client_ids:
                await self.send_personal_message(message, client_id)
    
    async def broadcast(self, message: dict):
        """Broadcast a message to all connected clients"""
        if self.active_connections:
            client_ids = list(self.active_connections.keys())
            await asyncio.gather(
                *[self.send_personal_message(message, client_id) for client_id in client_ids],
                return_exceptions=True
            )
    
    async def send_scan_update(self, scan_id: str, user_id: str, update_data: dict):
        """Send scan progress update to user"""
        message = {
            "type": "scan_update",
            "scan_id": scan_id,
            "data": update_data,
            "timestamp": asyncio.get_event_loop().time()
        }
        await self.send_user_message(message, user_id)
    
    async def send_vulnerability_found(self, scan_id: str, user_id: str, vulnerability_data: dict):
        """Send new vulnerability notification"""
        message = {
            "type": "vulnerability_found",
            "scan_id": scan_id,
            "data": vulnerability_data,
            "timestamp": asyncio.get_event_loop().time()
        }
        await self.send_user_message(message, user_id)
    
    async def send_scan_completed(self, scan_id: str, user_id: str, summary_data: dict):
        """Send scan completion notification"""
        message = {
            "type": "scan_completed",
            "scan_id": scan_id,
            "data": summary_data,
            "timestamp": asyncio.get_event_loop().time()
        }
        await self.send_user_message(message, user_id)
    
    async def send_system_notification(self, user_id: str, notification: dict):
        """Send system notification to user"""
        message = {
            "type": "system_notification",
            "data": notification,
            "timestamp": asyncio.get_event_loop().time()
        }
        await self.send_user_message(message, user_id)
    
    def get_connection_count(self) -> int:
        """Get total number of active connections"""
        return len(self.active_connections)
    
    def get_user_connection_count(self, user_id: str) -> int:
        """Get number of connections for a specific user"""
        return len(self.user_connections.get(user_id, []))