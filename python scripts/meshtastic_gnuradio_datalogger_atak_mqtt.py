#!/usr/bin/env python3
# Meshtastic Packet Decoder with Multi-Key, Logging, CSV/JSON Output, Node ID Mapping, ATAK and MQTT Support

import sys
import time
import argparse
import base64
import zmq
import binascii
import csv
import json
import asyncio
import threading
import queue
import random
from pathlib import Path
import paho.mqtt.client as mqtt
from datetime import datetime, timezone, timedelta
import xml.etree.ElementTree as ET
from typing import Dict, Optional, Union
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

from meshtastic import protocols, mesh_pb2
from google.protobuf import json_format

import aiohttp

# --- Status Tracking ---
STATUS = {
    "mqtt_connected": False,
    "tak_connected": False,
    "sdr_connected": False,
    "messages_received": 0,
    "messages_decoded": 0,
    "messages_failed": 0,
    "mqtt_messages_sent": 0,
    "tak_messages_sent": 0,
    "last_message_time": None
}

# --- Global Configuration ---
CSV_FIELDS = [
    "received_timestamp",  # When packet was received by SDR
    "time",               # Packet's internal timestamp
    "latitude", 
    "longitude", 
    "altitude", 
    "text", 
    "portnum", 
    "sender", 
    "sender_name",
    "dest",
    "dest_name",
    "channel_utilization",
    "hop_limit",
    "hops",
    "channel",
    "channel_name",
    "channel_hash"
]

# Default timeouts (in seconds)
DEFAULT_POSITION_STALE = None
DEFAULT_WAYPOINT_STALE = None
CLEANUP_INTERVAL = None

NODE_DB_PATH = None
NODE_DB = {}
LOG_JSONL = None
LOG_CSV = None

# MQTT Configuration
MQTT_CLIENT = None
MQTT_TOPIC = "meshtastic/messages"

# ATAK Configuration
TAK_QUEUE = queue.Queue()
COT_STALE = 600

# Waypoint tracking
WAYPOINTS: Dict[int, dict] = {}

# Position tracking
LAST_POSITIONS: Dict[str, dict] = {}

# Channel name mapping
CHANNEL_NAMES = {
    0: "Primary",
    1: "Secondary",
    2: "Tertiary",
    3: "Quaternary",
    4: "Quinary",
    5: "Admin"
}

# Dynamic channel name storage
CHANNEL_DB = {}
CHANNEL_DB_PATH = None

# --- Configuration ---
CONFIG = {
    "channels": []
}

DEFAULT_CONFIG = {
    "channels": [
        {
            "name": "Primary Channel",
            "key": "1PG7OiApB1nwvP+rz05pAQ=="
        },
        {
            "name": "HAM Channel",
            "key": "AAAAAAAAAAAAAAAAAAAAAA=="
        },
        {
            "name": "Secondary Channel",
            "key": "2PG7OiApB1nwvP+rz05pAQ=="
        }
    ],
    "tak": {
        "enabled": False,
        "url": "",
        "username": "",
        "password": "",
        "position_timeout": 300,    # 5 minutes for position updates
        "waypoint_timeout": 86400,  # 24 hours for waypoints
        "cleanup_interval": 60,     # Check for expired items every minute
        "send_waypoints": True,     # Whether to forward waypoints to TAK
        "send_positions": True,     # Whether to forward positions to TAK
        "send_text_positions": True # Whether to forward position info from text messages
    },
    "mqtt": {
        "enabled": False,
        "broker_url": "",
        "username": "",
        "password": "",
        "topic": "meshtastic/messages",
        "qos": 0,
        "retain": False
    },
    "logging": {
        "enabled": True,
        "json": {
            "enabled": False,
            "file": "packets.jsonl"
        },
        "csv": {
            "enabled": False,
            "file": "packets.csv"
        },
        "node_mapping": {
            "enabled": True,
            "file": "nodes.json"
        }
    },
    "network": {
        "zmq": {
            "enabled": False,
            "host": "localhost",
            "port": 5555
        }
    },
    "debug": {
        "show_packet_details": True,
        "show_tak_messages": True,
        "show_mqtt_messages": True
    }
}

# --- MQTT Setup ---
def setup_mqtt(broker_url, username=None, password=None):
    global MQTT_CLIENT, STATUS
    
    def on_connect(client, userdata, flags, rc):
        global STATUS
        if rc == 0:
            STATUS["mqtt_connected"] = True
            print("🟢 Connected to MQTT Broker successfully")
        else:
            STATUS["mqtt_connected"] = False
            print(f"🔴 Failed to connect to MQTT Broker with result code {rc}")
    
    def on_disconnect(client, userdata, rc):
        global STATUS
        STATUS["mqtt_connected"] = False
        if rc != 0:
            print(f"🔴 Unexpected MQTT disconnection (code {rc}). Attempting to reconnect...")
        else:
            print("🟡 MQTT Broker disconnected")
    
    def on_publish(client, userdata, mid):
        global STATUS
        STATUS["mqtt_messages_sent"] += 1
    
    MQTT_CLIENT = mqtt.Client()
    MQTT_CLIENT.on_connect = on_connect
    MQTT_CLIENT.on_disconnect = on_disconnect
    MQTT_CLIENT.on_publish = on_publish
    
    if username and password:
        MQTT_CLIENT.username_pw_set(username, password)
    
    try:
        print("🟡 Connecting to MQTT Broker...")
        MQTT_CLIENT.connect(broker_url)
        MQTT_CLIENT.loop_start()
    except Exception as e:
        print(f"🔴 Failed to connect to MQTT broker: {e}")
        STATUS["mqtt_connected"] = False
        MQTT_CLIENT = None

# --- ATAK Integration ---
class MeshtasticTAKClient:
    def __init__(self, tak_url: str, tak_username: Optional[str] = None, tak_password: Optional[str] = None):
        # Parse TAK URL (tcp://host:port)
        if not tak_url.startswith('tcp://'):
            raise ValueError("TAK URL must start with tcp:// for TCP-based TAK server")
        self.tak_url = tak_url
        self.host = tak_url.split('://')[1].split(':')[0]
        self.port = int(tak_url.split(':')[-1])
        self.tak_username = tak_username
        self.tak_password = tak_password
        self.running = False
        self.loop = None
        self.client_task = None
        self.writer = None
        self.reader = None
        self.last_connection_attempt = 0
        self.connection_retry_delay = 5  # seconds
        self.messages_sent = 0
        self.messages_failed = 0
    
    async def start(self):
        global STATUS
        self.running = True
        STATUS["tak_connected"] = False
        print("🟡 Connecting to TAK server...")
        
        try:
            self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
            print(f"✅ Connected to TAK server: {self.tak_url}")
            STATUS["tak_connected"] = True
            
            while self.running:
                try:
                    if not TAK_QUEUE.empty():
                        cot_data = TAK_QUEUE.get_nowait()
                        await self.send_cot(cot_data)
                    else:
                        await asyncio.sleep(0.1)
                except asyncio.CancelledError:
                    break
                except Exception as e:
                    print(f"❌ Error processing TAK queue: {e}")
                    await asyncio.sleep(1)
                    await self.handle_connection_error()
        except Exception as e:
            STATUS["tak_connected"] = False
            print(f"❌ Failed to connect to TAK server: {e}")
            self.running = False
    
    async def send_cot(self, cot_data: bytes):
        """Send CoT message to TAK server with enhanced error handling"""
        if not self.writer or not STATUS["tak_connected"]:
            print("❌ TAK client not connected, dropping message")
            self.messages_failed += 1
            return

        try:
            print(f"\n📡 Sending CoT to TAK server ({len(cot_data)} bytes)")
            
            # Ensure CoT message ends with newline for TCP transmission
            if not cot_data.endswith(b'\n'):
                cot_data += b'\n'
            
            self.writer.write(cot_data)
            await self.writer.drain()
            
            self.messages_sent += 1
            print(f"✅ CoT sent successfully (Total sent: {self.messages_sent})")
            
            # Try to read response if available
            try:
                response = await asyncio.wait_for(self.reader.read(1024), timeout=0.5)
                if response:
                    print(f"   TAK Response: {response.decode('utf-8')[:200]}")
            except asyncio.TimeoutError:
                pass  # No response within timeout is OK
            
        except Exception as e:
            self.messages_failed += 1
            print(f"❌ Error sending CoT: {e}")
            print(f"   Messages failed: {self.messages_failed}")
            print(f"   CoT Data: {cot_data.decode('utf-8')}")
            
            # Check connection and attempt reconnect if needed
            if not STATUS["tak_connected"]:
                print("🔄 Connection lost, attempting to reconnect...")
                await self.handle_connection_error()
    
    async def handle_connection_error(self):
        """Handle connection errors with exponential backoff"""
        current_time = time.time()
        if current_time - self.last_connection_attempt > self.connection_retry_delay:
            self.last_connection_attempt = current_time
            self.connection_retry_delay = min(300, self.connection_retry_delay * 2)  # Max 5 minutes
            print(f"🟡 Attempting to reconnect to TAK server in {self.connection_retry_delay} seconds...")
            await asyncio.sleep(self.connection_retry_delay)
            
            # Close existing connection if any
            if self.writer:
                try:
                    self.writer.close()
                    await self.writer.wait_closed()
                except:
                    pass
            
            # Attempt reconnection
            try:
                self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
                STATUS["tak_connected"] = True
                self.connection_retry_delay = 5  # Reset delay on successful connection
                print("✅ Reconnected to TAK server")
            except Exception as e:
                print(f"❌ Reconnection failed: {e}")
        else:
            await asyncio.sleep(1)
    
    def run(self):
        """Run the ATAK client in a new event loop in a separate thread"""
        try:
            self.loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self.loop)
            self.client_task = self.loop.create_task(self.start())
            self.loop.run_forever()
        except Exception as e:
            STATUS["tak_connected"] = False
            print(f"❌ Error in ATAK client thread: {e}")
            self.running = False
    
    def stop(self):
        """Stop the ATAK client and clean up"""
        if self.running:
            print("\n🟡 Stopping TAK client...")
            print(f"📊 Final stats:")
            print(f"   Messages sent: {self.messages_sent}")
            print(f"   Messages failed: {self.messages_failed}")
            self.running = False
            STATUS["tak_connected"] = False
            
            if self.client_task and not self.client_task.done():
                self.client_task.cancel()
            
            if self.writer:
                try:
                    self.writer.close()
                except:
                    pass
            
            if self.loop and self.loop.is_running():
                self.loop.call_soon_threadsafe(self.loop.stop)

def create_position_cot(lat: float, lon: float, alt: float, sender_id: str, sender_name: str, description: str = "") -> Optional[bytes]:
    """Create CoT message for position data"""
    try:
        # Create CoT event
        event = ET.Element("event")
        event.set("version", "2.0")
        event.set("type", "a-f-G-U-C")  # Friendly Ground Unit (Generic)
        event.set("uid", f"MESH-{sender_id}")
        event.set("how", "m-g")  # GPS
        
        # Set times
        current_time = datetime.now(timezone.utc)
        time_str = current_time.strftime("%Y-%m-%dT%H:%M:%SZ")
        stale_time = (current_time + timedelta(seconds=DEFAULT_POSITION_STALE)).strftime("%Y-%m-%dT%H:%M:%SZ")
        
        event.set("time", time_str)
        event.set("start", time_str)
        event.set("stale", stale_time)
        
        # Add point
        point = ET.SubElement(event, "point")
        point.set("lat", str(lat))
        point.set("lon", str(lon))
        point.set("hae", str(alt))
        point.set("ce", "9999999.0")  # Circular error
        point.set("le", "9999999.0")  # Linear error
        
        # Add detail elements
        detail = ET.SubElement(event, "detail")
        
        # Add contact info
        contact = ET.SubElement(detail, "contact")
        contact.set("callsign", sender_name)
        
        # Add group info
        group = ET.SubElement(detail, "__group")
        group.set("role", "Team Member")
        group.set("name", "Cyan")
        
        # Add status info
        status = ET.SubElement(detail, "status")
        status.set("readiness", "true")
        
        # Add track info
        track = ET.SubElement(detail, "track")
        track.set("course", "0.0")
        track.set("speed", "0.0")
        
        # Add remarks if we have a description
        if description:
            remarks = ET.SubElement(detail, "remarks")
            remarks.text = description
        
        # Convert to string with proper XML declaration
        xml_str = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + ET.tostring(event, encoding='unicode')
        
        if ARGS.tak_url:  # Only show TAK-related messages if TAK is enabled
            print(f"📍 Created position CoT for {sender_name} at {lat}, {lon}")
            print(f"   CoT Data: {xml_str[:200]}...")  # Show first 200 chars of CoT
            
        return xml_str.encode('utf-8')
    except Exception as e:
        if ARGS.tak_url:  # Only show TAK-related errors if TAK is enabled
            print(f"❌ Error creating position CoT: {e}")
        return None

def create_waypoint_cot(waypoint: dict, sender_id: str, sender_name: str) -> Optional[bytes]:
    """Create CoT XML message for a waypoint with proper expiry handling"""
    if not all(k in waypoint for k in ["latitudeI", "longitudeI"]):
        return None

    try:
        # Convert coordinates from integer format
        lat = waypoint["latitudeI"] / 1e7
        lon = waypoint["longitudeI"] / 1e7
        
        # Create CoT event
        event = ET.Element("event")
        event.set("version", "2.0")
        event.set("type", "a-u-G")  # Generic Waypoint
        event.set("uid", f"MESH-WP-{waypoint['id']}")
        event.set("how", "h-e")  # GPS
        
        # Handle expiration time
        current_time = datetime.now(timezone.utc)
        time_str = current_time.strftime("%Y-%m-%dT%H:%M:%SZ")
        event.set("time", time_str)
        event.set("start", time_str)
        
        # Calculate stale time based on waypoint expiry or default
        if "expire" in waypoint and waypoint["expire"] > 0:
            # Convert Meshtastic epoch time to datetime
            expire_time = datetime.fromtimestamp(waypoint["expire"], timezone.utc)
            stale_time = expire_time
        else:
            # Default expiration if not specified
            stale_time = current_time + timedelta(seconds=DEFAULT_WAYPOINT_STALE)
        
        event.set("stale", stale_time.strftime("%Y-%m-%dT%H:%M:%SZ"))
        
        # Add point data
        point = ET.SubElement(event, "point")
        point.set("lat", str(lat))
        point.set("lon", str(lon))
        point.set("hae", str(waypoint.get("altitude", 0)))
        point.set("ce", "9999999.0")  # Circular error
        point.set("le", "9999999.0")  # Linear error
        
        # Add detail elements
        detail = ET.SubElement(event, "detail")
        
        # Add waypoint name and description
        name = waypoint.get("name", f"Waypoint-{waypoint['id']}")
        contact = ET.SubElement(detail, "contact")
        contact.set("callsign", name)
        
        # Add remarks with sender info and description
        remarks = ET.SubElement(detail, "remarks")
        remarks_text = f"Meshtastic Waypoint from {sender_name} ({sender_id})"
        if "description" in waypoint:
            remarks_text += f"\n{waypoint['description']}"
        remarks.text = remarks_text
        
        # Add link to originating node
        link = ET.SubElement(detail, "link")
        link.set("uid", f"MESH-{sender_id}")
        link.set("type", "a-f-G-U-C")
        link.set("relation", "p-p")
        
        # Convert to string with proper XML declaration
        xml_str = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' + ET.tostring(event, encoding='unicode')
        
        print(f"📍 Created waypoint CoT: {name} at {lat}, {lon}")
        print(f"   Expires: {stale_time.isoformat()}")
        
        return xml_str.encode('utf-8')
    except Exception as e:
        print(f"❌ Error creating waypoint CoT: {e}")
        return None

def handle_waypoint(packet: dict, sender_id: str, sender_name: str) -> None:
    """Process a waypoint packet and manage ATAK markers"""
    try:
        if "payload" not in packet:
            return
        
        waypoint = packet["payload"]
        if "id" not in waypoint:
            return
        
        # Store waypoint for tracking
        WAYPOINTS[waypoint["id"]] = {
            "data": waypoint,
            "sender_id": sender_id,
            "sender_name": sender_name,
            "created": time.time()
        }
        
        # Create and send CoT message
        cot = create_waypoint_cot(waypoint, sender_id, sender_name)
        if cot:
            TAK_QUEUE.put(cot)
    except Exception as e:
        print(f"❌ Error handling waypoint: {e}")

def cleanup_expired_waypoints() -> None:
    """Remove expired waypoints and send deletion messages to ATAK"""
    try:
        current_time = time.time()
        expired = []
        
        for wp_id, wp in WAYPOINTS.items():
            if "expire" in wp["data"] and wp["data"]["expire"] > 0:
                if current_time > wp["data"]["expire"]:
                    expired.append(wp_id)
            elif current_time > wp["created"] + DEFAULT_WAYPOINT_STALE:  # Default expiration
                expired.append(wp_id)
        
        for wp_id in expired:
            try:
                # Create deletion message
                event = ET.Element("event")
                event.set("version", "2.0")
                event.set("type", "t-x-d-d")  # Deletion message
                event.set("uid", f"MESH-WP-{wp_id}")
                event.set("time", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
                event.set("how", "h-g-i-g-o")
                
                # Add stale time (immediate expiry)
                event.set("stale", datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
                
                TAK_QUEUE.put(ET.tostring(event))
                print(f"🗑️ Deleted expired waypoint: {wp_id}")
                del WAYPOINTS[wp_id]
            except Exception as e:
                print(f"❌ Error deleting waypoint {wp_id}: {e}")
    except Exception as e:
        print(f"❌ Error in waypoint cleanup: {e}")

# --- Modified Packet Processing ---
def process_packet(packet: dict):
    """Process decoded packet and send to appropriate outputs"""
    try:
        # Send to MQTT if configured
        if MQTT_CLIENT and MQTT_CLIENT.is_connected():
            MQTT_CLIENT.publish(MQTT_TOPIC, json.dumps(packet))
            STATUS["mqtt_messages_sent"] += 1
        
        # Store position if available
        if "latitude" in packet and "longitude" in packet:
            LAST_POSITIONS[packet["sender"]] = {
                "lat": packet["latitude"],
                "lon": packet["longitude"],
                "alt": packet.get("altitude", 0),
                "time": datetime.now(timezone.utc)
            }
        
        # Handle position data
        if "latitude" in packet and "longitude" in packet and CONFIG['tak']['send_positions']:
            print("\n📍 Creating CoT for position data")
            cot = create_position_cot(
                packet["latitude"], 
                packet["longitude"],
                packet.get("altitude", 0),
                packet["sender"],
                packet.get("sender_name", "Unknown"),
                packet.get("text", "")
            )
            if cot:
                TAK_QUEUE.put(cot)
                print("✅ Position CoT queued for TAK")
        
        # Handle waypoints if enabled
        elif "portnum" in packet and packet["portnum"] == 8 and CONFIG['tak']['send_waypoints']:
            if "payload" in packet and isinstance(packet["payload"], dict):
                wp = packet["payload"]
                if "latitudeI" in wp and "longitudeI" in wp:
                    lat = wp["latitudeI"] / 1e7
                    lon = wp["longitudeI"] / 1e7
                    print(f"\n📍 Creating CoT for waypoint: {wp.get('name', 'Unnamed')} at {lat}, {lon}")
                    cot = create_waypoint_cot(wp, packet["sender"], packet.get("sender_name", "Unknown"))
                    if cot:
                        TAK_QUEUE.put(cot)
                        print("✅ Waypoint CoT queued for TAK")
        
        # Handle position sharing text messages
        elif "text" in packet and "position" in packet["text"].lower() and CONFIG['tak']['send_text_positions']:
            print("\n📍 Position sharing message detected")
            sender_id = packet.get("sender", "unknown")
            sender_name = packet.get("sender_name", sender_id)
            
            # Check if we have a recent position for this sender
            if sender_id in LAST_POSITIONS:
                pos = LAST_POSITIONS[sender_id]
                time_diff = (datetime.now(timezone.utc) - pos["time"]).total_seconds()
                
                if time_diff < DEFAULT_POSITION_STALE:
                    print(f"   Using recent position from {time_diff:.1f} seconds ago")
                    cot = create_position_cot(
                        pos["lat"],
                        pos["lon"],
                        pos["alt"],
                        sender_id,
                        sender_name,
                        "Position shared via text message"
                    )
                    if cot:
                        TAK_QUEUE.put(cot)
                        print("✅ Position CoT queued for TAK")
                else:
                    print(f"   Last known position too old ({time_diff:.1f} seconds)")
            else:
                print("   No recent position data available")
                
    except Exception as e:
        print(f"❌ Error processing packet: {e}")

def create_position_update_cot(sender_id: str, sender_name: str) -> Optional[bytes]:
    """Create a basic position update CoT message"""
    try:
        # Create CoT event
        event = ET.Element("event")
        event.set("version", "2.0")
        event.set("type", "a-f-G-U-C")  # Friendly Ground Unit (Generic)
        event.set("uid", f"MESH-{sender_id}")
        event.set("how", "h-g-i-g-o")  # GPS
        
        # Set times
        current_time = datetime.now(timezone.utc)
        time_str = current_time.strftime("%Y-%m-%dT%H:%M:%SZ")
        stale_time = (current_time + timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        
        event.set("time", time_str)
        event.set("start", time_str)
        event.set("stale", stale_time)
        
        # Add point (using default or last known position)
        point = ET.SubElement(event, "point")
        point.set("lat", "0.0")  # Default position
        point.set("lon", "0.0")  # Default position
        point.set("hae", "0.0")  # Height above ellipsoid
        
        # Add contact info
        detail = ET.SubElement(event, "detail")
        contact = ET.SubElement(detail, "contact")
        contact.set("callsign", sender_name)
        
        # Add remarks
        remarks = ET.SubElement(detail, "remarks")
        remarks.text = f"Position update from {sender_name}"
        
        print(f"📍 Created position update CoT for {sender_name}")
        return ET.tostring(event)
    except Exception as e:
        print(f"❌ Error creating position update CoT: {e}")
        return None

# --- Node Mapping ---
def load_node_db(path):
    global NODE_DB
    try:
        if Path(path).exists():
            with open(path, 'r') as f:
                NODE_DB = json.load(f)
        else:
            NODE_DB = {}
    except Exception as e:
        print(f"❌ Failed to load node DB: {e}")
        NODE_DB = {}

def save_node_db(path):
    try:
        with open(path, 'w') as f:
            json.dump(NODE_DB, f, indent=2)
    except Exception as e:
        print(f"❌ Failed to save node DB: {e}")

def update_node_db(node_id, long_name):
    if node_id and long_name and NODE_DB.get(node_id) != long_name:
        NODE_DB[node_id] = long_name
        if NODE_DB_PATH:
            save_node_db(NODE_DB_PATH)

# --- Channel Mapping ---
def load_channel_db(path):
    """Load channel database from file"""
    global CHANNEL_DB
    try:
        if Path(path).exists():
            with open(path, 'r') as f:
                CHANNEL_DB = json.load(f)
        else:
            CHANNEL_DB = {}
    except Exception as e:
        print(f"❌ Failed to load channel DB: {e}")
        CHANNEL_DB = {}

def save_channel_db(path):
    """Save channel database to file"""
    try:
        with open(path, 'w') as f:
            json.dump(CHANNEL_DB, f, indent=2)
    except Exception as e:
        print(f"❌ Failed to save channel DB: {e}")

def update_channel_db(channel_hash: str, settings: dict):
    """Update channel database with new settings"""
    if channel_hash and settings and CHANNEL_DB.get(channel_hash) != settings:
        CHANNEL_DB[channel_hash] = settings
        if CHANNEL_DB_PATH:
            save_channel_db(CHANNEL_DB_PATH)

def get_channel_name(channel_num: int, channel_hash: bytes) -> tuple[str, str]:
    """Get channel name from channel number and hash
    Returns: (display_name, hash_str)
    """
    hash_str = bytesToHexString(channel_hash)
    hash_prefix = hash_str[:4]
    
    print(f"🔍 Looking up channel name for hash: {hash_str} (prefix: {hash_prefix})")
    print(f"📦 Available channels in config: {[ch.get('name', 'unnamed') for ch in CONFIG.get('channels', [])]}")
    print(f"🔑 Channel hash first 2 bytes (hex): {hash_prefix}")
    
    # Check for channel name in config
    for channel in CONFIG.get('channels', []):
        if 'key' in channel and 'name' in channel:
            try:
                # Compare the first 2 bytes (4 hex chars) of the key with our channel hash
                key_bytes = base64.b64decode(channel['key'])
                key_prefix = key_bytes[:2].hex()
                print(f"  🔄 Channel '{channel['name']}':")
                print(f"     - Key (base64): {channel['key']}")
                print(f"     - Key first 2 bytes (hex): {key_prefix}")
                print(f"     - Comparing {key_prefix} with {hash_prefix}")
                if key_prefix == hash_prefix:
                    print(f"  ✅ Found matching channel: {channel['name']}")
                    return channel['name'], hash_str
            except Exception as e:
                print(f"  ❌ Error checking channel key: {e}")
                print(f"     Full error details: {str(e)}")
    
    # Fall back to default names
    if channel_num in CHANNEL_NAMES:
        print(f"  ⚠️ Using default name: {CHANNEL_NAMES[channel_num]}")
        return CHANNEL_NAMES[channel_num], hash_str
    
    # For unknown channels, use hash
    default_name = f"Custom-{hash_prefix}"
    print(f"  ⚠️ Using hash-based name: {default_name}")
    return default_name, hash_str

def handle_channel_settings(packet: dict, parsed: dict):
    """Process channel settings packet"""
    try:
        if 'channelSettings' in parsed:
            settings = parsed['channelSettings']
            # Get channel hash from packet
            channel_hash = bytesToHexString(packet['channelHash'])
            
            channel_info = {
                'name': settings.get('name', ''),
                'psk': settings.get('psk', ''),
                'uplink_enabled': settings.get('uplinkEnabled', False),
                'downlink_enabled': settings.get('downlinkEnabled', False)
            }
            
            update_channel_db(channel_hash, channel_info)
            return channel_info['name']
    except Exception as e:
        print(f"❌ Error processing channel settings: {e}")
    return None

# --- CSV Logging ---
def init_csv():
    if LOG_CSV and not Path(LOG_CSV).exists():
        with open(LOG_CSV, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
            writer.writeheader()

def log_packet_json(packet):
    """Log packet to JSON file with additional metadata"""
    if LOG_JSONL:
        with open(LOG_JSONL, 'a') as f:
            f.write(json.dumps(packet) + "\n")

def log_packet_csv(packet):
    """Log packet to CSV file with additional metadata"""
    if LOG_CSV:
        row = {
            "received_timestamp": packet.get("received_timestamp"),
            "time": packet.get("time"),
            "latitude": packet.get("latitude"),
            "longitude": packet.get("longitude"),
            "altitude": packet.get("altitude"),
            "text": packet.get("text"),
            "portnum": packet.get("portnum"),
            "sender": packet.get("sender"),
            "sender_name": packet.get("sender_name"),
            "dest": packet.get("dest"),
            "dest_name": packet.get("dest_name"),
            "channel_utilization": packet.get("channel_utilization", 0),
            "hop_limit": packet.get("hop_limit", 0),
            "hops": packet.get("hops", 0),
            "channel": packet.get("channel"),
            "channel_name": packet.get("channel_name"),
            "channel_hash": packet.get("channel_hash")
        }
        with open(LOG_CSV, 'a', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
            writer.writerow(row)

# --- Utility Functions ---
def hexStringToBinary(hexString):
    return bytes.fromhex(hexString)

def bytesToHexString(byteString):
    return byteString.hex()

# --- AES Key Handling ---
def parseAESKeys(aesKeyInput):
    keys = []
    if aesKeyInput:
        for k in aesKeyInput.split(','):
            k = k.strip()
            if k.upper() in ["0", "NOKEY", "NONE", "HAM"]:
                k_b64 = "AAAAAAAAAAAAAAAAAAAAAA=="
            else:
                k_b64 = k
            try:
                key_bytes = base64.b64decode(k_b64)
                if len(key_bytes) in [16, 32]:
                    keys.append(key_bytes)
                else:
                    print(f"⚠️ Skipping invalid key (wrong length): {len(key_bytes)}")
            except Exception as e:
                print(f"⚠️ Failed to decode base64 key: {k} — {e}")
    else:
        keys.append(base64.b64decode("1PG7OiApB1nwvP+rz05pAQ=="))
    return keys

# --- Packet Parsing ---
def get_iso_timestamp() -> str:
    """Get current time in ISO format with timezone"""
    return datetime.now(timezone.utc).isoformat()

def dataExtractor(hexData):
    """Extract fields from hex packet data"""
    packet = {
        'dest': hexStringToBinary(hexData[0:8]),
        'sender': hexStringToBinary(hexData[8:16]),
        'packetID': hexStringToBinary(hexData[16:24]),
        'flags': hexStringToBinary(hexData[24:26]),
        'channelHash': hexStringToBinary(hexData[26:28]),
        'reserved': hexStringToBinary(hexData[28:32]),
        'data': hexStringToBinary(hexData[32:]),
        'received_timestamp': get_iso_timestamp()
    }
    
    # Convert binary IDs to hex strings
    packet['dest_id'] = bytesToHexString(packet['dest'])
    packet['sender_id'] = bytesToHexString(packet['sender'])
    
    # Extract hop_limit and channel utilization from flags
    flags = int.from_bytes(packet['flags'], byteorder='big')
    packet['hop_limit'] = (flags >> 4) & 0x0f  # Upper 4 bits
    packet['channel_utilization'] = flags & 0x0f  # Lower 4 bits
    
    # Extract channel info
    packet['channel'] = int.from_bytes(packet['channelHash'], byteorder='big')
    packet['channel_name'], packet['channel_hash'] = get_channel_name(packet['channel'], packet['channelHash'])
    
    return packet

# --- AES Decryption ---
def dataDecryptor(meshPacket, aesKey):
    nonce = meshPacket['packetID'] + b'\x00\x00\x00\x00' + meshPacket['sender'] + b'\x00\x00\x00\x00'
    cipher = Cipher(algorithms.AES(aesKey), modes.CTR(nonce), backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(meshPacket['data']) + decryptor.finalize()

# --- Protobuf Decoder ---
def get_node_name(node_id: str) -> str:
    """Get node name from ID, with broadcast handling"""
    if node_id == "ffffffff":
        return "BROADCAST"
    return NODE_DB.get(node_id, f"unknown-{node_id}")

def decodeProtobuf(packetData, sender_id, raw_packet):
    """Decode protobuf data from packet"""
    data = mesh_pb2.Data()
    
    try:
        print("\n🔍 Attempting to decode protobuf data...")
        print(f"📦 Packet size: {len(packetData)} bytes")
        print(f"🔑 Using channel: {raw_packet['channel_name']} ({raw_packet['channel_hash']})")
        
        data.ParseFromString(packetData)
        handler = protocols.get(data.portnum)

        sender_name = get_node_name(sender_id)
        dest_id = raw_packet['dest_id']
        dest_name = get_node_name(dest_id)

        print("----- Decoded Data Packet -----")
        print(f"Received: {raw_packet['received_timestamp']}")
        print(f"From: {sender_id} ({sender_name})")
        print(f"To: {dest_id} ({dest_name})")
        print(f"Portnum: {data.portnum} ({handler.name if handler else 'UNKNOWN'})")
        print(f"Bitfield: {data.bitfield}")
        print(f"Channel: {raw_packet['channel']} ({raw_packet['channel_name']}) [{raw_packet['channel_hash']}]")
        print(f"Channel Utilization: {raw_packet['channel_utilization']}%")
        print(f"Hop Limit: {raw_packet['hop_limit']}")
        print(f"Hops: {data.hop_limit if hasattr(data, 'hop_limit') else 0}")

        decoded = {
            "received_timestamp": raw_packet['received_timestamp'],
            "portnum": data.portnum,
            "bitfield": data.bitfield,
            "sender": sender_id,
            "sender_name": sender_name,
            "dest": dest_id,
            "dest_name": dest_name,
            "channel": raw_packet['channel'],
            "channel_name": raw_packet['channel_name'],
            "channel_hash": raw_packet['channel_hash'],
            "channel_utilization": raw_packet['channel_utilization'],
            "hop_limit": raw_packet['hop_limit'],
            "hops": data.hop_limit if hasattr(data, 'hop_limit') else 0
        }

        if data.payload:
            if handler and handler.protobufFactory:
                try:
                    pb = handler.protobufFactory()
                    pb.ParseFromString(data.payload)
                    print("Payload contents:")
                    parsed = json_format.MessageToDict(pb)
                    print(json.dumps(parsed, indent=2))

                    decoded.update(parsed)
                    if "latitudeI" in parsed and "longitudeI" in parsed:
                        decoded["latitude"] = int(parsed["latitudeI"]) / 1e7
                        decoded["longitude"] = int(parsed["longitudeI"]) / 1e7
                    if "altitude" in parsed:
                        decoded["altitude"] = parsed["altitude"]
                    if "time" in parsed:
                        decoded["time"] = parsed["time"]
                    if "text" in parsed:
                        decoded["text"] = parsed["text"]
                    if data.portnum in [4, 5] and "longName" in parsed:
                        update_node_db(sender_id, parsed["longName"])
                        decoded["sender_name"] = parsed["longName"]
                    # Handle channel settings packets
                    if data.portnum == 4:  # Admin packet
                        channel_name = handle_channel_settings(raw_packet, parsed)
                        if channel_name:
                            decoded["channel_name"] = channel_name
                    if data.portnum == 8:  # Waypoint
                        decoded["payload"] = parsed
                        handle_waypoint(decoded, sender_id, sender_name)
                except Exception as e:
                    print(f"❌ Error parsing payload protobuf: {e}")
                    print(f"📦 Raw payload (hex): {data.payload.hex()}")
            else:
                try:
                    decoded["text"] = data.payload.decode('utf-8')
                    print("Raw payload (utf-8):", decoded["text"])
                except:
                    decoded["text"] = data.payload.hex()
                    print("Raw payload (hex):", decoded["text"])
        else:
            print("No payload.")

        print("------------------------------\n")

        log_packet_json(decoded)
        log_packet_csv(decoded)
        process_packet(decoded)

        # Cleanup expired waypoints periodically
        if random.random() < 0.1:
            cleanup_expired_waypoints()

        return data
    except Exception as e:
        print(f"❌ Error decoding protobuf: {e}")
        print(f"📦 Raw packet data (hex): {packetData.hex()}")
        return "INVALID PROTOBUF:"

# --- Try All Keys ---
def tryAllKeysAndDecode(meshPacket, keyList):
    """Try all keys to decode packet"""
    sender_id = bytesToHexString(meshPacket['sender'])
    
    # Get list of channels for key matching
    channels = CONFIG.get('channels', [])
    
    for i, key in enumerate(keyList):
        try:
            decrypted = dataDecryptor(meshPacket, key)
            # Find matching channel name
            channel_name = "Unknown"
            for ch in channels:
                if 'key' in ch and base64.b64decode(ch['key']) == key:
                    channel_name = ch.get('name', 'Unknown')
                    # Update the packet's channel name when we find a match
                    meshPacket['channel_name'] = channel_name
                    break
            
            print(f"\n🔑 Trying key for channel: {channel_name}")
            result = decodeProtobuf(decrypted, sender_id, meshPacket)
            if result != "INVALID PROTOBUF:":
                print(f"✅ Successfully decoded using channel: {channel_name}")
                return True
        except Exception:
            continue
    print("❌ No valid key could decode this packet.\n")
    return False

# --- ZeroMQ Streaming ---
def networkParse(ipAddr: str, port: int, aesKeys: list) -> None:
    """Parse network stream from ZMQ source"""
    context = zmq.Context()
    socket = context.socket(zmq.SUB)
    socket.connect(f"tcp://{ipAddr}:{port}")
    socket.setsockopt(zmq.SUBSCRIBE, b'')
    print(f"🔗 Connected to {ipAddr}:{port}...\n")

    last_cleanup = time.time()

    try:
        while True:
            if socket.poll(10) != 0:
                msg = socket.recv()
                try:
                    packet = dataExtractor(msg.hex())
                    tryAllKeysAndDecode(packet, aesKeys)
                except Exception as e:
                    print(f"❌ Error processing message: {e}")
            else:
                time.sleep(0.1)
                
                # Periodic cleanup
                current_time = time.time()
                if current_time - last_cleanup > CLEANUP_INTERVAL:
                    cleanup_expired_waypoints()
                    cleanup_positions()
                    last_cleanup = current_time
    except KeyboardInterrupt:
        print("\n⚡ Interrupted by user")
    except Exception as e:
        print(f"❌ Network error: {e}")
    finally:
        socket.close()
        context.term()

# --- Configuration Functions ---
def load_config():
    """Load configuration from config.json"""
    global CONFIG, DEFAULT_POSITION_STALE, DEFAULT_WAYPOINT_STALE, CLEANUP_INTERVAL
    config_path = os.path.join(os.path.dirname(__file__), 'config.json')
    
    try:
        if os.path.exists(config_path):
            print(f"📄 Loading config from {config_path}")
            with open(config_path, 'r') as f:
                CONFIG = json.load(f)
            
            # Merge with defaults to ensure all fields exist
            CONFIG = merge_configs(DEFAULT_CONFIG, CONFIG)
            
            print(f"✅ Loaded configuration:")
            print_config_summary()
        else:
            print(f"⚠️ No config file found, creating with default settings")
            CONFIG = DEFAULT_CONFIG
            with open(config_path, 'w') as f:
                json.dump(CONFIG, f, indent=4)
            print(f"✅ Created default configuration:")
            print_config_summary()
        
        # Load TAK timeout settings
        tak_config = CONFIG.get('tak', DEFAULT_CONFIG['tak'])
        DEFAULT_POSITION_STALE = tak_config.get('position_timeout', DEFAULT_CONFIG['tak']['position_timeout'])
        DEFAULT_WAYPOINT_STALE = tak_config.get('waypoint_timeout', DEFAULT_CONFIG['tak']['waypoint_timeout'])
        CLEANUP_INTERVAL = tak_config.get('cleanup_interval', DEFAULT_CONFIG['tak']['cleanup_interval'])
        
    except Exception as e:
        print(f"❌ Error loading config: {e}")
        CONFIG = DEFAULT_CONFIG
        DEFAULT_POSITION_STALE = DEFAULT_CONFIG['tak']['position_timeout']
        DEFAULT_WAYPOINT_STALE = DEFAULT_CONFIG['tak']['waypoint_timeout']
        CLEANUP_INTERVAL = DEFAULT_CONFIG['tak']['cleanup_interval']
        print("⚠️ Using default configuration")

def merge_configs(default, user):
    """Recursively merge user config with defaults"""
    merged = default.copy()
    
    for key, value in user.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = merge_configs(merged[key], value)
        else:
            merged[key] = value
    
    return merged

def print_config_summary():
    """Print a summary of the current configuration"""
    print("\n📊 Configuration Summary:")
    
    # Channels
    print("\n🔑 Channels:")
    for ch in CONFIG.get('channels', []):
        print(f"   - {ch.get('name', 'unnamed')}")
    
    # TAK Configuration
    tak = CONFIG.get('tak', {})
    print("\n📡 TAK Integration:")
    print(f"   Enabled: {tak.get('enabled', False)}")
    if tak.get('enabled', False):
        print(f"   URL: {tak.get('url', '')}")
        print(f"   Position timeout: {tak.get('position_timeout', 300)} seconds")
        print(f"   Waypoint timeout: {tak.get('waypoint_timeout', 86400)} seconds")
        print(f"   Send waypoints: {tak.get('send_waypoints', True)}")
        print(f"   Send positions: {tak.get('send_positions', True)}")
    
    # MQTT Configuration
    mqtt = CONFIG.get('mqtt', {})
    print("\n📨 MQTT Integration:")
    print(f"   Enabled: {mqtt.get('enabled', False)}")
    if mqtt.get('enabled', False):
        print(f"   Broker: {mqtt.get('broker_url', '')}")
        print(f"   Topic: {mqtt.get('topic', 'meshtastic/messages')}")
    
    # Logging Configuration
    logging = CONFIG.get('logging', {})
    print("\n📝 Logging:")
    print(f"   Enabled: {logging.get('enabled', True)}")
    if logging.get('enabled', True):
        json_cfg = logging.get('json', {})
        csv_cfg = logging.get('csv', {})
        node_cfg = logging.get('node_mapping', {})
        print(f"   JSON logging: {json_cfg.get('enabled', False)} -> {json_cfg.get('file', '')}")
        print(f"   CSV logging: {csv_cfg.get('enabled', False)} -> {csv_cfg.get('file', '')}")
        print(f"   Node mapping: {node_cfg.get('enabled', True)} -> {node_cfg.get('file', '')}")
    
    # Network Configuration
    network = CONFIG.get('network', {})
    zmq = network.get('zmq', {})
    print("\n🌐 Network:")
    print(f"   ZMQ enabled: {zmq.get('enabled', False)}")
    if zmq.get('enabled', False):
        print(f"   ZMQ host: {zmq.get('host', 'localhost')}:{zmq.get('port', 5555)}")
    
    print("\n")

def update_args_from_config():
    """Update global ARGS with values from config"""
    global ARGS
    
    # Only override args that weren't explicitly set on command line
    if ARGS.tak_url is None and CONFIG['tak']['enabled']:
        ARGS.tak_url = CONFIG['tak']['url']
        ARGS.tak_user = CONFIG['tak']['username']
        ARGS.tak_pass = CONFIG['tak']['password']
    
    if ARGS.mqtt_url is None and CONFIG['mqtt']['enabled']:
        ARGS.mqtt_url = CONFIG['mqtt']['broker_url']
        ARGS.mqtt_user = CONFIG['mqtt']['username']
        ARGS.mqtt_pass = CONFIG['mqtt']['password']
    
    if ARGS.output_json is None and CONFIG['logging']['json']['enabled']:
        ARGS.output_json = CONFIG['logging']['json']['file']
    
    if ARGS.output_csv is None and CONFIG['logging']['csv']['enabled']:
        ARGS.output_csv = CONFIG['logging']['csv']['file']
    
    if ARGS.node_db is None and CONFIG['logging']['node_mapping']['enabled']:
        ARGS.node_db = CONFIG['logging']['node_mapping']['file']
    
    if ARGS.net is None and CONFIG['network']['zmq']['enabled']:
        ARGS.net = CONFIG['network']['zmq']['host']
        ARGS.port = CONFIG['network']['zmq']['port']
    
    ARGS.send_waypoints = CONFIG['tak']['send_waypoints']

def get_channel_keys():
    """Get list of channel keys from config"""
    keys = []
    for channel in CONFIG.get('channels', []):
        if 'key' in channel:
            try:
                keys.append(channel['key'])
            except Exception as e:
                print(f"⚠️ Failed to process key for channel {channel.get('name', 'unnamed')}: {e}")
    
    if not keys:
        print("⚠️ No valid keys found in config, using default Meshtastic key")
        keys.append("1PG7OiApB1nwvP+rz05pAQ==")  # Default Meshtastic key
    
    return keys

def cleanup_positions() -> None:
    """Remove expired positions and send deletion messages to ATAK"""
    try:
        current_time = datetime.now(timezone.utc)
        expired = []
        
        for node_id, pos in LAST_POSITIONS.items():
            time_diff = (current_time - pos["time"]).total_seconds()
            if time_diff > DEFAULT_POSITION_STALE:
                expired.append(node_id)
                
                # Create deletion message for TAK
                event = ET.Element("event")
                event.set("version", "2.0")
                event.set("type", "t-x-d-d")  # Deletion message
                event.set("uid", f"MESH-{node_id}")
                event.set("time", current_time.strftime("%Y-%m-%dT%H:%M:%SZ"))
                event.set("how", "h-g-i-g-o")
                event.set("stale", current_time.strftime("%Y-%m-%dT%H:%M:%SZ"))
                
                TAK_QUEUE.put(ET.tostring(event))
                print(f"🗑️ Deleted expired position for node: {node_id}")
        
        # Remove expired positions
        for node_id in expired:
            del LAST_POSITIONS[node_id]
            
    except Exception as e:
        print(f"❌ Error in position cleanup: {e}")

# --- Main Execution ---
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='Meshtastic Packet Decoder with ATAK and MQTT Support')
    parser.add_argument('-i', '--input', dest='input', help='Hex SDR capture of a Meshtastic LoRa packet')
    parser.add_argument('-n', '--net', dest='net', help='Network ZeroMQ server IP or hostname')
    parser.add_argument('-p', '--port', dest='port', help='Network port for ZeroMQ')
    parser.add_argument('--node-db', dest='node_db', help='Path to JSON file storing node ID -> name mappings')
    parser.add_argument('--output-json', dest='output_json', help='Path to write decoded packets as JSON lines')
    parser.add_argument('--output-csv', dest='output_csv', help='Path to write decoded packets as CSV')
    
    # MQTT arguments
    parser.add_argument('--mqtt-url', dest='mqtt_url', help='MQTT broker URL')
    parser.add_argument('--mqtt-user', dest='mqtt_user', help='MQTT username')
    parser.add_argument('--mqtt-pass', dest='mqtt_pass', help='MQTT password')
    
    # ATAK arguments
    parser.add_argument('--tak-url', dest='tak_url', help='ATAK server URL (e.g., tcp://tak.example.com:8087)')
    parser.add_argument('--tak-user', dest='tak_user', help='ATAK username')
    parser.add_argument('--tak-pass', dest='tak_pass', help='ATAK password')
    
    # Feature flags
    parser.add_argument('--send-waypoints', dest='send_waypoints', action='store_true',
                      help='Enable sending waypoints to MQTT/TAK')
    
    # Config file
    parser.add_argument('--config', dest='config_file', help='Path to config file (default: config.json)')
    
    ARGS = parser.parse_args()  # Store args globally for access in functions

    # Load configuration first
    load_config()
    
    # Update args from config
    update_args_from_config()
    
    # Initialize databases
    if ARGS.node_db:
        NODE_DB_PATH = ARGS.node_db
        load_node_db(NODE_DB_PATH)
    
    # Load config and get keys
    aesKeys = []
    for key in get_channel_keys():
        try:
            aesKeys.append(base64.b64decode(key))
        except Exception as e:
            print(f"❌ Failed to decode key: {e}")
    
    if not aesKeys:
        print("⚠️ No valid keys found in config, using default Meshtastic key")
        aesKeys = [base64.b64decode("1PG7OiApB1nwvP+rz05pAQ==")]

    # Setup output files
    if ARGS.output_json:
        LOG_JSONL = ARGS.output_json
    if ARGS.output_csv:
        LOG_CSV = ARGS.output_csv
        init_csv()

    # Setup MQTT if configured
    if ARGS.mqtt_url:
        setup_mqtt(ARGS.mqtt_url, ARGS.mqtt_user, ARGS.mqtt_pass)
    
    # Setup ATAK if configured
    tak_client = None
    tak_thread = None
    if ARGS.tak_url:
        tak_client = MeshtasticTAKClient(ARGS.tak_url, ARGS.tak_user, ARGS.tak_pass)
        tak_thread = threading.Thread(target=tak_client.run, daemon=True)
        tak_thread.start()

    try:
        # Check if network settings are configured either via command line or config
        if ARGS.net and ARGS.port:
            networkParse(ARGS.net, ARGS.port, aesKeys)
        elif CONFIG['network']['zmq']['enabled']:
            networkParse(CONFIG['network']['zmq']['host'], 
                        CONFIG['network']['zmq']['port'], 
                        aesKeys)
        elif ARGS.input:
            packet = dataExtractor(ARGS.input)
            tryAllKeysAndDecode(packet, aesKeys)
        else:
            print("❗ Please provide either --input or configure network settings in config.json")
            sys.exit(1)
    finally:
        if MQTT_CLIENT:
            MQTT_CLIENT.loop_stop()
            MQTT_CLIENT.disconnect()
        if tak_client:
            tak_client.stop()
            if tak_thread:
                tak_thread.join(timeout=2.0)  # Wait up to 2 seconds for thread to finish
