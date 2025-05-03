#!/usr/bin/env python3
# Meshtastic Packet Decoder with Multi-Key, Logging, CSV/JSON Output, and Node ID Mapping

import sys
import time
import argparse
import base64
import zmq
import binascii
import csv
import json
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

from meshtastic import protocols, mesh_pb2
from google.protobuf import json_format

# --- Logging Setup ---
CSV_FIELDS = ["time", "latitude", "longitude", "altitude", "text", "portnum", "sender", "sender_name"]

NODE_DB_PATH = None
NODE_DB = {}
LOG_JSONL = None
LOG_CSV = None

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

# --- CSV Logging ---
def init_csv():
    if LOG_CSV and not Path(LOG_CSV).exists():
        with open(LOG_CSV, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
            writer.writeheader()

def log_packet_json(packet):
    if LOG_JSONL:
        with open(LOG_JSONL, 'a') as f:
            f.write(json.dumps(packet) + "\n")

def log_packet_csv(packet):
    if LOG_CSV:
        row = {
            "time": packet.get("time"),
            "latitude": packet.get("latitude"),
            "longitude": packet.get("longitude"),
            "altitude": packet.get("altitude"),
            "text": packet.get("text"),
            "portnum": packet.get("portnum"),
            "sender": packet.get("sender"),
            "sender_name": packet.get("sender_name"),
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
def dataExtractor(hexData):
    return {
        'dest': hexStringToBinary(hexData[0:8]),
        'sender': hexStringToBinary(hexData[8:16]),
        'packetID': hexStringToBinary(hexData[16:24]),
        'flags': hexStringToBinary(hexData[24:26]),
        'channelHash': hexStringToBinary(hexData[26:28]),
        'reserved': hexStringToBinary(hexData[28:32]),
        'data': hexStringToBinary(hexData[32:])
    }

# --- AES Decryption ---
def dataDecryptor(meshPacket, aesKey):
    nonce = meshPacket['packetID'] + b'\x00\x00\x00\x00' + meshPacket['sender'] + b'\x00\x00\x00\x00'
    cipher = Cipher(algorithms.AES(aesKey), modes.CTR(nonce), backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(meshPacket['data']) + decryptor.finalize()

# --- Protobuf Decoder ---
def decodeProtobuf(packetData, sender_id):
    data = mesh_pb2.Data()
    try:
        data.ParseFromString(packetData)
        handler = protocols.get(data.portnum)

        sender_name = NODE_DB.get(sender_id, 'unknown')
        print("----- Decoded Data Packet -----")
        print(f"Portnum: {data.portnum} ({handler.name if handler else 'UNKNOWN'})")
        print(f"Bitfield: {data.bitfield}")
        print(f"From (sender ID): {sender_id} - {sender_name}")

        decoded = {
            "portnum": data.portnum,
            "bitfield": data.bitfield,
            "sender": sender_id,
            "sender_name": sender_name
        }

        if data.payload:
            if handler and handler.protobufFactory:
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

        return data
    except Exception as e:
        return "INVALID PROTOBUF:"

# --- Try All Keys ---
def tryAllKeysAndDecode(meshPacket, keyList):
    sender_id = bytesToHexString(meshPacket['sender'])
    for key in keyList:
        try:
            decrypted = dataDecryptor(meshPacket, key)
            result = decodeProtobuf(decrypted, sender_id)
            if result != "INVALID PROTOBUF:":
                return True
        except Exception:
            continue
    print("❌ No valid key could decode this packet.\n")
    return False

# --- ZeroMQ Streaming ---
def networkParse(ipAddr, port, aesKeys):
    context = zmq.Context()
    socket = context.socket(zmq.SUB)
    socket.connect(f"tcp://{ipAddr}:{port}")
    socket.setsockopt(zmq.SUBSCRIBE, b'')
    print(f"🔗 Connected to {ipAddr}:{port}...\n")

    while True:
        if socket.poll(10) != 0:
            msg = socket.recv()
            packet = dataExtractor(msg.hex())
            tryAllKeysAndDecode(packet, aesKeys)
        else:
            time.sleep(0.1)

# --- Main Execution ---
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='Meshtastic Packet Decoder with Logging and Node DB')
    parser.add_argument('-i', '--input', dest='input', help='Hex SDR capture of a Meshtastic LoRa packet')
    parser.add_argument('-k', '--key', dest='key', help='Comma-separated AES keys (Base64). Can include "NOKEY"')
    parser.add_argument('-n', '--net', dest='net', help='Network ZeroMQ server IP or hostname')
    parser.add_argument('-p', '--port', dest='port', help='Network port for ZeroMQ')
    parser.add_argument('--node-db', dest='node_db', help='Path to JSON file storing node ID -> name mappings')
    parser.add_argument('--output-json', dest='output_json', help='Path to write decoded packets as JSON lines')
    parser.add_argument('--output-csv', dest='output_csv', help='Path to write decoded packets as CSV')
    args = parser.parse_args()

    aesKeys = parseAESKeys(args.key)

    if args.output_csv:
        LOG_CSV = args.output_csv
        init_csv()
    if args.output_json:
        LOG_JSONL = args.output_json

    if args.node_db:
        NODE_DB_PATH = args.node_db
        load_node_db(NODE_DB_PATH)

    if args.net and args.port:
        networkParse(args.net, args.port, aesKeys)
    elif args.input:
        packet = dataExtractor(args.input)
        tryAllKeysAndDecode(packet, aesKeys)
    else:
        print("❗ Please provide either --input or --net and --port")
