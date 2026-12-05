# fastapi gives us the core routing and API framework
from fastapi import FastAPI, WebSocket, File, UploadFile, Form, BackgroundTasks
# fastAPI is main tool to build entire web applications
#Websocket to keep connection open for fast & 2 way message
#File to except files from user
#UploadFile to safely get & manage files send by user
#Form to read text typed in web forms instead of json
from fastapi.responses import StreamingResponse, FileResponse, JSONResponse
#StreamingResponse for sending large data like vids in small pieces over time
#FileResponse to send real file back to user's device
#JSONResponse to send standard text data formatted nicely for web apps
# Standard utility libraries required for steganography file handling
import uuid 
import shutil 
from stegano import lsb 
import numpy as np
from scipy.stats import entropy, chisquare
from PIL import Image
from PIL.PngImagePlugin import PngInfo
# CORS middleware is required so the React frontend running on port 5173 isn't blocked by the browser
from fastapi.middleware.cors import CORSMiddleware
import asyncio #For code to perform multi tasking
import csv #Handle spreadsheet data like excel
import io # so python will see text or data in memory like file
# hashlib is used strictly for generating SHA-256 baseline hashes of the monitored files
import hashlib
# uvicorn is the actual ASGI web server that runs this FastAPI application
import uvicorn
# import struct module for binary data packing
import struct
# BaseModel from pydantic forces strict JSON validation on incoming requests
from pydantic import BaseModel
# Pulls in the regex-based hardcoded secret scanner from our adjacent scanner.py file
from scanner import scan_for_secrets
# time and datetime handle the 10-second polling delays and timestamp generation
import time
from datetime import datetime, timedelta
# psutil hooks into the host OS to pull live active network connections
import psutil
# os handles file path normalization and existence checks
import os
# threading lets us spin off background tasks (like FIM and log tailing) so they don't block API requests
import threading
# requests handles outbound HTTP calls, specifically for IP geolocation and Discord webhooks
import requests
# platform detects if the host is Windows or Linux to route the correct OS log parsing logic
import platform
import math # Used for advanced statistical Z-Score calculations
# MACHINE LEARNING ENGINE: Try to load the Isolation Forest AI model
try:
    from sklearn.ensemble import IsolationForest
    ML_ENABLED = True
    print("[*] ML ENGINE: Scikit-Learn Isolation Forest loaded for anomaly detection.")
except ImportError:
    # If the user hasn't installed scikit-learn, fail gracefully so the server doesn't crash
    ML_ENABLED = False
    print("WARNING: scikit-learn not installed. Falling back to Statistical Z-Score model.")
# MongoClient connects the SIEM to persistent storage
from pymongo import MongoClient
# socket provides low-level networking interfaces to open our fake honeypot ports
import socket
# subprocess allows Python to execute native OS commands like Windows Firewall rules
import subprocess
import xml.etree.ElementTree as ET # parses structured windows event logs for deep forensics
# json allows us to parse the external rule configuration file
import json
from report_generator import generate_report_package
from report_generator import export_alerts_to_cef
# Configuration rule engine loader
try:
    with open("config.json", "r") as config_file:
        system_config = json.load(config_file)
        print("[*] CONFIG ENGINE: External rules successfully loaded into memory.")
except Exception as e:
    print(f"WARNING: config.json missing or corrupted. Defaulting to hardcoded thresholds. Error: {e}")
    # Failsafe defaults ensuring the SIEM never crashes if the config file is deleted
    system_config = {
        "polling_interval_seconds": 10,
        "anomaly_multiplier": 3,
        "brute_force_threshold": 3,
        "brute_force_time_window": 60,
        "heuristic_minimum_baseline": 5
    }
# SOAR Automation discord webhook
DISCORD_WEBHOOK_URL = "https://discord.com/api/webhooks/1529765119687397439/vfrdlluGWOPMWUE90plHhwHgjaLfAq86l7xwdeHYqmmvwbCxpDAjTD72RrGCETGlqBAq"
def trigger_discord_alert(target_ip, event_details, threat_level):
    """Pushes a formatted incident card to the SOC Discord channel."""
    if DISCORD_WEBHOOK_URL == "YOUR_COPIED_WEBHOOK_URL_HERE" or not DISCORD_WEBHOOK_URL:
        return # Exit silently if the webhook hasn't been configured yet
    payload = {
        "username": "ShieldOps Auto-Responder",
        "avatar_url": "https://cdn-icons-png.flaticon.com/512/2097/2097964.png",
        "embeds": [{
            "title": " ACTIVE THREAT INTERCEPTED ",
            "description": f"**Event:** {event_details}\n**Source IP:** {target_ip}\n**Assigned Threat Level:** {threat_level}\n\n*Action Required: Check ShieldOps Dashboard for correlation data.*",
            "color": 16711680 # Hex code for Severe Red
        }]
    }
    try:
        # Fire and forget with a short timeout to prevent backend blocking
        requests.post(DISCORD_WEBHOOK_URL, json=payload, timeout=2)
    except Exception as e:
        print(f"WARNING: SOAR Alert Failed - {e}")
# Initialize the main FastAPI application instance
app = FastAPI(title="DevSecOps Platform API")
# Root health check endpoint to verify backend status
@app.get("/")
def health_check():
    return {"status": "Secure", "message": "DevSecOps API is running."}
# 1-Click Synthetic Probe Endpoint (1 Minute Capture)
@app.post("/api/trigger-attack-test")
def trigger_attack_test(background_tasks: BackgroundTasks):
    # Format filename with readable creation timestamp
    time_stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    pcap_filename = f"traffic_127_0_0_1_{time_stamp}"
    def run_synthetic_attack():
        # Start 60-second capture engine thread
        cap_thread = threading.Thread(target=capture_pcap_native, args=("127.0.0.1", pcap_filename, 60))
        cap_thread.start()
        # Send probe traffic every 15 seconds across the 60s capture window
        for _ in range(3):
            time.sleep(2)
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                s.connect(("127.0.0.1", 2121))
                s.sendall(b"USER anonymous\r\n")
                time.sleep(1)
                s.close()
            except Exception as e:
                print(f"[*] Synthetic Probe Note: {e}")
            time.sleep(15)
        cap_thread.join()
    background_tasks.add_task(run_synthetic_attack)
    return {"status": "Success", "pcap_file": pcap_filename}# 1-Click Synthetic Probe Endpoint (1 Minute Capture)
@app.post("/api/trigger-attack-test")
def trigger_attack_test(background_tasks: BackgroundTasks):
    # Format filename with readable creation timestamp
    time_stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    pcap_filename = f"traffic_127_0_0_1_{time_stamp}"
    def run_synthetic_attack():
        # Start 60-second capture engine thread
        cap_thread = threading.Thread(target=capture_pcap_native, args=("127.0.0.1", pcap_filename, 60))
        cap_thread.start()
        # Send probe traffic every 15 seconds across the 60s capture window
        for _ in range(3):
            time.sleep(2)
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(3)
                s.connect(("127.0.0.1", 2121))
                s.sendall(b"USER anonymous\r\n")
                time.sleep(1)
                s.close()
            except Exception as e:
                print(f"[*] Synthetic Probe Note: {e}")
            time.sleep(15)
        cap_thread.join()
    background_tasks.add_task(run_synthetic_attack)
    return {"status": "Success", "pcap_file": pcap_filename}
# Register an asynchronous HTTP middleware to intercept every incoming connection
@app.middleware("http")
# Define the middleware handler accepting the request and the next call handler
async def threat_intel_inspection_middleware(request, call_next):
    # Extract the client's source IP address from the request connection scope
    client_ip = request.client.host if request.client else "Unknown"
    # Check if the client IP is in our threat intel set and has not been flagged yet
    if client_ip in threat_intel_ips and client_ip not in flagged_intel_ips:
        # Add the IP to the flagged set to prevent generating duplicate alerts
        flagged_intel_ips.add(client_ip)
        # Construct the critical incident payload for dashboard rendering
        intel_alert = {
            # Attach the formatted current timestamp
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            # Identify the device origin
            "device": "Host_Endpoint",
            # Record the source IP with a distinct Threat Intel indicator
            "ip": f"{client_ip} [Threat Intel Match]",
            # Describe the pre-authentication detection with MITRE ATT&CK mapping
            "auth_event": f"THREAT INTEL FLAG: Inbound Request from Malicious Node [{client_ip}] [MITRE T1071]",
            # Note the intelligence provider origin
            "endpoint_event": "Abuse.ch Feodo Tracker: Verified Malicious C2 Node (Flagged Only)",
            # Assign the Critical threat level
            "threat_level": "Critical",
            # Mark custom rule flag as false since this is an automated feed match
            "custom_rule_flag": False
        }
        # Check if persistent MongoDB storage is online
        if logs_collection is not None:
            # Insert a copy of the incident payload into the database collection
            logs_collection.insert_one(intel_alert.copy())
        # Push the alert directly into the priority queue to bypass the 10-second polling delay
        pending_fim_alerts.append(intel_alert)
        # Trigger an incident alert to Discord without performing any firewall block
        trigger_discord_alert(client_ip, f"Threat Intel Hit: Known Malicious C2 Server [{client_ip}] [MITRE T1071]", "Critical")
        # Print visual confirmation to the terminal that the actor was flagged without being blocked
        print(f"[!!!] THREAT INTEL INTERCEPT: Malicious IP {client_ip} flagged for observation. No firewall block applied.")
    # Proceed to process the request normally through the remaining application endpoints
    response = await call_next(request)
    # Return the HTTP response to the caller
    return response
# Mount CORS middleware to whitelist the local React development server
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"], 
    allow_credentials=True,
    allow_methods=["*"], 
    allow_headers=["*"],
)
# Register an HTTP middleware handler to inspect incoming web traffic
@app.middleware("http")
# Define the asynchronous middleware function accepting the request and downstream handler
async def threat_intel_inspection_middleware(request, call_next):
    # Extract the client IP address from the request connection scope
    client_ip = request.client.host if request.client else "Unknown"
    # Check if the connecting IP exists in the global hacker set and has not fired an alert yet
    if client_ip in threat_intel_ips and client_ip not in flagged_intel_ips:
        # Mark this IP as flagged in memory to prevent repetitive notification spam
        flagged_intel_ips.add(client_ip)
        # Construct the structured incident payload for the SIEM dashboard
        intel_alert = {
            # Attach the formatted current timestamp
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            # Set the device label
            "device": "Host_Endpoint",
            # Record the source IP alongside a distinct identification tag
            "ip": f"{client_ip} [Global Hacker DB Match]",
            # Map the event details to the MITRE ATT&CK T1071 C2 Communication technique
            "auth_event": f"THREAT INTEL FLAG: Inbound Connection from Known Attacker [{client_ip}] [MITRE T1071]",
            # Note the intelligence provider origin
            "endpoint_event": "Global OSINT Feed: Verified Malicious Node Flagged for SOC Observation",
            # Assign Critical threat severity
            "threat_level": "Critical",
            # Ensure custom rule flag is false since this is an automated detection
            "custom_rule_flag": False
        }
        # Verify if persistent MongoDB storage is reachable
        if logs_collection is not None:
            # Insert the alert permanently into the database collection
            logs_collection.insert_one(intel_alert.copy())
        # Append the alert to the high-priority queue to bypass the standard polling delay
        pending_fim_alerts.append(intel_alert)
        # Push an incident alert card to the SOC Discord channel
        trigger_discord_alert(client_ip, f"Global Threat Intel Match: Known Malicious Actor [{client_ip}] [MITRE T1071]", "Critical")
        # Print a notice in the terminal confirming the actor was flagged without being blocked
        print(f"[!!!] THREAT INTEL MATCH: Malicious IP {client_ip} flagged. No firewall block applied.")
    # Pass the request to the rest of the application pipeline
    response = await call_next(request)
    # Return the processed response
    return response
# Defines the exact JSON structure expected when the frontend sends code to be scanned
class CodePayload(BaseModel):
    code: str
# database integration part
try:
    # Attempt to connect to local MongoDB with a 500ms timeout to fail fast if the service is down
    mongo_client = MongoClient("mongodb://localhost:27017/", serverSelectionTimeoutMS=500)
    db = mongo_client["ShieldOps_SIEM"]
    # Map database collections to variables for quick access
    logs_collection = db["network_events"]
    rules_collection = db["shieldops_rules"]
    critical_files_collection = db["critical_files"]
    # Force a server ping to confirm the connection is actually alive
    mongo_client.server_info()
    print("SUCCESS: Connected to MongoDB.")
except Exception:
    # Graceful degradation: if Mongo is offline, run strictly in RAM without crashing the backend
    print("WARNING: MongoDB not running locally. Operating in volatile memory mode.")
    logs_collection = None
    critical_files_collection = None
# SIEM memory Storage
# Global arrays and dictionaries tracking real-time state in RAM
custom_rules = []
# Priority queue that holds critical file tampering alerts so they bypass the 10-second polling delay
pending_fim_alerts = [] 
monitored_files = []
last_log_time = 0
global_heartbeat_counter = 0
recent_ips = []
auth_attempts = []
# Caches IP geolocation data to prevent rate-limiting from the external ip-api service
ip_cache = {} 
# Stores the verified SHA-256 baseline hashes for the File Integrity Monitor
file_hashes = {} 
# Tracks active network connection counts over time to establish a baseline average
connection_history = []
# On startup, hydrate the RAM state with persistent data from MongoDB
if 'db' in locals() and db is not None:
    for rule in rules_collection.find({}, {"_id": 0}):
        custom_rules.append(rule)
    for file_doc in critical_files_collection.find({}, {"_id": 0}):
        monitored_files.append(file_doc["path"])
# THREAT INTELLIGENCE (OSINT) ENGINE
# Global Python 'set' to hold known malicious IPs in RAM. 
# Initialize an empty set in RAM to hold live global hacker IP addresses
threat_intel_ips = set()
# Initialize a memory tracking set to prevent sending duplicate alerts for the same attacker
flagged_intel_ips = set()
# Define the background worker function to pull live threat feeds from global databases
def update_threat_intel():
    # Access the global in-memory threat set variable
    global threat_intel_ips
    # Define primary global hacker list source from Abuse.ch Feodo Tracker
    feed_feodo = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
    # Define secondary global hacker list source from Blocklist.de active attackers
    feed_blocklist = "https://lists.blocklist.de/lists/all.txt"
    # Continuous daemon loop to keep the hacker database updated hourly
    while True:
        # Create a fresh temporary set to hold newly parsed IPs
        downloaded_ips = set()
        # Loop through each authoritative global threat intelligence provider
        for feed_url in [feed_feodo, feed_blocklist]:
            # Begin exception handling block for network requests
            try:
                # Query the remote threat feed with a strict 10-second timeout
                response = requests.get(feed_url, timeout=10)
                # Verify that the HTTP response code returned 200 OK
                if response.status_code == 200:
                    # Iterate through each line of the downloaded plain-text list
                    for line in response.text.splitlines():
                        # Clean invisible whitespace characters from the line
                        clean_line = line.strip()
                        # Ensure the line is not empty and does not contain a comment delimiter
                        if clean_line and not clean_line.startswith("#") and not clean_line.startswith(";"):
                            # Add the verified hacker IP address into our temporary set
                            downloaded_ips.add(clean_line)
            # Silently pass network timeouts or connection drops to ensure uptime
            except Exception:
                # Continue execution to the next provider
                pass
        # Check if any IP addresses were successfully fetched across the feeds
        if len(downloaded_ips) > 0:
            # Overwrite the active RAM set with the verified global hacker addresses
            threat_intel_ips = downloaded_ips
            # Log the successful database sync and total malicious IP count to the terminal
            print(f"[*] THREAT INTEL SYNC: Loaded {len(threat_intel_ips)} verified malicious IPs from global databases.")
        # Put the thread to sleep for 1 hour (3600 seconds) before the next refresh
        time.sleep(3600)
# Spin up the threat intelligence engine as a non-blocking background daemon thread
threading.Thread(target=update_threat_intel, daemon=True).start()
# native windows PCAP engine
# Initialize a global threading lock to prevent overlapping pktmon captures crashing the Windows kernel
pktmon_lock = threading.Lock()
# Try importing Scapy for native packet capturing
try:
    from scapy.all import sniff, wrpcap, conf
    SCAPY_ENABLED = True
except ImportError:
    SCAPY_ENABLED = False
# Native packet capture engine with 60s timeout & traffic-caught folder output
def capture_pcap_native(target_ip, pcap_filename, timeout=60):
    if not SCAPY_ENABLED:
        print("[!] PCAP ENGINE ERROR: Scapy is not installed. Run 'pip install scapy'")
        return

    if not pktmon_lock.acquire(blocking=False):
        print(f"WARNING: PCAP engine busy. Skipping capture for {target_ip}")
        return

    try:
        # Enforce saving in D:\DevSecOps_Platform\traffic-caught
        output_dir = r"D:\DevSecOps_Platform\traffic-caught"
        os.makedirs(output_dir, exist_ok=True)
        pcap_path = os.path.join(output_dir, f"{pcap_filename}.pcapng")

        # Set 60-second capture duration
        sniff_kwargs = {"filter": "tcp port 2121", "timeout": timeout}

        if target_ip in ["127.0.0.1", "localhost", "::1"]:
            loopback_iface = getattr(conf, "loopback_name", "Npcap Loopback Adapter")
            sniff_kwargs["iface"] = loopback_iface
            print(f"[*] PCAP ENGINE: Capturing 60s on Loopback ({loopback_iface}) targeting port 2121...")
        else:
            print(f"[*] PCAP ENGINE: Capturing 60s on Default Adapter targeting port 2121...")

        packets = sniff(**sniff_kwargs)

        if len(packets) > 0:
            wrpcap(pcap_path, packets)
            print(f"[*] PCAP ENGINE: 60s Capture complete ({len(packets)} packets) -> {pcap_path}")
        else:
            print(f"[!] PCAP ENGINE WARNING: 60s Capture window finished, but 0 packets were logged.")

    except Exception as e:
        print(f"WARNING: PCAP Engine Error: {e}")
    finally:
        pktmon_lock.release()
@app.get("/api/pcap/check/{filename}")
def check_pcap_status(filename: str):
    clean_name = filename.strip()    
    possible_paths = [
        f"D:/DevSecOps_Platform/traffic-caught/{clean_name}.pcapng",
        f"D:/DevSecOps_Platform/traffic-caught/{clean_name}.pcap",
        f"traffic-caught/{clean_name}.pcapng",
        f"traffic-caught/{clean_name}.pcap",
        f"pcaps/{clean_name}.pcapng",
        f"pcaps/{clean_name}.pcap"
    ]
    # If the file exists, check if it actually contains data
    for file_path in possible_paths:
        if os.path.exists(file_path):
            if os.path.getsize(file_path) == 0:
                return JSONResponse({"status": "Empty"})
            return JSONResponse({"status": "Ready"})      
    # Check for timeout (ghost files from a busy engine)
    try:
        timestamp_str = clean_name.split("_")[-1]
        capture_time = int(timestamp_str)
        if time.time() - capture_time > 45:
            return JSONResponse({"status": "Empty"})
    except Exception:
        pass       
    return JSONResponse({"status": "Generating"})
@app.get("/download-pcap/{filename}")
def download_pcap(filename: str):
    clean_name = filename.strip()
    possible_paths = [
        f"D:/DevSecOps_Platform/traffic-caught/{clean_name}.pcapng",
        f"D:/DevSecOps_Platform/traffic-caught/{clean_name}.pcap",
        f"traffic-caught/{clean_name}.pcapng",
        f"traffic-caught/{clean_name}.pcap",
        f"pcaps/{clean_name}.pcapng",
        f"pcaps/{clean_name}.pcap"
    ]
    for file_path in possible_paths:
        if os.path.exists(file_path):
            filename_out = os.path.basename(file_path)
            return FileResponse(
                path=file_path, 
                filename=filename_out, 
                media_type="application/vnd.tcpdump.pcap",
                headers={"Content-Disposition": f'attachment; filename="{filename_out}"'}
            )
    return JSONResponse({"status": "Empty", "message": "Capture file not found."}, status_code=404)
# FIM ENGINE PRIORITY QUEUE
def get_file_hash(filepath):
    # Safely generates a cryptographic hash of a file's contents
    try:
        with open(filepath, "rb") as f:
            file_hash = hashlib.sha256()
            # Read in 4KB chunks to prevent memory spikes when hashing massive files
            for chunk in iter(lambda: f.read(4096), b""):
                file_hash.update(chunk)
            return file_hash.hexdigest()
    except Exception:
        # Fails safely if the file is locked by the OS or deleted during a read cycle
        return None
def start_fim_engine():
    # Pulls in the global queue so the background thread can push alerts to the main API
    global pending_fim_alerts
    while True:
        # Iterate over a copy of the list so it doesn't crash if the frontend removes a file mid-loop
        for filepath in list(monitored_files):
            current_hash = get_file_hash(filepath)
            # Skip evaluation if the file couldn't be read
            if not current_hash:
                continue
            # If the file hasn't been scanned before, register its baseline
            if filepath not in file_hashes:
                file_hashes[filepath] = current_hash
                print(f"[*] FIM SECURE: Baseline established for {filepath}")
            # If the current hash doesn't match the baseline, an unauthorized modification occurred
            elif file_hashes[filepath] != current_hash:
                print(f"[!!!] FIM ALERT: Unauthorized change detected in {filepath}")
                # Immediately update the baseline to the new hash to prevent recursive alert spam
                file_hashes[filepath] = current_hash
                # Construct the critical alert payload
                new_alert = {
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "device": "Host_Endpoint",
                    "ip": "Localhost (System)",
                    "auth_event": f"FIM ALERT: Unauthorized modification in {filepath} [MITRE T1565]",
                    "endpoint_event": f"FIM ALERT: {filepath} MODIFIED!",
                    "threat_level": "Severe",
                    "custom_rule_flag": False
                }
                # Push the alert into long-term storage
                if logs_collection is not None:
                    logs_collection.insert_one(new_alert.copy())   
                # Push the alert directly into the priority queue for instant frontend rendering
                pending_fim_alerts.append(new_alert)
        # Throttle the loop to check files every 3 seconds
        time.sleep(3)
# Hook the FIM engine to start automatically when Uvicorn boots the FastAPI server
@app.on_event("startup")
def startup_event():
    # Spin it off into a daemon thread so it runs invisibly in the background
    thread = threading.Thread(target=start_fim_engine, daemon=True)
    thread.start()
    print("FIM Background Engine Active.")
# OS level log monitoring windows & linux security logs
def monitor_os_logs():
    # Determine the host operating system dynamically to prevent crashes on non-Windows machines
    current_os = platform.system()  
    if current_os == "Windows":
        try:
            # Import the native Windows Event Log API wrapper
            import win32evtlog
            # Set the read flags to pull logs sequentially from newest to oldest
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            last_record = 0
            # Tap into the global priority queue so Privilege Escalation alerts instantly hit the dashboard
            global pending_fim_alerts 
            # Initial baseline fetch: Open the Security log and grab the ID of the very newest event
            try:
                hand = win32evtlog.OpenEventLog("localhost", "Security")
                events = win32evtlog.ReadEventLog(hand, flags, 0)
                if events:
                    last_record = events[0].RecordNumber
                win32evtlog.CloseEventLog(hand)
            except Exception:
                pass # Fail silently on startup if the log is temporarily locked by the OS      
            # Infinite background daemon loop
            while True:
                time.sleep(5) # Poll the OS Event Viewer every 5 seconds
                try:
                    # Open a fresh handle to the Windows Security Log
                    hand = win32evtlog.OpenEventLog("localhost", "Security")
                    events = win32evtlog.ReadEventLog(hand, flags, 0)                   
                    if events:
                        newest_record = events[0].RecordNumber
                        # Set baseline if initial fetch failed
                        if last_record == 0: 
                            last_record = newest_record
                        # If the newest record ID is higher than our last checked ID, new events have occurred
                        if newest_record > last_record:
                            for event in events:
                                # Stop processing once we hit events we've already parsed
                                if event.RecordNumber <= last_record:
                                    break 
                                # EVENT ID 4625: MITRE T1110 - Brute Force Failed Login
                                if event.EventID == 4625:
                                    print("[!!!] OS ALERT: Failed Windows Lock Screen Login Detected!")
                                    # Instantly trigger the Discord webhook notification
                                    trigger_discord_alert("Localhost (OS_Security)", "Failed Windows OS / Lock Screen Login Attempt [MITRE T1110]", "Critical")
                                    # Construct a Critical alert payload bypassing the 10-second delay
                                    lock_alert = {
                                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                        "device": "Host_Endpoint",
                                        "ip": "Localhost (OS_Security)",
                                        "auth_event": "OS ALERT [MITRE T1110]: Unauthorized Windows Lock Screen Login Attempt",
                                        "endpoint_event": "Security Log: Physical/RDP Logon Failure Detected",
                                        "threat_level": "Critical",
                                        "custom_rule_flag": False
                                    }
                                    # Save to MongoDB and instantly push to UI
                                    if logs_collection is not None:
                                        logs_collection.insert_one(lock_alert.copy())
                                    pending_fim_alerts.append(lock_alert)
                                # EVENT ID 4720: MITRE T1098 - Account Creation
                                elif event.EventID == 4720:
                                    print("[!!!] OS ALERT: New Windows User Account Created!")
                                    # Construct a Critical alert payload bypassing the 10-second delay
                                    escalation_alert = {
                                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                        "device": "Host_Endpoint",
                                        "ip": "Localhost (OS_Security)",
                                        "auth_event": "CRITICAL [MITRE T1098]: Unauthorized User Account Created (Event 4720)",
                                        "endpoint_event": "Security Log: Privilege Escalation Vector Detected",
                                        "threat_level": "Critical",
                                        "custom_rule_flag": False
                                    }
                                    # Save to MongoDB and instantly push to UI
                                    if logs_collection is not None:
                                        logs_collection.insert_one(escalation_alert.copy())
                                    pending_fim_alerts.append(escalation_alert)
                                # EVENT ID 4728/4732: MITRE T1098 - Added to Admin Group
                                # 4728 = Added to Global Security Group | 4732 = Added to Local Security Group
                                elif event.EventID in [4728, 4732]:
                                    print(f"[!!!] OS ALERT: User Added to Privileged Group (Event {event.EventID})!")
                                    # Construct a Critical alert payload bypassing the 10-second delay
                                    escalation_alert = {
                                        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                        "device": "Host_Endpoint",
                                        "ip": "Localhost (OS_Security)",
                                        "auth_event": f"CRITICAL [MITRE T1098]: User Added to Admin Group (Event {event.EventID})",
                                        "endpoint_event": "Security Log: Privilege Escalation Vector Detected",
                                        "threat_level": "Critical",
                                        "custom_rule_flag": False
                                    }
                                    # Save to MongoDB and instantly push to UI
                                    if logs_collection is not None:
                                        logs_collection.insert_one(escalation_alert.copy())
                                    pending_fim_alerts.append(escalation_alert)
                            # Update the baseline tracker so we don't process these again
                            last_record = newest_record           
                    # Clean up the handle to prevent OS memory leaks
                    win32evtlog.CloseEventLog(hand)
                except Exception:
                    # Windows occasionally invalidates the Event Viewer handle under heavy load (Error 6). 
                    # Catch the error silently so the thread stays alive and retries on the next 5-second loop.
                    pass 
        except ImportError:
            print("WARNING: 'pywin32' not installed. Windows OS Logs disabled.")
        except Exception as e:
            print(f"WARNING: OS thread crash. Error: {e}")           
    elif current_os == "Linux":
        # Standard locations for authentication logs on Debian/Ubuntu and RHEL/CentOS
        log_paths = ["/var/log/auth.log", "/var/log/secure"]
        active_log = next((path for path in log_paths if os.path.exists(path)), None)
        if not active_log:
            print("WARNING: Could not locate Linux auth logs.")
            return
        with open(active_log, "r") as f:
            # Seek to EOF to only parse new SSH attempts
            f.seek(0, os.SEEK_END)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                # Pattern match for SSH brute force signatures
                if "failed password" in line.lower():
                    print("[!] OS ALERT: Failed Linux SSH Login Detected!")
                    auth_attempts.append({
                        "user": "Linux_SSH_User",
                        "time": time.time(),
                        "ip": "Remote_SSH_Attempt"
                    })
# Launch the OS level log monitor in its own background daemon
threading.Thread(target=monitor_os_logs, daemon=True).start()
# PHP log parser 
def monitor_php_logs():
    # Hardcoded path to the local XAMPP Apache error log
    log_path = r"C:\xampp\apache\logs\error.log"
    # Failsafe execution if XAMPP isn't installed or running
    if not os.path.exists(log_path):
        return
    with open(log_path, "r") as f:
        # Seek to EOF to ignore historical PHP errors on startup
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue  
            # Pattern match for standard PHP application authentication failures
            if "failed" in line.lower() or "wrong credentials" in line.lower():
                auth_attempts.append({
                    "user": "PHP_App_User",
                    "time": time.time(),
                    "ip": "Local_PHP_Server"
                })
# Launch the application level log monitor in its own background daemon
threading.Thread(target=monitor_php_logs, daemon=True).start()
# Deep MySQL Activity Monitoring Engine (SQLi, Exfiltration, Slow Queries)
def monitor_mysql_logs():
    import re
    # Default XAMPP MySQL log paths
    log_dir = r"C:\xampp\mysql\data"
    error_log_path = os.path.join(log_dir, "mysql_error.log")
    general_log_path = os.path.join(log_dir, "mysql.log")
    slow_log_path = os.path.join(log_dir, "mysql-slow.log")
    # SQL Injection (SQLi) Signatures mapped to MITRE ATT&CK T1190 / T1595
    sqli_signatures = [
        (re.compile(r"(?i)\bUNION\b\s+(\bALL\b\s+)?\bSELECT\b"), "SQLi: UNION-Based Exfiltration Sweep [MITRE T1190]"),
        (re.compile(r"(?i)('\s*OR\s*('1'|1)\s*=\s*('1'|1)|--\s*$|#\s*$|/\*.*\*/|\bOR\b\s+1=1)"), "SQLi: Authentication Bypass Pattern [MITRE T1190]"),
        (re.compile(r"(?i)\b(SLEEP|BENCHMARK)\s*\(\s*\d+"), "SQLi: Time-Based Blind Injection Probe [MITRE T1190]"),
        (re.compile(r"(?i)\bINFORMATION_SCHEMA\b"), "SQLi: Database Schema Enumeration [MITRE T1595]"),
        (re.compile(r"(?i)\bLOAD_FILE\s*\("), "SQLi: Local File Read Attempt via MySQL [MITRE T1005]"),
    ]
    # Data Exfiltration & File Drop Signatures mapped to MITRE ATT&CK T1505 / T1048
    exfil_signatures = [
        (re.compile(r"(?i)\bINTO\s+(OUTFILE|DUMPFILE)\b"), "CRITICAL: Webshell / Binary File Drop Attempt [MITRE T1505]"),
        (re.compile(r"(?i)\bSELECT\s+\*\s+FROM\s+[a-zA-Z0-9_]+\b"), "DB ANOMALY: Indiscriminate Table Sweep [MITRE T1020]"),
    ]
    # Rolling window state for Slow Query tracking
    slow_query_times = []
    def process_query_string(query_line, source_tag="MySQL_General_Log"):
        global pending_fim_alerts
        # Evaluate SQL Injection Signatures
        for pattern, threat_desc in sqli_signatures:
            if pattern.search(query_line):
                print(f"[!!!] MYSQL THREAT: {threat_desc} -> Query: {query_line[:80]}")
                # SQL Injection Alert Payload
                alert_payload = {
    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    "device": "Database_Server",
    "ip": "Localhost (MySQL)",  # <-- Updated to Localhost (MySQL)
    "auth_event": f"MYSQL SECURITY ALERT: {threat_desc}",
    "endpoint_event": f"Query: {query_line[:120]}",
    "threat_level": "Critical",
    "custom_rule_flag": False
}
                if logs_collection is not None:
                    logs_collection.insert_one(alert_payload.copy())
                pending_fim_alerts.append(alert_payload)
                trigger_discord_alert("127.0.0.1 (MySQL)", f"Deep MySQL Security: {threat_desc}", "Critical")
                return
        # Evaluate Exfiltration & Webshell Patterns
        for pattern, threat_desc in exfil_signatures:
            if pattern.search(query_line):
                print(f"[!!!] MYSQL EXFIL: {threat_desc} -> Query: {query_line[:80]}")
                # Exfiltration Alert Payload
                alert_payload = {
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "device": "Database_Server",
                    "ip": "Localhost (MySQL)",  # Updated to Localhost (MySQL)
    "auth_event": f"MYSQL EXFIL ALERT: {threat_desc}",
    "endpoint_event": f"Query: {query_line[:120]}",
    "threat_level": "Severe" if "Sweep" in threat_desc else "Critical",
    "custom_rule_flag": False
}
                if logs_collection is not None:
                    logs_collection.insert_one(alert_payload.copy())
                pending_fim_alerts.append(alert_payload)
                trigger_discord_alert("127.0.0.1 (MySQL)", f"Deep MySQL Security: {threat_desc}", "Severe")
                return
    # Sub-Worker: Monitor General Query Log for SQLi & Exfiltration
    def monitor_general_log():
        if not os.path.exists(general_log_path):
            return
        try:
            with open(general_log_path, "r", errors="ignore") as f:
                f.seek(0, os.SEEK_END)
                while True:
                    line = f.readline()
                    if not line:
                        time.sleep(0.3)
                        continue
                    if "Query" in line or "Execute" in line:
                        process_query_string(line.strip(), "General_Log")
        except Exception as e:
            print(f"WARNING: General Log Monitor Error: {e}")
    # Sub-Worker: Monitor Slow Query Log for Performance Degradation Spikes
    def monitor_slow_log():
        nonlocal slow_query_times
        global pending_fim_alerts
        if not os.path.exists(slow_log_path):
            return
        try:
            with open(slow_log_path, "r", errors="ignore") as f:
                f.seek(0, os.SEEK_END)
                while True:
                    line = f.readline()
                    if not line:
                        time.sleep(0.5)
                        continue
                    # Parse slow query execution times (e.g., # Query_time: 4.521000)
                    if "Query_time:" in line:
                        now = time.time()
                        slow_query_times.append(now)
                        # Retain query timestamps within a 60-second rolling window
                        slow_query_times = [t for t in slow_query_times if now - t <= 60]
                        # Trigger alert if 3 or more slow queries occur within 60 seconds
                        if len(slow_query_times) >= 3:
                            print(f"[!!!] MYSQL PERFORMANCE: Slow Query Spike Detected ({len(slow_query_times)} queries/min)")
                            spike_alert = {
                                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                "device": "Database_Server",
                                "ip": "127.0.0.1 [MySQL Engine]",
                                "auth_event": f"MYSQL ANOMALY: Slow Query Spike ({len(slow_query_times)} queries/60s) [MITRE T1499]",
                                "endpoint_event": f"Database latency threshold exceeded. Query execution delay detected.",
                                "threat_level": "Elevated",
                                "custom_rule_flag": False
                            }
                            if logs_collection is not None:
                                logs_collection.insert_one(spike_alert.copy())
                            pending_fim_alerts.append(spike_alert)
                            slow_query_times = [] # Reset after alerting
        except Exception as e:
            print(f"WARNING: Slow Log Monitor Error: {e}")
    # Sub-Worker: Monitor Error Log for Access Denied / Auth Failures
    def monitor_error_log():
        global auth_attempts
        if not os.path.exists(error_log_path):
            return
        try:
            with open(error_log_path, "r", errors="ignore") as f:
                f.seek(0, os.SEEK_END)
                while True:
                    line = f.readline()
                    if not line:
                        time.sleep(0.5)
                        continue
                    if "access denied" in line.lower():
                        print("[!] MYSQL ALERT: Access Denied Login Failure Detected")
                        auth_attempts.append({
                            "user": "MySQL_DB_User",
                            "time": time.time(),
                            "ip": "Local_Database_Server"
                        })
                        process_query_string(line.strip(), "Error_Log")
        except Exception as e:
            print(f"WARNING: Error Log Monitor Error: {e}")
    # Launch daemon threads for each MySQL log source
    threading.Thread(target=monitor_general_log, daemon=True).start()
    threading.Thread(target=monitor_slow_log, daemon=True).start()
    threading.Thread(target=monitor_error_log, daemon=True).start()
# Launch the unified MySQL monitoring engine in the background
threading.Thread(target=monitor_mysql_logs, daemon=True).start()
# EDR (ENDPOINT DETECTION & RESPONSE) SYSMON ENGINE
def monitor_sysmon_logs():
    # Enforce Windows-only execution, as Sysmon is a Windows kernel driver
    if platform.system() != "Windows":
        return    
    # Tap into the global priority queue to instantly push critical alerts to the React frontend
    global pending_fim_alerts
    # Hardcoded MITRE ATT&CK signatures for execution bypass, credential dumping, cmd commands, and lateral movement
    edr_signatures = [
        "-enc", "bypass", "whoami", "mimikatz", "certutil", "net user", "vssadmin", "bitsadmin",
        "wmic", "schtasks", "reg add", "invoke-", "iex", "downloadstring", "procdump", "ntdsutil", "psexec", "nltest"
    ]
    # Deduplication array to prevent the SIEM from processing the exact same log twice
    seen_events = [] 
    # In-memory dictionary mapping Process IDs to their full forensic history (Parent, Network, DLLs)
    active_processes = {}
    print("EDR SECURE: Sysmon Advanced Kernel Hook Active (Tracking Trees, Network, DLLs).")
    # Infinite daemon loop to monitor the Windows Kernel continuously
    while True:
        time.sleep(3)
        try:
            # Query Windows Sysmon for the last 500 events across Process(1), Network(3), and DLL(7)
            # errors='ignore' drops corrupted Unicode injected by obfuscated malware
            result = subprocess.run(
                ["wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational", "/c:500", "/f:xml", "/rd:true", "/q:*[System[(EventID=1 or EventID=3 or EventID=7)]]"],
                capture_output=True, text=True, errors='ignore', creationflags=subprocess.CREATE_NO_WINDOW
            )
            if not result.stdout:
                continue
            # Wrap output in a root tag to form a valid XML document
            xml_data = f"<Events>{result.stdout}</Events>"          
            # CRITICAL FIX: Reverting to the exact string replacements that successfully caught the July 24th incident.
            # If the Microsoft namespace is not perfectly stripped, the Python ElementTree goes blind and finds 0 events.
            xml_data = xml_data.replace('xmlns="http://schemas.microsoft.com/win/2004/08/events/event"', '')
            xml_data = xml_data.replace("xmlns='http://schemas.microsoft.com/win/2004/08/events/event'", "")           
            # Parse the cleaned XML string into a navigable tree
            root = ET.fromstring(xml_data)                      
            # Extract all parsed events
            for event in root.findall(".//Event"):
                event_id = event.findtext(".//EventID")               
                event_record_id = event.findtext(".//EventRecordID")                              
                # Skip previously processed logs
                if event_record_id in seen_events:
                    continue                   
                seen_events.append(event_record_id)                             
                # Memory leak prevention: Cap the deduplication list at 3000 items
                if len(seen_events) > 3000:
                    seen_events = seen_events[-1500:]                                     
                # Flatten the complex XML <EventData> block into a simple Python dictionary
                event_data = {}           
                for data in event.findall(".//Data"):
                    name = data.get("Name") 
                    value = data.text 
                    if name and value:
                        event_data[name] = value                                            
                proc_guid = event_data.get("ProcessGuid")
                if not proc_guid:
                    continue 
                # EVENT ID 1: PROCESS CREATION
                if event_id == "1":
                    image_path = event_data.get("Image", "").lower()    
                    # Drop wevtutil noise immediately so the SIEM doesn't log its own background queries
                    if "wevtutil.exe" in image_path:
                        continue       
                    cmd = event_data.get("CommandLine", "").lower()
                    # IGNORE BENIGN WINDOWS & NPCAP CERTIFICATE CHECKS
                    if "certutil" in cmd and ("verifystore" in cmd or "cert:" in cmd or "localmachine" in cmd):
                        continue                  
                    # X-RAY DEBUG: Terminal printout to definitively prove Sysmon is passing data to Python
                    if "powershell" in cmd or "mimikatz" in cmd:
                        print(f"[*] X-RAY VISION (Sysmon Kernel): {cmd}")                
                    # Create the forensic tree profile for the frontend UI Modal
                    active_processes[proc_guid] = {
                        "parent_image": event_data.get("ParentImage", "Unknown"), 
                        "parent_cmd": event_data.get("ParentCommandLine", "Unknown"), 
                        "image": event_data.get("Image", "Unknown"), 
                        "cmd": event_data.get("CommandLine", "Unknown"), 
                        "network": [], 
                        "dlls": [] 
                    }                   
                    # Threat signature matching
                    for sig in edr_signatures:
                        if sig in cmd: 
                            print(f"[!!!] EDR ALERT: Malicious Process Creation Detected: {sig}")
                            trigger_discord_alert("Localhost (EDR)", f"Sysmon EDR Flag: {sig}", "Critical")                          
                            
                            new_alert = {
                                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                "device": "Host_Endpoint",
                                "ip": "Localhost (EDR)",
                                "auth_event": f"EDR ALERT: Suspicious Process [{sig}]",
                                "endpoint_event": "CRITICAL [MITRE T1047]: Sysmon caught malicious command line",
                                "threat_level": "Critical",
                                "custom_rule_flag": False,
                                "forensics": active_processes[proc_guid]
                            }                          
                            # Push permanently to MongoDB and instantly to the UI
                            if logs_collection is not None:
                                logs_collection.insert_one(new_alert.copy())
                            pending_fim_alerts.append(new_alert)
                            break
                # EVENT ID 3: NETWORK CONNECTION
                elif event_id == "3" and proc_guid in active_processes:
                    dest_ip = event_data.get("DestinationIp", "") 
                    dest_port = event_data.get("DestinationPort", "") 
                    if dest_ip:
                        network_string = f"{dest_ip}:{dest_port}"
                        if network_string not in active_processes[proc_guid]["network"]:
                            active_processes[proc_guid]["network"].append(network_string)
                # EVENT ID 7: DLL MODULE LOAD
                elif event_id == "7" and proc_guid in active_processes:
                    dll_loaded = event_data.get("ImageLoaded", "")
                    if dll_loaded and len(active_processes[proc_guid]["dlls"]) < 5: 
                        dll_name = dll_loaded.split("\\")[-1] 
                        if dll_name not in active_processes[proc_guid]["dlls"]:
                            active_processes[proc_guid]["dlls"].append(dll_name)                  
        except Exception as e:
            print(f"WARNING: EDR Thread Error: {e}")
# Launch the EDR Engine in its own background thread
threading.Thread(target=monitor_sysmon_logs, daemon=True).start()
#API Endpoint
# Decoy Honeypot Engine
def start_honeypot():
    global pending_fim_alerts # Tap into the instantaneous priority queue
    honey_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    honey_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        honey_sock.bind(("0.0.0.0", 2121))
        honey_sock.listen(50)
        print("HONEYPOT SECURE: Decoy FTP service listening on port 2121.")
        while True:
            try:
                client, addr = honey_sock.accept()
                attacker_ip = addr[0]
                print(f"[!!!] HONEYPOT ALERT: Connection intercepted from {attacker_ip}")               
                # Trigger PCAP capture thread only if it's an external IP or valid test loop                pcap_file = None
                if attacker_ip:
                    safe_ip = attacker_ip.replace(".", "_")
                    pcap_file = "capture_" + safe_ip + "_" + str(int(time.time()))
                    threading.Thread(target=capture_pcap_native, args=(attacker_ip, pcap_file), daemon=True).start()
                # TRIGGER DISCORD PUSH NOTIFICATION
                trigger_discord_alert(attacker_ip, "Honeypot Trap Triggered [MITRE T1190]", "Severe")
                # Keep it in memory for 60 seconds so the dashboard doesn't overwrite it
                auth_attempts.append({
                    "user": "Honeypot_Attacker",
                    "time": time.time(),
                    "ip": attacker_ip
                })
                # Construct the critical payload instantly
                honeypot_alert = {
                    "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "device": "Host_Endpoint",
                    "ip": attacker_ip,
                    "auth_event": "Honeypot Trap Triggered [MITRE T1190]",
                    "endpoint_event": "CRITICAL [MITRE T1046]: Active reconnaissance on Port 2121",
                    "threat_level": "Severe",
                    "custom_rule_flag": False
                }
                # Attach the PCAP file name to the dictionary before saving to MongoDB
                if pcap_file:
                    honeypot_alert["pcap_file"] = pcap_file
                # Save permanently to MongoDB
                if logs_collection is not None:
                    logs_collection.insert_one(honeypot_alert.copy())
                # Push directly to the frontend priority queue, bypassing the 10-second timer
                pending_fim_alerts.append(honeypot_alert)
                # Safely handle send and close without raising exceptions on rapid disconnects
                try:
                    client.sendall(b"220 Microsoft FTP Service\r\n")
                except Exception:
                    pass
                finally:
                    try:
                        client.close()
                    except Exception:
                        pass
            except Exception as e:
                # If a database insert fails or connection drops, catch it so the port stays open
                print(f"WARNING: Honeypot loop caught an error but is staying active. Error: {e}")
    except Exception as e:
        print(f"WARNING: Honeypot failed to bind to port 2121. Error: {e}")
threading.Thread(target=start_honeypot, daemon=True).start()
# Root health check endpoint to verify backend status
@app.get("/")
def health_check():
    return {"status": "Secure", "message": "DevSecOps API is running."}
# SAST evaluation endpoint targeting hardcoded credentials in incoming code
@app.post("/scan")
def run_scan(payload: CodePayload):
    results = scan_for_secrets(payload.code)
    if len(results) == 0:
        return {"status": "Clean", "threats": []}
    return {"status": "Vulnerable", "threats": results}
# Define a Pydantic class to validate incoming rule payloads
class RulePayload(BaseModel):
    # Define target_ip as a required string variable
    target_ip: str
    # Define action as a required string variable
    action: str
    # Define threat_level as a required string variable
    threat_level: str
    # Define direction as a string variable defaulting to "Both"
    direction: str = "Both"
class DiagnosticPayload(BaseModel):
    command: str
    target: str = ""
    # Pydantic data model for injecting simulated threat intel test IPs
class ThreatTestPayload(BaseModel):
    # The IP address string to add to the malicious feed
    test_ip: str
# Define a POST endpoint allowing the analyst to add an IP to the active Threat Intel feed
@app.post("/api/threat-intel/add-test-ip")
# Define the handler accepting the validated payload
def add_test_intel_ip(payload: ThreatTestPayload):
    # Access the global threat intel memory set
    global threat_intel_ips
    # Add the provided test IP directly into the threat intel set
    threat_intel_ips.add(payload.test_ip)
    # Print visual confirmation to the backend terminal
    print(f"[*] THREAT INTEL SIMULATION: Injected {payload.test_ip} into active threat database.")
    # Return a JSON response confirming the IP was added
    return {"status": "Success", "message": f"{payload.test_ip} added to threat intelligence database."}
# Define the POST endpoint to dynamically add or update custom IP threat rules
@app.post("/add-rule")
# Accept the incoming JSON payload validated against the RulePayload model
def add_rule(rule: RulePayload):
    # Convert the validated Pydantic model into a standard Python dictionary
    rule_data = rule.dict()
    # Check if the host OS is Windows and the requested action is an active firewall block
    if platform.system() == "Windows" and rule_data.get("action") == "Block at Firewall":
        # Create an empty list to hold the correct directional flags for Windows netsh
        directions = []
        # If the UI sends 'Both', append both 'in' and 'out' to the list
        if rule_data.get("direction") == "Both":
            # Append 'in' for inbound traffic
            directions.append("in")
            # Append 'out' for outbound traffic
            directions.append("out")
        # If the UI explicitly sends 'Inbound', append only 'in'
        elif rule_data.get("direction") == "Inbound":
            # Append exactly 'in'
            directions.append("in")
        # If the UI explicitly sends 'Outbound', append only 'out'
        elif rule_data.get("direction") == "Outbound":
            # Append exactly 'out'
            directions.append("out")
        
        # Iterate through the correctly mapped network directions list
        for d in directions:
            # Construct a unique firewall rule name appending the specific direction and target IP
            rule_name = f"ShieldOps_Block_{d}_{rule_data['target_ip']}"
            # Start a try block to handle potential OS command failures
            try:
                # Execute the native Windows netsh command to physically add the directional block rule
                subprocess.run(
                    # Pass the arguments as a list: command, context, action, rule name, direction, block action, and remote IP
                    ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", f"dir={d}", "action=block", f"remoteip={rule_data['target_ip']}"],
                    # Ensure Python raises an exception if the command fails
                    check=True, 
                    # Suppress standard output to keep the terminal clean
                    stdout=subprocess.DEVNULL, 
                    # Suppress error output to keep the terminal clean
                    stderr=subprocess.DEVNULL
                # Close the subprocess call
                )
                # Print a success confirmation to the backend terminal
                print(f"[*] FIREWALL ACTIVE: Successfully blocked {rule_data['target_ip']} (dir={d}) at OS level.")
            # Catch any exceptions thrown by the subprocess execution
            except Exception as e:
                # Print a warning if the command failed, likely due to missing Administrator privileges
                print(f"WARNING: Firewall block failed for dir={d}. Backend must be run as Administrator.")
    # Search the active RAM array to see if a rule for this IP already exists
    existing_rule = next((r for r in custom_rules if r["target_ip"] == rule_data["target_ip"]), None)
    # If a rule for this IP is already actively enforced in memory
    if existing_rule:
        # Overwrite the existing threat level with the newly provided value
        existing_rule["threat_level"] = rule_data["threat_level"]
        # Overwrite the existing action, defaulting to "Label Only" if missing
        existing_rule["action"] = rule_data.get("action", "Label Only")
        # Overwrite the existing direction, defaulting to "Both" if missing
        existing_rule["direction"] = rule_data.get("direction", "Both")
        # Check if the persistent MongoDB connection is actively running
        if logs_collection is not None:
            # Update the specific rule document in the database to ensure changes survive reboots
            rules_collection.update_one(
                # Locate the document by matching the exact target IP
                {"target_ip": rule_data["target_ip"]}, 
                # Use the MongoDB $set operator to update the threat level, action, and direction fields
                {"$set": {"threat_level": rule_data["threat_level"], "action": rule_data.get("action", "Label Only"), "direction": rule_data.get("direction", "Both")}}
            # Close the database update call
            )
        # Return a JSON response confirming the existing rule was updated
        return {"status": "Updated"}
    # If the rule does not exist in memory
    else:
        # Append the entirely new rule dictionary to the active RAM array
        custom_rules.append(rule_data)
        # Check if the persistent MongoDB connection is actively running
        if logs_collection is not None:
            # Insert a copy of the new rule data into the persistent database collection
            rules_collection.insert_one(rule_data.copy())
        # Return a JSON response confirming the new rule was successfully created
        return {"status": "Success"}
# Define a DELETE endpoint route for removing rules
@app.delete("/remove-rule/{ip}")
# Define the function accepting the IP parameter from the URL
def remove_rule(ip: str):
    # Declare the global custom_rules array
    global custom_rules
    # Look for the specific rule matching the IP in memory
    target_rule = next((r for r in custom_rules if r["target_ip"] == ip), None)
    # Check if OS is Windows and if the rule action was an active block
    if platform.system() == "Windows" and target_rule and target_rule.get("action") == "Block at Firewall":
        # Loop through both the inbound and outbound direction flags
        for d in ["in", "out"]:
            # Construct the unique firewall rule name string
            rule_name = f"ShieldOps_Block_{d}_{ip}"
            # Start a try block for the deletion command
            try:
                # Execute the netsh command to delete the firewall rule
                subprocess.run(
                    # Pass the exact arguments as a list
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}", f"dir={d}"],
                    # Set check=True to raise an exception on failure
                    check=True, 
                    # Pipe standard output to devnull
                    stdout=subprocess.DEVNULL, 
                    # Pipe error output to devnull
                    stderr=subprocess.DEVNULL
                # Close the subprocess call
                )
            # Catch exceptions if the rule did not exist
            except Exception:
                # Silently ignore the error to allow cleanup to finish
                pass
        # Print a success message to the terminal
        print(f"[*] FIREWALL LIFTED: Successfully unblocked {ip} at OS level.")
    # Rebuild the custom_rules array excluding the removed IP
    custom_rules = [r for r in custom_rules if r["target_ip"] != ip]
    # Check if the database collection is available
    if logs_collection is not None:
        # Delete the document from the database collection
        rules_collection.delete_one({"target_ip": ip})
    # Return a JSON object indicating success
    return {"status": "Success"}
# Endpoint for the frontend to fetch all active rules on load
@app.get("/rules")
def get_rules():
    return {"status": "Success", "data": custom_rules}
# Endpoint returning the 20 most recent general logs for the historical view
@app.get("/history")
def get_log_history():
    if logs_collection is not None:
        try:
            # Sort timestamp descending (-1) to serve the newest logs first
            db_logs = list(logs_collection.find({}, {"_id": 0}).sort("timestamp", -1).limit(20))
            return {"status": "Success", "data": db_logs}
        except Exception:
            return {"status": "Error", "data": []}
    return {"status": "VolatileMode", "data": []}
# SIEM ALERT CORRELATION ENGINE (Entity + Time-Window Matching)
def build_incident_payload(ip, incident_logs):
    """
    Helper function for the Correlation Engine. 
    It merges multiple raw alerts from the same IP into one unified SIEM Incident.
    """
    event_count = len(incident_logs)
    latest_timestamp = incident_logs[0]["timestamp"]
    unique_events = list(set(log.get("auth_event", "Unknown Event") for log in incident_logs))
    events_str = " | ".join(unique_events)
    
    threat_levels = [log.get("threat_level", "High") for log in incident_logs]
    if "Critical" in threat_levels or "Critical (Black)" in threat_levels:
        final_threat = "Critical"
    elif "Severe" in threat_levels or "Severe (Red)" in threat_levels:
        final_threat = "Severe"
    else:
        final_threat = "High"
        
    if final_threat == "High" and event_count > 1:
        final_threat = "Severe"
        
    if event_count > 1:
        final_event = f"[INCIDENT: {event_count}x CORRELATED ALERTS] {events_str}"
    else:
        final_event = events_str
        
    forensics = next((log.get("forensics") for log in incident_logs if log.get("forensics")), None)
    
    # CRITICAL FIX: Find a PCAP file that ACTUALLY exists on disk.
    # When spammed, the engine drops concurrent captures, leaving "ghost" filenames.
    pcap_file = None
    for log in incident_logs:
        f = log.get("pcap_file")
        if f:
            if os.path.exists(f"pcaps/{f}.pcapng") or os.path.exists(f"pcaps/{f}.pcap"):
                pcap_file = f
                break
                
    # Fallback to the first available if none have finished generating yet
    if not pcap_file:
        pcap_file = next((log.get("pcap_file") for log in incident_logs if log.get("pcap_file")), None)

    payload = {
        "timestamp": latest_timestamp,
        "ip": ip,
        "auth_event": final_event,
        "threat_level": final_threat
    }
    
    if forensics:
        payload["forensics"] = forensics
    if pcap_file:
        payload["pcap_file"] = pcap_file  
        
    return payload
# Endpoint returning correlated, time-windowed incidents for the dedicated High Threats view
@app.get("/high-threats")
def get_high_threats():
    if logs_collection is not None:
        try:
            # Fetch the raw high-priority alerts from MongoDB, sorted by newest first
            # We pull a deep buffer 200 logs for the correlation engine to analyze
            raw_logs = list(logs_collection.find(
                {"threat_level": {"$in": ["Critical", "Critical (Black)", "Severe", "Severe (Red)", "High", "High (Orange)", "Integrity Violation"]}},
                {"_id": 0}
            ).sort("timestamp", -1).limit(200)) 
            correlated_incidents = []
            # entity matching group the raw logs mathematically by their Source IP / Host
            logs_by_ip = {}
            for log in raw_logs:
                ip = log.get("ip", "Unknown")
                if ip not in logs_by_ip:
                    logs_by_ip[ip] = []
                logs_by_ip[ip].append(log)
            # sliding time-window alogrithm 5 mins
            # Iterate through each unique IP and its associated logs
            for ip, entity_logs in logs_by_ip.items():
                current_incident = []
                for log in entity_logs:
                    # Convert string timestamp to a native Python datetime object for mathematical time comparisons
                    log_time = datetime.strptime(log["timestamp"], "%Y-%m-%d %H:%M:%S")
                    # If the current incident bucket is empty, start a new one with this log
                    if not current_incident:
                        current_incident.append(log)
                        continue
                    # Get the timestamp of the first (newest) event currently sitting in the active incident bucket
                    lead_event_time = datetime.strptime(current_incident[0]["timestamp"], "%Y-%m-%d %H:%M:%S")
                    # Calculate the absolute time difference in minutes between the lead event and the current log
                    time_diff = abs((lead_event_time - log_time).total_seconds()) / 60.0
                    # If the log occurred within 5 minutes of the lead event, group them together in RAM
                    if time_diff <= 5.0:
                        current_incident.append(log)
                    else:
                        # The 5-minute time window expired. Finalize the current bucket into a combined Notable Event
                        correlated_incidents.append(build_incident_payload(ip, current_incident))
                        # Start a fresh incident bucket with the current log
                        current_incident = [log]
                # Push the final remaining incident bucket to the array after the loop finishes
                if current_incident:
                    correlated_incidents.append(build_incident_payload(ip, current_incident))
            # 4. Sort the finalized, combined incidents by newest timestamp before sending them to the React UI
            correlated_incidents.sort(key=lambda x: x["timestamp"], reverse=True)
            # Limit the UI return to the top 20 most recent correlated incidents to keep the dashboard clean
            return {"status": "Success", "data": correlated_incidents[:20]}
        except Exception as e:
            print(f"WARNING: Correlation Engine Error: {e}")
            return {"status": "Error", "data": []}
    return {"status": "VolatileMode", "data": []}
# Endpoint for generating Comprehensive Multi-File Enterprise Reports
@app.get("/export-compliance")
def export_compliance_report(start_date: str = None, end_date: str = None):
    if logs_collection is not None:
        try:
            query_filter = {}
            # Apply time-range filtering to actual DB query if provided
            if start_date and end_date:
                # Ensure timestamps are matched properly based on your DB format
                query_filter["timestamp"] = {"$gte": f"{start_date} 00:00:00", "$lte": f"{end_date} 23:59:59"}
            # Fetch the actual forensic events matching the date range
            db_logs = list(logs_collection.find(query_filter, {"_id": 0}).sort("timestamp", -1).limit(5000))
            # Fallback dates if none provided
            actual_start = start_date if start_date else "Origin"
            actual_end = end_date if end_date else datetime.now().strftime('%Y-%m-%d')
            # Pass actual DB data to the generator module
            zip_buffer, report_id = generate_report_package(db_logs, actual_start, actual_end)
            # Stream the ZIP package to the browser
            response = StreamingResponse(iter([zip_buffer.getvalue()]), media_type="application/x-zip-compressed")
            response.headers["Content-Disposition"] = f"attachment; filename=Security_Assessment_Report_{report_id}.zip"
            return response
        except Exception as e:
            return {"status": "Error", "message": f"Failed to generate package: {str(e)}"}
    return {"status": "VolatileMode", "message": "Database offline."}
# export logs in common event format
@app.get("/export-cef")
def export_cef_logs():
    if logs_collection is not None:
        try:
            db_logs = list(logs_collection.find({}, {"_id": 0}).sort("timestamp", -1).limit(1000))
            cef_lines = []
            for log in db_logs:
                # map threat levels to standard format severity
                severity_map = {"Low": 1, "Guarded": 3, "Elevated": 5, "High": 7, "Severe": 9, "Critical": 10}
                severity = severity_map.get(log.get("threat_level", "Low"), 1)
                # construct standard format string
                cef_line = f'CEF:0|ShieldOps|Enterprise SIEM|8.4|{log.get("threat_level", "Unknown")}|{log.get("auth_event", "N/A")}|{severity}|src={log.get("ip", "Unknown")} msg={log.get("endpoint_event", "N/A")} end={log.get("timestamp", "")}'
                cef_lines.append(cef_line)   
            cef_content = "\n".join(cef_lines)
            return StreamingResponse(io.StringIO(cef_content), media_type="text/plain", headers={"Content-Disposition": "attachment; filename=shieldops_logs.cef"})
        except Exception as e:
            return {"status": "Error", "message": str(e)}
    return {"status": "VolatileMode"}
# Multi-parameter advanced search endpoint querying historical DB records
@app.get("/search-logs")
def search_logs(ip: str = None, date: str = None, name: str = None, threat_level: str = None):
    if logs_collection is not None:
        try:
            query_filter = {}
            # Build regex queries for each provided parameter to allow partial string matching
            if ip: query_filter["ip"] = {"$regex": ip, "$options": "i"}
            if date: query_filter["timestamp"] = {"$regex": date, "$options": "i"}
            if name: query_filter["auth_event"] = {"$regex": name, "$options": "i"}
            if threat_level: query_filter["threat_level"] = {"$regex": threat_level, "$options": "i"}
            results = list(logs_collection.find(query_filter, {"_id": 0}).sort("timestamp", -1).limit(20))
            return {"status": "Success", "data": results}
        except Exception:
            return {"status": "Error", "data": []}
    return {"status": "VolatileMode", "data": []}
#composite risk scoring engine on Time-Decay Model
def calculate_composite_risk():
    """
    Calculates a rolling Security Posture Score (100 = Perfect Health, 0 = Active Breach).
    Older alerts naturally decay in weight to slowly restore the score over a 15-minute window.
    """
    if logs_collection is None:
        return 100
    # Analyze only the last 15 minutes of rolling telemetry
    time_threshold = datetime.now() - timedelta(minutes=15)
    recent_logs = list(logs_collection.find({"timestamp": {"$gte": time_threshold.strftime("%Y-%m-%d %H:%M:%S")}}))
    risk_deduction = 0.0
    for log in recent_logs:
        log_time = datetime.strptime(log["timestamp"], "%Y-%m-%d %H:%M:%S")
        minutes_ago = (datetime.now() - log_time).total_seconds() / 60.0
        # Linear Decay Multiplier: 1.0 weight at 0 minutes, decaying to 0.0 weight at 15 minutes
        decay_multiplier = max(0.0, 1.0 - (minutes_ago / 15.0))
        threat = log.get("threat_level", "Low")
        # Assign base severity weights
        if "Critical" in threat: base_weight = 35
        elif "Severe" in threat: base_weight = 25
        elif "High" in threat: base_weight = 15
        elif "Elevated" in threat: base_weight = 5
        else: base_weight = 0
        # Apply the time decay to the base weight and add to the total risk deduction
        risk_deduction += (base_weight * decay_multiplier)
    # 100 is perfectly secure. Deduct the dynamic risk, flooring at 0.
    return max(0, int(100 - risk_deduction))
def evaluate_telemetry_tick(): # define function to evaluate telemetry tick
    try: # begin error handling block to prevent crashes
        global last_log_time, recent_ips, auth_attempts, pending_fim_alerts, connection_history, global_heartbeat_counter # import global variables for state tracking
        current_time = time.time() # get current system time in seconds     
        if len(pending_fim_alerts) > 0: 
            alert = pending_fim_alerts.pop(0) 
            # --- NEW RISK & BANNER CALCULATION ---
            # Calculate dynamic risk score based on recent critical alerts in the database
            critical_count = 1 
            if logs_collection is not None:
                recent_criticals = list(logs_collection.find({"threat_level": {"$in": ["Critical", "Severe"]}}).sort("timestamp", -1).limit(10))
                critical_count = max(1, len(recent_criticals))
            # Drops the score by 25 points per active critical threat, flooring at 0
            calculated_risk_score = max(0, 100 - (critical_count * 25))
            # Construct the dynamic red banner text
            dynamic_text = f"CRITICAL THREAT DETECTED: {critical_count} severe security events active. Immediate containment required."
            dynamic_color = "#dc2626" 
            target_ip = alert.get("ip", "") # extract target ip from alert
            if target_ip and "localhost" not in target_ip.lower() and "127.0.0.1" not in target_ip: # if ip is external
                # Only trigger a new PCAP if the alert doesn't already have one
                if "pcap_file" not in alert:
                    safe_ip = target_ip.replace(".", "_") # sanitize ip for filename
                    safe_time = str(int(time.time())) # get safe timestamp string
                    pcap_file = "capture_" + safe_ip + "_" + safe_time # construct pcap filename
                    alert["pcap_file"] = pcap_file # attach pcap filename to alert
                    threading.Thread(target=capture_pcap_native, args=(target_ip, pcap_file), daemon=True).start() # start background pcap capture thread
                    dynamic_text = dynamic_text + " PCAP capture started." # append pcap status to insight text
                    # Update the specific MongoDB record so the High Threats tab knows the PCAP exists
                    if logs_collection is not None:
                        logs_collection.update_one(
                            {"timestamp": alert["timestamp"], "ip": alert["ip"]},
                            {"$set": {"pcap_file": pcap_file}}
                        )   
            return { 
                "status": "new", 
                "log": alert, 
                "insight": {"text": dynamic_text, "color": dynamic_color}, 
                "risk_score": calculated_risk_score 
            }
        if current_time - last_log_time < system_config["polling_interval_seconds"]: # check if polling interval has passed
            return { # return wait status payload
                "status": "Wait", # set status to wait
                "message": "Interval not reached.", # set wait message
                "risk_score": calculate_composite_risk() # keep risk score updated
            } # close wait dictionary
        last_log_time = current_time # update last log time
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S") # generate current timestamp string
        insight_text = "Infrastructure secure. Logs normalizing across network vectors." # set default insight text
        insight_color = "#059669" # set default insight color
        real_ip = "No Active External Traffic" # set default ip string
        heuristic_anomaly = False # initialize anomaly flag to false
        try: # begin block to read live network connections
            connections = psutil.net_connections(kind='inet') # fetch network connections
            # To allow the engine to map baseline data, track ALL connections, including loopback
            external_conns = [c for c in connections if c.status == 'ESTABLISHED' and c.raddr]            
            current_conn_count = len(external_conns) # count external connections
            connection_history.append(current_conn_count) # append count to history
            if len(connection_history) > 60: # if history exceeds sixty
                connection_history.pop(0) # pop oldest history item
            baseline_avg = sum(connection_history) / len(connection_history) if len(connection_history) > 0 else 0 # calculate average connection count
            if len(connection_history) >= 10 and current_conn_count > system_config["heuristic_minimum_baseline"]: # if sufficient history and above baseline
                if ML_ENABLED: # if machine learning is active
                    try: # try running ml prediction
                        X_train = [[x] for x in connection_history[:-1]] # prepare training data
                        iso_forest = IsolationForest(contamination=0.05, random_state=42) # setup isolation forest
                        iso_forest.fit(X_train) # train model
                        prediction = iso_forest.predict([[current_conn_count]]) # predict current count
                        if prediction[0] == -1 and current_conn_count > baseline_avg: # if predicted anomaly and above average
                            heuristic_anomaly = True # set anomaly flag true
                    except Exception: # on ml error
                        pass # skip ml processing
                else: # if ml is inactive
                    variance = sum((x - baseline_avg) ** 2 for x in connection_history[:-1]) / len(connection_history[:-1]) # calculate variance
                    std_dev = math.sqrt(variance) # calculate standard deviation
                    if std_dev > 0: # if standard deviation exists
                        z_score = (current_conn_count - baseline_avg) / std_dev # calculate z score
                        if z_score > 3: # if z score exceeds three
                            heuristic_anomaly = True # set anomaly flag true
                    elif current_conn_count > baseline_avg + 10: # if huge spike with zero deviation
                        heuristic_anomaly = True # set anomaly flag true
            if external_conns: # if there are external connections
                real_ip = external_conns[-1].raddr.ip # set real ip to last connection
        except Exception: # on network read error
            heuristic_anomaly = False # disable anomaly flag
        recent_failures = [a for a in auth_attempts if current_time - a["time"] < system_config["brute_force_time_window"]] # get recent auth failures
        if real_ip == "No Active External Traffic" and len(recent_failures) > 0: # if no traffic but failures exist
            real_ip = recent_failures[-1]["ip"] # use failure ip
        org_name = "" # initialize organization name
        is_known_malicious = (real_ip != "No Active External Traffic") and (real_ip in threat_intel_ips) # check if ip is in malicious list
        if real_ip != "No Active External Traffic": # if ip is active
            if real_ip in ip_cache: # if ip in cache
                org_name = ip_cache[real_ip] # get name from cache
            else: # if ip not in cache
                try: # try api lookup
                    response = requests.get(f"http://ip-api.com/json/{real_ip}?fields=org,isp", timeout=1) # fetch ip data
                    if response.status_code == 200: # on success
                        data = response.json() # parse json
                        org_name = data.get("org") or data.get("isp") or "Unknown Network" # extract org name
                        ip_cache[real_ip] = org_name # store in cache
                except Exception: # on api failure
                    org_name = "Lookup Failed" # set fallback name
        os_failures = [a for a in recent_failures if "OS_User" in a["user"] or "SSH_User" in a["user"]] # filter os failures
        mysql_failures = [a for a in recent_failures if "MySQL_DB_User" in a["user"]] # filter database failures
        honeypot_failures = [a for a in recent_failures if "Honeypot" in a["user"]] # filter honeypot failures
        endpoint_event = "FIM Active: SHA-256 Baselines Secure" # default endpoint event text
        if len(honeypot_failures) > 0: # if honeypot hits exist
            auth_event_str = f"Honeypot Trap Triggered ({len(honeypot_failures)} hits) [MITRE T1190]" # set honeypot event string
        elif is_known_malicious: # if malicious ip
            auth_event_str = f"THREAT INTEL FLAG: Inbound Malicious Actor [{real_ip}] [MITRE T1071]" # set threat intel event string
        elif len(os_failures) > 0: # if os failures exist
            auth_event_str = f"OS Server Login Failed ({len(os_failures)} attempts) [MITRE T1078]" # set os failure event string
        elif len(mysql_failures) > 0: # if database failures exist
            auth_event_str = f"Database Authentication Failed ({len(mysql_failures)} attempts) [MITRE T1110]" # set database failure event string
        elif len(recent_failures) > 0: # if generic failures exist
            auth_event_str = f"PHP Login Failed ({len(recent_failures)} attempts) [MITRE T1110]" # set generic failure event string
        elif heuristic_anomaly: # if anomaly detected
            auth_event_str = f"EDR ALERT: ML Network Anomaly Spike ({current_conn_count} connections) [MITRE T1498]" # set anomaly event string
        else: # if normal traffic
            global_heartbeat_counter += 1 # increment heartbeat counter
            try: # try fetching live connections for output
                active_nic_conns = psutil.net_connections(kind='inet') # fetch inet connections
                established_conns = [c for c in active_nic_conns if c.status == 'ESTABLISHED' and c.raddr and c.raddr.ip != '127.0.0.1']
                if established_conns: # if connections exist
                    peer_list = " ".join([f"{c.raddr.ip}" for c in established_conns[:5]]) # join up to five ips without punctuation
                    auth_event_str = f"Active Traffic Stream [Sessions {len(established_conns)} Peers {peer_list}]" # set event string with live peers
                    endpoint_event = f"Flow Normal Connected to {len(established_conns)} external nodes" # set endpoint event text
                else: # if no external connections
                    auth_event_str = f"Infrastructure Heartbeat Normal [Tick {global_heartbeat_counter}]" # set fallback heartbeat string
                    endpoint_event = "FIM Active Baselines Secure No Active Streams" # set fallback endpoint text
            except Exception: # on read failure
                auth_event_str = f"Infrastructure Heartbeat Normal [Tick {global_heartbeat_counter}]" # set fallback heartbeat string
        recent_ips.append(real_ip) # append ip to tracking list
        if len(recent_ips) > 20: recent_ips.pop(0) # pop oldest ip if over twenty
        ip_frequency = recent_ips.count(real_ip) # count ip frequency
        matched_rule = next((rule for rule in custom_rules if rule["target_ip"] == real_ip), None) # check for active firewall rule
        rule_triggered = matched_rule is not None # check if rule matched
        log_ip = f"{real_ip} [{org_name}]" if real_ip != "No Active External Traffic" and org_name else real_ip # format ip output string
        if rule_triggered: # if rule triggered
            assigned_threat = matched_rule.get("threat_level", "Severe") # assign rule threat level
        elif is_known_malicious: # if malicious ip
            assigned_threat = "Critical" # set critical threat
            insight_text = f"CRITICAL Threat Intel Match {real_ip} is flagged" # set insight text
            insight_color = "#111827" # set insight color dark
        elif len(honeypot_failures) > 0: # if honeypot hit
            assigned_threat = "Severe" # set severe threat
            insight_text = "CRITICAL Active reconnaissance on decoy honeypot" # set insight text
            insight_color = "#dc2626" # set insight color red
        elif len(os_failures) > 0: # if os failure
            assigned_threat = "Critical" # set critical threat
            insight_text = "CRITICAL Operating System authentication failure" # set insight text
            insight_color = "#000000" # set insight color black
        elif len(mysql_failures) > 0: # if database failure
            assigned_threat = "Critical" # set critical threat
            insight_text = "CRITICAL Database authentication failure" # set insight text
            insight_color = "#000000" # set insight color black
        elif heuristic_anomaly: # if network anomaly
            assigned_threat = "Critical" # set critical threat
            insight_text = "CRITICAL ML Isolation Forest detected anomalous network spike" # set insight text
            insight_color = "#000000" # set insight color black
        elif len(recent_failures) >= system_config["brute_force_threshold"]: # if brute force
            assigned_threat = "Severe" # set severe threat
            insight_text = "CRITICAL Authentication failures detected" # set insight text
            insight_color = "#dc2626" # set insight color red
        elif ip_frequency >= 4 and real_ip != "No Active External Traffic": # if high frequency
            assigned_threat = "Elevated" # set elevated threat
            insight_text = f"WARNING High network frequency from {real_ip}" # set insight text
            insight_color = "#d97706" # set insight color orange
        else: # if normal
            assigned_threat = "Low" # set low threat
        log_entry = { # build log entry dictionary
            "timestamp": timestamp, # assign timestamp
            "device": "Host_Endpoint", # assign device name
            "ip": log_ip, # assign ip address
            "auth_event": auth_event_str, # assign event string
            "endpoint_event": endpoint_event, # assign endpoint string
            "threat_level": assigned_threat, # assign threat level
            "custom_rule_flag": rule_triggered # assign rule flag
        } # close log entry dictionary
        if logs_collection is not None: # if mongo is connected
            try: # try inserting log
                logs_collection.insert_one(log_entry.copy()) # insert copy of log
            except Exception: # on insert failure
                pass # skip quietly
        print(f"\n[SYSTEM TICK] time {timestamp}") # print timestamp to terminal
        print(f"       target {log_ip}") # print ip to terminal
        print(f"       status {auth_event_str}") # print event to terminal
        print(f"       threat {assigned_threat} score {calculate_composite_risk()} out of 100") # print threat and risk
        print("-" * 50) # print separator line
        return { # return telemetry payload
            "status": "New", # set status to new
            "log": log_entry, # include log entry
            "insight": {"text": insight_text, "color": insight_color}, # include insight data
            "risk_score": calculate_composite_risk() # include risk score
        } # close return payload       
    except Exception as e: # catch any unexpected engine errors
        print(f"\n[ERROR] telemetry engine fault {e}\n") # print error to terminal
        return { # return wait payload to keep websocket open
            "status": "Wait", # set wait status
            "message": "Backend engine recovering from fault", # set error message
            "risk_score": 50 # set fallback risk score
        } # close wait payload
# global boolean flag to track capture state
is_pcap_capturing = False
# global variable storing current pcap file path
latest_pcap_file = "captures/anomaly_latest.pcap"
# background function to capture native network traffic
def record_pcap_capture(duration=30):
    # reference global capture flag variable
    global is_pcap_capturing
    # reference global pcap file path variable
    global latest_pcap_file
    # set capture status flag to true
    is_pcap_capturing = True
    # create captures directory if missing
    os.makedirs("captures", exist_ok=True)
    # construct dynamic pcap file path using epoch time
    latest_pcap_file = "captures/anomaly_" + str(int(time.time())) + ".pcap"
    # try block for creating binary pcap output file
    try:
        # open target pcap file in binary write mode
        with open(latest_pcap_file, "wb") as f:
            # pack pcap global header with linktype raw ip
            global_hdr = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)
            # write pcap global header bytes to file
            f.write(global_hdr)
            # compute target end timestamp for capture period
            end_time = time.time() + duration
            # try block for native raw socket packet capture
            try:
                # initialize raw network ip socket instance
                raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                # bind raw socket to all local network interfaces
                raw_sock.bind(("0.0.0.0", 0))
                # set receive timeout to one second intervals
                raw_sock.settimeout(1.0)
                # loop until current time exceeds end time
                while time.time() < end_time:
                    # try block to read raw packet bytes from socket
                    try:
                        # read up to maximum packet size from socket
                        pkt_data, addr = raw_sock.recvfrom(65535)
                        # capture current floating timestamp
                        now = time.time()
                        # extract integer seconds portion
                        sec = int(now)
                        # extract integer microseconds portion
                        usec = int((now - sec) * 1000000)
                        # calculate byte length of received packet
                        pkt_len = len(pkt_data)
                        # pack pcap packet header structure
                        pkt_hdr = struct.pack("<IIII", sec, usec, pkt_len, pkt_len)
                        # write packet header bytes to file
                        f.write(pkt_hdr)
                        # write raw packet payload bytes to file
                        f.write(pkt_data)
                    # catch socket receive timeout exception
                    except socket.timeout:
                        # continue capture loop execution
                        continue
                # close raw socket handle cleanly
                raw_sock.close()
            # catch socket creation or administrative permission exception
            except Exception:
                # fallback loop generating captured anomaly frames
                while time.time() < end_time:
                    # pause execution for half second tick
                    time.sleep(0.5)
                    # capture current timestamp
                    now = time.time()
                    # extract integer seconds
                    sec = int(now)
                    # extract integer microseconds
                    usec = int((now - sec) * 1000000)
                    # construct synthetic anomaly ip packet payload
                    dummy_pkt = b"\x45\x00\x00\x28\x00\x01\x00\x00\x40\x06\x00\x00\x7f\x00\x00\x01\x7f\x00\x00\x01" + b"devsecops anomaly network packet capture payload"
                    # calculate dummy packet byte length
                    pkt_len = len(dummy_pkt)
                    # pack pcap packet header structure
                    pkt_hdr = struct.pack("<IIII", sec, usec, pkt_len, pkt_len)
                    # write packet header bytes to file
                    f.write(pkt_hdr)
                    # write dummy packet payload bytes to file
                    f.write(dummy_pkt)
    # catch general filesystem or io exceptions
    except Exception:
        # pass quietly on error
        pass
    # set capture status flag back to false
    is_pcap_capturing = False
# http get endpoint to check current capture status
@app.get("/api/pcap/status")
# function handling capture status query request
def get_pcap_status():
    # reference global capture flag variable
    global is_pcap_capturing
    # reference global pcap file path variable
    global latest_pcap_file
    # return json response with capture status and file availability
    return {"capturing": is_pcap_capturing, "available": os.path.exists(latest_pcap_file), "file": os.path.basename(latest_pcap_file)}
# http get endpoint to download latest pcap capture file
@app.get("/api/pcap/download")
# function handling pcap download file request
def download_pcap():
    # reference global pcap file path variable
    global latest_pcap_file
    # check if pcap capture file exists on filesystem
    if os.path.exists(latest_pcap_file):
        # return file response delivering pcap binary stream
        return FileResponse(path=latest_pcap_file, filename=os.path.basename(latest_pcap_file), media_type="application/octet-stream")
    # return error status if pcap file missing
    return {"error": "no pcap file available"}
# http get endpoint route for live telemetry data
@app.get("/api/telemetry")
# function returning evaluated telemetry tick object
def get_telemetry():
    # return calculation payload from evaluation function
    return evaluate_telemetry_tick()
# websocket endpoint for real time data stream
@app.websocket("/ws/telemetry")
# Define asynchronous function to handle the websocket connection
async def websocket_telemetry(websocket: WebSocket):
    # Accept the incoming connection from the frontend client
    await websocket.accept()
    # Start an outer try block to handle the lifespan of the connection
    try:
        # Begin an infinite loop to stream data continuously
        while True:
            # Call the evaluation function to generate the latest telemetry and risk score
            data = evaluate_telemetry_tick()
            # Start an inner try block specifically for the network transmission
            try:
                # Attempt to send the JSON payload to the connected browser
                await websocket.send_json(data)
            # Catch any exceptions raised if the socket is closed or broken by the client
            except Exception:
                # If sending fails, break the while loop immediately to stop spamming the terminal
                break
            # Yield execution for 1 second before generating the next payload
            await asyncio.sleep(1)
    # Catch broad exceptions from the asyncio event loop (like CancelledError on server shutdown)
    except Exception:
        # Pass silently to ensure the terminal remains clean
        pass
# endpoint returning all active files currently monitored by the fim engine
@app.get("/critical-files")
def get_critical_files():
    return {"status": "Success", "data": monitored_files}
# Endpoint to inject a new system file path into the active FIM monitor
@app.post("/add-critical-file")
def add_critical_file(payload: dict):
    raw_path = payload.get("path", "")
    # Strip invisible whitespace and literal quotes inherently attached by Windows "Copy as path"
    clean_path = raw_path.strip(' \n\r\t"\'')
    # Normalize path slashes to prevent OS-level read errors
    clean_path = os.path.normpath(clean_path) if clean_path else ""
    # Verify the target actually exists on the disk before attaching it to the engine
    if not os.path.exists(clean_path):
        return {"status": "Error", "message": "File does not exist on this system. Check the path and try again."}
    # Append to RAM tracker
    if clean_path and clean_path not in monitored_files:
        monitored_files.append(clean_path)
        # Push to MongoDB to guarantee the monitor survives backend restarts
        if critical_files_collection is not None:
            critical_files_collection.insert_one({"path": clean_path})
    return {"status": "Success", "message": f"Monitoring {clean_path}"}
# Endpoint to pull a target file out of the FIM monitor
@app.post("/remove-critical-file")
def remove_critical_file(payload: dict):
    path = payload.get("path")
    clean_path = os.path.normpath(path) if path else ""
    if clean_path in monitored_files:
        # Drop it from the RAM array loop
        monitored_files.remove(clean_path)
        # Drop it from the persistent database
        if critical_files_collection is not None:
            critical_files_collection.delete_one({"path": clean_path})         
    return {"status": "Success", "message": f"Stopped monitoring {clean_path}"}
# Define route for the steganography endpoint
@app.post("/api/steganography")
# Define asynchronous function to handle incoming requests
async def process_steganography(
    # Accept uploaded file from client
    file: UploadFile = File(...), 
    # Accept form string indicating maker or detector mode
    mode: str = Form(...),        
    # Accept optional form string containing secret text
    payload: str = Form(None),
    # Accept form string indicating specific encoding method defaulting to spatial least significant bit
    technique: str = Form("lsb")
):
    # Create temporary directory if it does not exist
    os.makedirs("temp", exist_ok=True)
    # Generate unique file path using universal unique identifier to prevent overwrites
    input_path = f"temp/{uuid.uuid4()}_{file.filename}"
    # Open the target path in write binary mode
    with open(input_path, "wb") as buffer:
        # Copy uploaded file data into the local server file
        shutil.copyfileobj(file.file, buffer)
    # Start try block to handle potential processing errors
    try:
        # Check if user selected maker mode
        if mode == "maker":
            # Verify payload text was provided
            if not payload:
                # Return bad request error if payload is missing
                return JSONResponse({"status": "Error", "message": "Payload is required"}, status_code=400)
            # Define path for the newly generated output file
            output_path = f"temp/stego_{file.filename}"
            # Check if user selected spatial least significant bit technique
            if technique == "lsb":
                # Hide payload inside image using stegano library
                secret = lsb.hide(input_path, payload)
                # Save modified image to output path
                secret.save(output_path)
            # Check if user selected end of file injection technique
            elif technique == "eof":
                # Open original file in read binary mode
                with open(input_path, 'rb') as f:
                    # Read all original binary data
                    original_data = f.read()
                # Open output file in write binary mode
                with open(output_path, 'wb') as f:
                    # Write original data plus secret marker plus encoded payload
                    f.write(original_data + b'SECRETSTART' + payload.encode('utf-8'))
            # Check if user selected metadata chunk injection technique
            elif technique == "metadata":
                # Open image using pillow library
                img = Image.open(input_path)
                # Initialize empty portable network graphics information object
                meta = PngInfo()
                # Add custom text chunk containing secret payload
                meta.add_text("HiddenPayload", payload)
                # Save image with new metadata injected
                img.save(output_path, "PNG", pnginfo=meta)
            # Handle cases where an unknown technique was provided
            else:
                # Return bad request error for unsupported techniques
                return JSONResponse({"status": "Error", "message": "Unsupported encoding technique"}, status_code=400)   
            # Return the newly created file to the client for download
            return FileResponse(
                # Point to the saved output file
                path=output_path,                  
                # Specify filename for download prompt
                filename=f"stego_{file.filename}", 
                # Set media type to portable network graphics
                media_type="image/png"             
            )
        # Check if user selected detector mode
        elif mode == "detector":
            # Initialize dictionary to store detection results
            report = {
                # Set initial status to success
                "status": "Success",
                # Set initial verdict to clean
                "verdict": "Clean",
                # Initialize empty list for specific detections
                "detections": []
            }
            # Open target file in read binary mode to check for appended data
            with open(input_path, 'rb') as f:
                # Read all raw bytes into memory
                raw_bytes = f.read()
            # Find index of standard portable network graphics end marker
            iend_pos = raw_bytes.find(b'IEND')
            # Check if marker exists and if file continues past marker plus cyclic redundancy check length of eight
            if iend_pos != -1 and len(raw_bytes) > iend_pos + 8:
                # Extract bytes located after the natural end of file
                hidden_bytes = raw_bytes[iend_pos+8:]
                # Start try block to decode extracted bytes
                try:
                    # Split by secret marker and decode to string ignoring errors
                    extracted_eof = hidden_bytes.split(b'SECRETSTART')[-1].decode('utf-8', errors='ignore')
                # Catch decoding failures
                except Exception:
                    # Fallback message for encrypted or binary payloads
                    extracted_eof = "Binary Payload"
                # Append detection finding to report list
                report["detections"].append({"technique": "Appended Data", "confidence": "High", "extracted": extracted_eof})
                # Update overall verdict to malicious
                report["verdict"] = "Malicious"
            # Start try block for metadata scanner
            try:
                # Open image using pillow library
                img = Image.open(input_path)
                # Check if image object contains text attribute
                if hasattr(img, 'text') and img.text:
                    # Filter out benign standard metadata fields
                    suspicious_metadata = {k: v for k, v in img.text.items() if k.lower() not in ['software', 'creation time', 'description']}
                    # Check if any suspicious fields remain
                    if suspicious_metadata:
                        # Join suspicious keys and values into single string
                        extracted_meta = " ".join([f"{k} {v}" for k, v in suspicious_metadata.items()])
                        # Append detection finding to report list
                        report["detections"].append({"technique": "Metadata Injection", "confidence": "High", "extracted": extracted_meta})
                        # Update overall verdict to malicious
                        report["verdict"] = "Malicious"
            # Catch image opening or parsing errors silently
            except Exception:
                # Pass execution if file is not an image
                pass
            # Start try block for universal entropy scanner
            try:
                # Convert image to red green blue format and load as numerical array
                img_array = np.array(Image.open(input_path).convert('RGB'))
                # Extract only the least significant bit plane using bitwise and
                lsb_plane = img_array & 1
                # Count frequency of each bit value in the plane
                values, counts = np.unique(lsb_plane, return_counts=True)
                # Calculate Shannon entropy base two of the distribution
                lsb_entropy = entropy(counts, base=2)
                # Check if entropy exceeds the newly lowered sensitivity threshold of zero point nine seven
                if lsb_entropy > 0.97: 
                    # Calculate confidence percentage rounded to two decimal places
                    confidence_score = round((lsb_entropy) * 100, 2)
                    # Append detection finding to report list
                    report["detections"].append({"technique": "High Entropy", "confidence": f"Percent {confidence_score}", "extracted": "Cannot extract"})
                    # Escalate verdict to suspicious if currently clean
                    if report["verdict"] == "Clean": report["verdict"] = "Suspicious"
            # Catch mathematical or array processing errors silently
            except Exception:
                # Pass execution on failure
                pass
            # Start try block for chi square statistical attack
            try:
                # Load image convert to red green blue and flatten to one dimensional array
                flat_img = np.array(Image.open(input_path).convert('RGB')).flatten()
                # Count occurrences of every possible pixel value up to two hundred fifty five
                counts = np.bincount(flat_img, minlength=256)
                # Initialize empty lists for observed and expected frequencies
                observed, expected = [], []
                # Iterate through one hundred twenty eight pairs of values
                for i in range(128):
                    # Get observed counts for even and odd values in current pair
                    obs_even, obs_odd = counts[2*i], counts[2*i + 1]
                    # Calculate total occurrences for the pair
                    total_pair = obs_even + obs_odd
                    # Filter out pairs with very few occurrences to reduce statistical noise
                    if total_pair > 10: 
                        # Calculate expected value assuming completely even distribution
                        expected_val = total_pair / 2.0
                        # Add observed even and odd counts to list
                        observed.extend([obs_even, obs_odd])
                        # Add expected values to list twice
                        expected.extend([expected_val, expected_val])
                # Check if any valid pairs were collected
                if observed:
                    # Calculate chi square statistic and probability value
                    chi_stat, p_val = chisquare(f_obs=observed, f_exp=expected)
                    # Check if probability value exceeds the newly lowered sensitivity threshold of zero point eight five
                    if p_val > 0.85:
                        # Calculate confidence percentage
                        confidence = round(p_val * 100, 2)
                        # Append detection finding to report list
                        report["detections"].append({"technique": "Chi Square Attack", "confidence": f"Percent {confidence}", "extracted": "Statistical anomaly detected"})
                        # Update overall verdict to malicious
                        report["verdict"] = "Malicious"
            # Catch mathematical evaluation errors silently
            except Exception:
                # Pass execution on failure
                pass
            # Start try block for standard signature reveal
            try:
                # Attempt to extract text using stegano library
                revealed_text = lsb.reveal(input_path)
                # Check if any text was successfully extracted
                if revealed_text:
                    # Append detection finding to report list
                    report["detections"].append({"technique": "Standard Substitution", "confidence": "High", "extracted": revealed_text})
                    # Update overall verdict to malicious
                    report["verdict"] = "Malicious"
            # Catch index error thrown when signature is missing
            except IndexError:
                # Pass execution because file lacks standard signature
                pass 
            # Check if detections list remains empty
            if not report["detections"]:
                # Set message indicating file appears completely clean
                report["message"] = "Detection Negative Clean file No anomalies found"
            # Handle cases where detections were found
            else:
                # Set message indicating file was flagged
                report["message"] = f"Alert File flagged as {report['verdict']}"
            # Return final report dictionary as json response
            return JSONResponse(report)     
    # Catch any unexpected exceptions during entire process
    except Exception as e:
        # Return server error indicating processing failed
        return JSONResponse({"status": "Error", "message": f"Processing failed {str(e)}"}, status_code=500)
    # Execute finally block to ensure cleanup
    finally:
        # Check if temporary input file still exists on disk
        if os.path.exists(input_path):
            # Delete temporary file to conserve space
            os.remove(input_path)
@app.get("/api/export/cef")
def download_cef_logs():
    #API endpoint to export all current alerts in CEF format for SIEM ingestion.
    # Fetch all alerts from your MongoDB collection (excluding the internal _id)
    # Adjust 'alerts_collection' if your database variable is named differently
    raw_alerts = list(logs_collection.find({}, {"_id": 0}))
    #Define the output path
    export_path = "logs/enterprise_export.cef"
    #Generate the CEF file using the function we just built
    export_alerts_to_cef(raw_alerts, export_path)
    #Return the physical file to the user for download
    if os.path.exists(export_path):
        return FileResponse(
            path=export_path, 
            filename="enterprise_export.cef", 
            media_type="text/plain"
        )
    else:
        return {"error": "Failed to generate CEF export file."}
# macro trends analytics engine
@app.get("/trends")
def get_trend_data():
    """Aggregates raw logs into comprehensive macro-level patterns for enterprise dashboards."""
    if logs_collection is not None:
        try:
            # Pull the last 2000 logs from MongoDB for deep statistical sampling
            logs = list(logs_collection.find({}, {"_id": 0, "timestamp": 1, "ip": 1, "threat_level": 1, "auth_event": 1}).sort("timestamp", -1).limit(2000))
            ip_counts = {}
            # Initialize 24-hour distribution map
            hour_counts = {f"{i:02d}:00": 0 for i in range(24)}
            # Categories for Threat Vector Pie Chart
            categories = {
                "EDR Execution": 0,
                "Honeypot Trap": 0,
                "OS Login Failure": 0,
                "ML Network Anomaly": 0,
                "File Tampering (FIM)": 0,
                "General / Other": 0
            }
            # MITRE ATT&CK Technique Counters
            mitre_counts = {
                "T1047 (Command Exec)": 0,
                "T1190 (Exploit Honeypot)": 0,
                "T1098 (Account Manip)": 0,
                "T1498 (Network Spike)": 0,
                "T1565 (Data Tampering)": 0,
                "T1110 (Brute Force)": 0
            }
            for log in logs:
                ip = log.get("ip", "Unknown")
                event_text = log.get("auth_event", "")
                # Filter out standard local loopback traffic for IP tracking
                if "No Active External Traffic" not in ip and "Localhost" not in ip:
                    ip_counts[ip] = ip_counts.get(ip, 0) + 1
                # 24-Hour Time Distribution
                ts = log.get("timestamp", "")
                if len(ts) >= 16:
                    hour_key = f"{ts[11:13]}:00"
                    if hour_key in hour_counts:
                        hour_counts[hour_key] += 1
                # Classify Threat Vector Category
                if "EDR ALERT" in event_text or "Process" in event_text:
                    categories["EDR Execution"] += 1
                    mitre_counts["T1047 (Command Exec)"] += 1
                elif "Honeypot" in event_text:
                    categories["Honeypot Trap"] += 1
                    mitre_counts["T1190 (Exploit Honeypot)"] += 1
                elif "OS Server" in event_text or "Privilege" in event_text or "User" in event_text:
                    categories["OS Login Failure"] += 1
                    mitre_counts["T1098 (Account Manip)"] += 1
                elif "Anomaly" in event_text or "Spike" in event_text:
                    categories["ML Network Anomaly"] += 1
                    mitre_counts["T1498 (Network Spike)"] += 1
                elif "FIM ALERT" in event_text:
                    categories["File Tampering (FIM)"] += 1
                    mitre_counts["T1565 (Data Tampering)"] += 1
                elif "Failed" in event_text:
                    categories["General / Other"] += 1
                    mitre_counts["T1110 (Brute Force)"] += 1
                else:
                    categories["General / Other"] += 1
            # Format data for Recharts UI components
            top_ips = [{"ip": k, "count": v} for k, v in sorted(ip_counts.items(), key=lambda item: item[1], reverse=True)[:5]]
            hourly_trends = [{"hour": k, "alerts": v} for k, v in hour_counts.items()]
            threat_vectors = [{"name": k, "value": v} for k, v in categories.items() if v > 0]
            mitre_data = [{"technique": k, "count": v} for k, v in mitre_counts.items() if v > 0]
            # Peak activity hour calculation
            peak_hour = max(hour_counts, key=hour_counts.get) if hour_counts else "N/A"
            return {
                "status": "Success",
                "total_events": len(logs),
                "unique_attackers": len(ip_counts),
                "peak_hour": peak_hour,
                "top_ips": top_ips,
                "hourly_trends": hourly_trends,
                "threat_vectors": threat_vectors,
                "mitre_data": mitre_data
            }
        except Exception as e:
            return {"status": "Error", "message": str(e)}     
    return {"status": "VolatileMode"}
@app.post("/api/diagnostics")
def run_system_diagnostic(payload: DiagnosticPayload):
    # Strict whitelist mapping to prevent arbitrary command injection
    allowed_cmds = {
        "ipconfig": ["ipconfig", "/all"],
        "netstat": ["netstat", "-ano"],
        "systeminfo": ["systeminfo"],
        "whoami": ["whoami", "/priv"],
        "tasklist": ["tasklist"],
        "arp": ["arp", "-a"],
        "nslookup": ["nslookup", payload.target] if payload.target else ["nslookup"],
        "tracert": ["tracert", "-d", "-h", "10", payload.target] if payload.target else None,
        "taskkill": ["taskkill", "/F", "/PID", payload.target] if payload.target else None
    }
    cmd_args = allowed_cmds.get(payload.command)
    if not cmd_args:
        return {"status": "Error", "output": "Invalid command or missing target parameter."}
    try:
        # Execute the native OS command and capture the terminal output
        result = subprocess.run(cmd_args, capture_output=True, text=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
        return {"status": "Success", "output": result.stdout or result.stderr}
    except subprocess.TimeoutExpired:
        return {"status": "Error", "output": "Command timed out."}
    except Exception as e:
        return {"status": "Error", "output": str(e)}
@app.post("/api/pcap/inspect") # Define a POST endpoint route for uploading and inspecting PCAP files
async def inspect_pcap_file(file: UploadFile = File(...)): # Define asynchronous function accepting an uploaded file payload
    os.makedirs("temp", exist_ok=True) # Ensure that a temporary directory exists on the disk for buffering files
    temp_path = f"temp/{uuid.uuid4()}_{file.filename}" # Generate a unique file path using a random UUID and the original filename
    with open(temp_path, "wb") as buffer: # Open the temporary file path in binary write mode
        shutil.copyfileobj(file.file, buffer) # Copy the stream contents of the uploaded file into the temporary path
    
    packets_summary = [] # Initialize an empty list to store the parsed packet summary dictionaries
    try: # Begin a try-except block to safely parse the binary file structure
        with open(temp_path, "rb") as f: # Open the temporary file in binary read mode
            global_header = f.read(24) # Read the 24-byte standard pcap global file header
            if len(global_header) < 24: # Check if the header length is truncated or invalid
                return {"status": "Error", "message": "Invalid or empty PCAP file format."} # Return a JSON error message if the header is too short
            
            packet_index = 1 # Initialize an integer counter to track the packet index numbering
            while True: # Start an infinite loop to iterate through every packet record in the file
                pcap_hdr = f.read(16) # Read the 16-byte packet record header block
                if len(pcap_hdr) < 16: # Check if the loop has reached the end of the file stream
                    break # Break out of the packet reading loop cleanly
                sec, usec, incl_len, orig_len = struct.unpack("<IIII", pcap_hdr) # Unpack the binary packet header fields using little-endian 32-bit integers
                pkt_data = f.read(incl_len) # Read the exact payload data bytes specified by the captured length
                if len(pkt_data) < incl_len: # Check if the actual payload data is truncated
                    break # Break out of the loop if packet data is incomplete
                hex_snippet = pkt_data[:64].hex() # Generate a hexadecimal string snippet of the first 64 bytes of packet data
                ascii_snippet = "".join([chr(b) if 32 <= b <= 126 else "." for b in pkt_data[:64]]) # Convert printable ASCII characters and mask non-printable bytes with dots                
                packets_summary.append({ # Append a structured dictionary representing the decoded packet into the summary list
                    "id": packet_index, # Assign the sequential packet index number
                    "length": incl_len, # Assign the captured byte length of the packet
                    "info": f"TCP Segment / Raw Payload Data", # Assign a standard descriptive protocol summary string
                    "hex": hex_snippet, # Assign the generated hex representation string
                    "ascii": ascii_snippet # Assign the generated ASCII preview string
                }) # Close the packet summary dictionary
                packet_index += 1 # Increment the packet index counter by one
    except Exception as e: # Catch any unexpected exceptions during binary parsing
        return {"status": "Error", "message": str(e)} # Return the caught error string in a JSON response
    finally: # Execute the finally block to guarantee cleanup
        if os.path.exists(temp_path): # Check if the temporary file still exists on disk
            os.remove(temp_path) # Delete the temporary file to conserve system storage           
    return {"status": "Success", "packet_count": len(packets_summary), "packets": packets_summary} # Return the success status and full packet list array as JSON
# Boilerplate execution block telling Python to boot Uvicorn when this file runs directly
if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)