# fastapi gives us the core routing and API framework
from fastapi import FastAPI, WebSocket
from fastapi.responses import StreamingResponse
# CORS middleware is required so the React frontend running on port 5173 isn't blocked by the browser
from fastapi.middleware.cors import CORSMiddleware
import asyncio
import csv
import io
# hashlib is used strictly for generating SHA-256 baseline hashes of the monitored files
import hashlib
# uvicorn is the actual ASGI web server that runs this FastAPI application
import uvicorn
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
# SOAR AUTOMATION: DISCORD WEBHOOK INTEGRATION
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
# Mount CORS middleware to whitelist the local React development server
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"], 
    allow_credentials=True,
    allow_methods=["*"], 
    allow_headers=["*"],
)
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
# Sets are used instead of lists because they provide O(1) instant lookup times.
threat_intel_ips = set()
def update_threat_intel():
    """Background daemon that passively fetches known malicious IPs from Abuse.ch every hour."""
    # Tap into the global variable so we can update the active RAM cache
    global threat_intel_ips
    # Feodo Tracker is a free, high-confidence blocklist of active botnet command & control servers
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
    # Start the infinite daemon loop
    while True:
        try:
            # 10-second timeout ensures the thread doesn't hang if your laptop's Wi-Fi drops
            response = requests.get(url, timeout=10)
            # If the HTTP request is successful (Code 200)
            if response.status_code == 200:
                # Create a temporary set to hold the fresh IPs
                new_ips = set()
                # Parse the raw text file downloaded from the university, line by line
                for line in response.text.splitlines():
                    # Ignore comments (lines starting with #) and empty lines
                    if line and not line.startswith("#"):
                        # Strip invisible whitespace/newlines and add the IP to our set
                        new_ips.add(line.strip())       
                # Overwrite the global set with the freshly downloaded list
                threat_intel_ips = new_ips
                print(f"[*] THREAT INTEL SECURE: Loaded {len(threat_intel_ips)} malicious IPs into RAM.")
        except Exception as e:
            # If the download fails (e.g., no internet), fail silently in the background
            pass 
        # Sleep the thread for 3600 seconds (1 hour) to strictly respect the provider's rate limits
        time.sleep(3600)
# Launch the Threat Intel engine immediately in the background as a daemon thread
threading.Thread(target=update_threat_intel, daemon=True).start()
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
# ==============================================================================
# OS LEVEL LOG MONITORING (WINDOWS SECURITY LOGS & LINUX AUTH)
# ==============================================================================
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
                                    
                                # =========================================================
                                # EVENT ID 4625: MITRE T1110 - Brute Force (Failed Login)
                                # =========================================================
                                if event.EventID == 4625:
                                    print("[!] OS ALERT: Failed Windows Server Login Detected!")
                                    # Append to the standard queue to be evaluated by the 10-second heuristic engine
                                    auth_attempts.append({
                                        "user": "Windows_OS_User",
                                        "time": time.time(),
                                        "ip": "Local/RDP_Attempt"
                                    })
                                    
                                # =========================================================
                                # EVENT ID 4720: MITRE T1098 - Account Creation
                                # =========================================================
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
                                    
                                # =========================================================
                                # EVENT ID 4728/4732: MITRE T1098 - Added to Admin Group
                                # =========================================================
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
# ==============================================================================
# EDR (ENDPOINT DETECTION & RESPONSE) SYSMON ENGINE
# ==============================================================================
def monitor_sysmon_logs():
    # Enforce Windows-only execution, as Sysmon is a Windows kernel driver
    if platform.system() != "Windows":
        return
        
    # Tap into the global priority queue to instantly push critical alerts to the React frontend
    global pending_fim_alerts
    
    # Hardcoded MITRE ATT&CK signatures for execution bypass and credential dumping
    edr_signatures = ["-enc", "bypass", "whoami", "mimikatz", "certutil", "net user", "vssadmin", "bitsadmin"]
    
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
        honey_sock.listen(5)
        print("HONEYPOT SECURE: Decoy FTP service listening on port 2121.")
        while True:
            try:
                client, addr = honey_sock.accept()
                attacker_ip = addr[0]
                print(f"[!!!] HONEYPOT ALERT: Connection intercepted from {attacker_ip}")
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
                # Save permanently to MongoDB
                if logs_collection is not None:
                    logs_collection.insert_one(honeypot_alert.copy())
                # Push directly to the frontend priority queue, bypassing the 10-second timer
                pending_fim_alerts.append(honeypot_alert)
                try:
                    client.send(b"220 Microsoft FTP Service\r\n")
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
# Data validation model for firewall rule insertion
class RulePayload(BaseModel):
    target_ip: str
    action: str
    threat_level: str
# Endpoint to dynamically add or update custom IP threat rules
@app.post("/add-rule")
def add_rule(rule: RulePayload):
    rule_data = rule.dict()
    # OS-LEVEL FIREWALL ENFORCEMENT (Only if action dictates it)
    if platform.system() == "Windows" and rule_data.get("action") == "Block at Firewall":
        rule_name = f"ShieldOps_Block_{rule_data['target_ip']}"
        try:
            # Execute native Windows netsh command to physically block the IP at the network layer
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", "dir=in", "action=block", f"remoteip={rule_data['target_ip']}"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            print(f"[*] FIREWALL ACTIVE: Successfully blocked {rule_data['target_ip']} at OS level.")
        except Exception:
            # This triggers if the terminal isn't running as Administrator
            print(f"WARNING: Firewall block failed. Backend must be run as Administrator.")
    # Check RAM to see if a rule for this IP is already actively enforced
    existing_rule = next((r for r in custom_rules if r["target_ip"] == rule_data["target_ip"]), None)
    if existing_rule:
        # Overwrite the threat level and action in RAM
        existing_rule["threat_level"] = rule_data["threat_level"]
        existing_rule["action"] = rule_data.get("action", "Label Only")
        # Push the update to MongoDB to ensure it survives a reboot
        if logs_collection is not None:
            rules_collection.update_one({"target_ip": rule_data["target_ip"]}, {"$set": {"threat_level": rule_data["threat_level"], "action": rule_data.get("action", "Label Only")}})
        return {"status": "Updated"}
    else:
        # Append the entirely new rule to RAM and DB
        custom_rules.append(rule_data)
        if logs_collection is not None:
            rules_collection.insert_one(rule_data.copy())
        return {"status": "Success"}
# Endpoint to strip an active rule from the system
@app.delete("/remove-rule/{ip}")
def remove_rule(ip: str):
    global custom_rules
    # Find the rule to check if it was physically blocked
    target_rule = next((r for r in custom_rules if r["target_ip"] == ip), None)
    # OS-LEVEL FIREWALL LIFTING
    if platform.system() == "Windows" and target_rule and target_rule.get("action") == "Block at Firewall":
        rule_name = f"ShieldOps_Block_{ip}"
        try:
            # Delete the specific ShieldOps rule from Windows Defender
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            print(f"[*] FIREWALL LIFTED: Successfully unblocked {ip} at OS level.")
        except Exception:
            pass
    # Filter the RAM array to exclude the target IP
    custom_rules = [r for r in custom_rules if r["target_ip"] != ip]
    # Delete the document from MongoDB
    if logs_collection is not None:
        rules_collection.delete_one({"target_ip": ip})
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
    # The timestamp of the most recent event in this bucket
    latest_timestamp = incident_logs[0]["timestamp"]
    # Deduplicate the event descriptions. If an attacker triggers the exact same EDR rule 
    # 5 times in a row, we don't want to print the exact same string 5 times in the UI.
    unique_events = list(set(log.get("auth_event", "Unknown Event") for log in incident_logs))
    events_str = " | ".join(unique_events)
    # Determine the highest baseline threat level present in this specific 5-minute time window
    threat_levels = [log.get("threat_level", "High") for log in incident_logs]
    if "Critical" in threat_levels or "Critical (Black)" in threat_levels:
        final_threat = "Critical"
    elif "Severe" in threat_levels or "Severe (Red)" in threat_levels:
        final_threat = "Severe"
    else:
        final_threat = "High"
    # DYNAMIC ESCALATION: If multiple High-level threats occur in the exact same 5-minute window, 
    # the engine mathematically assumes a coordinated attack and automatically escalates the combined incident.
    if final_threat == "High" and event_count > 1:
        final_threat = "Severe"
    # Format the final output string exactly as a commercial SIEM (like Splunk/QRadar) presents a Notable Event
    if event_count > 1:
        final_event = f"[INCIDENT: {event_count}x CORRELATED ALERTS] {events_str}"
    else:
        final_event = events_str
    # Attach deep forensics payload. If ANY single log in this merged incident bucket 
    # contains an EDR execution tree, we attach it so the UI can render the Deep Forensics Modal.
    forensics = next((log.get("forensics") for log in incident_logs if log.get("forensics")), None)
    payload = {
        "timestamp": latest_timestamp,
        "ip": ip,
        "auth_event": final_event,
        "threat_level": final_threat
    }
    if forensics:
        payload["forensics"] = forensics
    return payload
# Endpoint returning correlated, time-windowed incidents for the dedicated High Threats view
@app.get("/high-threats")
def get_high_threats():
    if logs_collection is not None:
        try:
            # 1. Fetch the raw high-priority alerts from MongoDB, sorted by newest first
            # We pull a deep buffer (200 logs) for the correlation engine to analyze
            raw_logs = list(logs_collection.find(
                {"threat_level": {"$in": ["Critical", "Critical (Black)", "Severe", "Severe (Red)", "High", "High (Orange)", "Integrity Violation"]}},
                {"_id": 0}
            ).sort("timestamp", -1).limit(200)) 
            correlated_incidents = []
            # 2. ENTITY MATCHING: Group the raw logs mathematically by their Source IP / Host
            logs_by_ip = {}
            for log in raw_logs:
                ip = log.get("ip", "Unknown")
                if ip not in logs_by_ip:
                    logs_by_ip[ip] = []
                logs_by_ip[ip].append(log)
            # 3. SLIDING TIME-WINDOW ALGORITHM (5 Minutes)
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
# evaluate telemetry internally
def evaluate_telemetry_tick():
    # import global tracking variables required for flow control and analytics
    global last_log_time, recent_ips, auth_attempts, pending_fim_alerts, connection_history
    current_time = time.time()
    # 1 PRIORITY QUEUE CHECK: Instantly return critical alerts, bypassing the 10-second rule
    if len(pending_fim_alerts) > 0:
        alert = pending_fim_alerts.pop(0)
        is_honeypot = "Honeypot" in alert["auth_event"]
        is_edr = "EDR" in alert["auth_event"]
        if is_honeypot:
            dynamic_text = "CRITICAL [MITRE T1046]: Attacker trapped by decoy honeypot."
            dynamic_color = "#dc2626"
        elif is_edr:
            dynamic_text = "CRITICAL [MITRE T1047]: Sysmon EDR caught suspicious command line execution on host endpoint."
            dynamic_color = "#111827"
        else:
            dynamic_text = "CRITICAL: Host-based Intrusion Detected. Privilege Escalation or FIM Alert active."
            dynamic_color = "#dc2626"   
        return {
            "status": "New",
            "log": alert,
            "insight": {
                "text": dynamic_text,
                "color": dynamic_color
            },
            "risk_score": calculate_composite_risk()
        }
   # 2 Flow Control Enforce dynamic polling intervals governed by config.json
    if current_time - last_log_time < system_config["polling_interval_seconds"]:
        # CRITICAL FIX: Always return the risk_score even when waiting, so the UI updates the math every second
        return {
            "status": "Wait", 
            "message": "10-second interval not reached.", 
            "risk_score": calculate_composite_risk()
        }
    # Update the tracking clock to reset the 10-second interval
    last_log_time = current_time
    # Standard log defaults
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    insight_text = "Infrastructure secure. Logs normalizing across network, authentication, and endpoint vectors."
    insight_color = "#059669"
    # Extract live TCP/UDP connections directly from the host NIC
    real_ip = "No Active External Traffic"
    try:
        connections = psutil.net_connections(kind='inet')
        # Filter strictly for established external connections (ignoring internal 127.0.0.1 traffic)
        external_conns = [c for c in connections if c.status == 'ESTABLISHED' and c.raddr and c.raddr.ip != '127.0.0.1']
        # ML & STATISTICAL ANOMALY ENGINE
        current_conn_count = len(external_conns)
        connection_history.append(current_conn_count)
        # Expanded the memory buffer from 30 to 60 to give the ML model a solid 10-minute training baseline
        if len(connection_history) > 60: 
            connection_history.pop(0)   
        baseline_avg = sum(connection_history) / len(connection_history) if len(connection_history) > 0 else 0
        heuristic_anomaly = False
        # Only run the advanced models if we have enough baseline data to establish a mathematical pattern (10+ data points)
        if len(connection_history) >= 10 and current_conn_count > system_config["heuristic_minimum_baseline"]:
            if ML_ENABLED:
                try:
                    # ISOLATION FOREST MODEL (Machine Learning)
                    # Reshape the 1D connection history into a 2D array matrix required by scikit-learn: [[1], [2], [1]...]
                    # We train the model on everything EXCEPT the current moment
                    X_train = [[x] for x in connection_history[:-1]] 
                    # Initialize the AI. 'contamination' defines what percentage of data we expect to be an anomaly
                    iso_forest = IsolationForest(contamination=0.05, random_state=42)
                    # Train the decision trees on our live rolling baseline
                    iso_forest.fit(X_train)
                    # Ask the trained model to evaluate the current exact moment. (Returns 1 for Normal, -1 for Anomaly)
                    prediction = iso_forest.predict([[current_conn_count]])
                    # If it flags an anomaly (-1), AND traffic is spiking (not dropping), trigger the alarm
                    if prediction[0] == -1 and current_conn_count > baseline_avg:
                        heuristic_anomaly = True
                except Exception as e:
                    print(f"WARNING: ML Engine evaluation failed: {e}")
            else:
                # Z-SCORE STATISTICAL MODEL (Failsafe fallback if scikit-learn is missing)
                # Calculate the statistical Variance (how far numbers are spread out from the average)
                variance = sum((x - baseline_avg) ** 2 for x in connection_history[:-1]) / len(connection_history[:-1])
                # Calculate Standard Deviation
                std_dev = math.sqrt(variance)
                #Calculate Z-Score: (Current Value - Mean) / Standard Deviation
                if std_dev > 0:
                    z_score = (current_conn_count - baseline_avg) / std_dev
                    # A Z-score > 3 mathematically proves the current traffic is in the 99.7th percentile of abnormality
                    if z_score > 3: 
                        heuristic_anomaly = True
                # Hard failsafe if standard deviation is 0 (the network traffic has been completely flat for 10 minutes)
                elif current_conn_count > baseline_avg + 10: 
                    heuristic_anomaly = True
        if external_conns:
            real_ip = external_conns[-1].raddr.ip
    except Exception:
        heuristic_anomaly = False
        pass
    # Filter auth attempts early to extract the IP if psutil missed the quick connection
    recent_failures = [a for a in auth_attempts if current_time - a["time"] < system_config["brute_force_time_window"]]
    if real_ip == "No Active External Traffic" and len(recent_failures) > 0:
        real_ip = recent_failures[-1]["ip"]
    # Attempt to resolve the extracted IP to an ISP or Organization Name
    org_name = ""
    if real_ip != "No Active External Traffic":
        # Check RAM cache first to avoid API rate limits
        if real_ip in ip_cache:
            org_name = ip_cache[real_ip]
        else:
            try:
                # Query external threat intel API (2-second timeout to prevent blocking the frontend response)
                response = requests.get(f"http://ip-api.com/json/{real_ip}?fields=org,isp", timeout=2)
                if response.status_code == 200:
                    data = response.json()
                    org_name = data.get("org") or data.get("isp") or "Unknown Network"
                    ip_cache[real_ip] = org_name
            except Exception:
                org_name = "Lookup Failed"    
    # Split the failures into OS-level and Application-level groups for specific dashboard mapping
    os_failures = [a for a in recent_failures if "OS_User" in a["user"] or "SSH_User" in a["user"]]
    # Isolate any hits generated strictly by our decoy honeypot thread
    honeypot_failures = [a for a in recent_failures if "Honeypot" in a["user"]]
    # Dynamically structure the auth event string based on the threat vector hierarchy
    if len(honeypot_failures) > 0:
        auth_event_str = f"Honeypot Trap Triggered ({len(honeypot_failures)} hits) [MITRE T1190]"
    elif len(os_failures) > 0:
        auth_event_str = f"OS Server Login Failed ({len(os_failures)} attempts) [MITRE T1078]"
    elif len(recent_failures) > 0:
        auth_event_str = f"PHP Login Failed ({len(recent_failures)} attempts) [MITRE T1110]"
    elif heuristic_anomaly:
        # We prefix it with 'EDR ALERT' so the React dashboard drops the persistent red banner automatically
        auth_event_str = f"EDR ALERT: ML Network Anomaly Spike ({current_conn_count} connections) [MITRE T1498]"
    else:
        auth_event_str = "No Event"
    # Append the IP to our rolling 20-item array to track connection frequency
    recent_ips.append(real_ip)
    if len(recent_ips) > 20: recent_ips.pop(0)
    ip_frequency = recent_ips.count(real_ip) 
    # Check if the extracted IP matches any user-defined firewall rules
    matched_rule = next((rule for rule in custom_rules if rule["target_ip"] == real_ip), None)
    rule_triggered = matched_rule is not None
    # Build standard endpoint string assuming no FIM alerts are currently firing
    endpoint_event = "FIM Active: SHA-256 Baselines Secure"
    log_ip = f"{real_ip} [{org_name}]" if real_ip != "No Active External Traffic" and org_name else real_ip
    # THREAT INTEL EVALUATION: Check if the live IP exists in our downloaded OSINT blocklist
    # We first ensure the real_ip is an actual IP address, not our "No Active External Traffic" placeholder string.
    is_known_malicious = (real_ip != "No Active External Traffic") and (real_ip in threat_intel_ips)
    # Core threat mapping logic cascade
    if rule_triggered:
        # Manual user-defined rule overrides all other logic
        assigned_threat = matched_rule.get("threat_level", "Severe")
    elif is_known_malicious:
        # Instantly escalate to Critical if the IP matches external threat intel feeds
        assigned_threat = "Critical"
        insight_text = f"CRITICAL [MITRE T1071]: Threat Intel Match. {real_ip} is a verified malicious node (Abuse.ch Blocklist)."
        insight_color = "#111827" # Black hex code for Critical UI rendering
    elif len(honeypot_failures) > 0:
        # Hitting a dead port is guaranteed malicious reconnaissance, escalating straight to Critical
        assigned_threat = "Severe"
        insight_text = "CRITICAL [MITRE T1046]: Active reconnaissance. Decoy honeypot service intercepted unauthorized network connection."
        insight_color = "#dc2626"
    elif len(os_failures) > 0:
        # A single hardware-level OS login failure is immediately classified as highest threat
        assigned_threat = "Critical"
        insight_text = "CRITICAL: Operating System level authentication failure. Unauthorized physical server access attempt!"
        insight_color = "#000000"
    elif heuristic_anomaly:
        # Escalate to Critical so it drops into the High Threats Database correctly
        assigned_threat = "Critical" 
        # Dynamically change the UI message based on which advanced model caught the threat
        if ML_ENABLED:
            insight_text = f"CRITICAL [MITRE T1498]: ML Isolation Forest detected anomalous network spike. Connections ({current_conn_count}) deviate entirely from learned behavioral matrix."
        else:
            insight_text = f"CRITICAL [MITRE T1498]: Statistical Z-Score anomaly. Connections ({current_conn_count}) exceed standard deviation bounds."
        insight_color = "#000000" # Set color to black for Critical
    elif len(recent_failures) >= system_config["brute_force_threshold"]:
        # Dynamic brute force detection based on external configuration rules
        assigned_threat = "Severe"
        insight_text = f"CRITICAL: {system_config['brute_force_threshold']}+ authentication failures detected within {system_config['brute_force_time_window']} seconds. Brute force profile in progress."
        insight_color = "#dc2626"
    elif ip_frequency >= 4 and real_ip != "No Active External Traffic":
        # 4 connections from the same IP flags as elevated traffic
        assigned_threat = "Elevated"
        insight_text = f"WARNING: High network frequency from {real_ip}. Correlating behavior states."
        insight_color = "#d97706"
    else:
        # No vectors triggered; system is clean
        assigned_threat = "Low"
    # Assemble the final telemetry payload
    log_entry = {
        "timestamp": timestamp,
        "device": "Host_Endpoint",
        "ip": log_ip,
        "auth_event": auth_event_str,
        "endpoint_event": endpoint_event,
        "threat_level": assigned_threat,
        "custom_rule_flag": rule_triggered
    }
    # Push the generated log to MongoDB permanently
    if logs_collection is not None:
        logs_collection.insert_one(log_entry.copy())       
    # Automatic Incident Response SOAR
    # Trigger Discord webhook strictly on high-level alerts
    if "Severe" in assigned_threat or "High" in assigned_threat or "Integrity" in assigned_threat:
        # Pull the unified webhook URL from the global configuration
        discord_url = DISCORD_WEBHOOK_URL
        # Build the Discord embed structure
        discord_payload = {
            "content": " **SHIELDOPS SIEM: CRITICAL INFRASTRUCTURE ALERT**",
            "embeds": [{
                "title": f"CIS Threat Level Classification: {assigned_threat}",
                "description": insight_text,
                "color": 9647082 if "Integrity" in assigned_threat else (16711680 if "Severe" in assigned_threat else 16740352),
                "fields": [
                    {"name": "Incident Target Path / IP", "value": log_entry["ip"], "inline": True},
                    {"name": "Security Log Signature", "value": log_entry["auth_event"], "inline": True},
                    {"name": "Timestamp", "value": log_entry["timestamp"], "inline": False}
                ],
                "footer": {"text": "DevSecOps Platform Automated Incident Response Systems"}
            }]
        }
        try:
            # Fire the webhook off in a daemon thread so the API response to the dashboard isn't delayed by network latency
            threading.Thread(target=requests.post, args=(discord_url,), kwargs={"json": discord_payload}, daemon=True).start()
        except Exception:
            pass  
    # return finalized payload
    return {
        "status": "New",
        "log": log_entry,
        "insight": {"text": insight_text, "color": insight_color},
        "risk_score": calculate_composite_risk()
    }
# websocket endpoint for real time data stream
@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    await websocket.accept()
    try:
        while True:
            data = evaluate_telemetry_tick()
            await websocket.send_json(data)
            await asyncio.sleep(1)
    except Exception:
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
# Boilerplate execution block telling Python to boot Uvicorn when this file runs directly
if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)