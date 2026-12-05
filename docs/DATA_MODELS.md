# MongoDB Database Schemas
The backend utilizes three primary collections within the `ShieldOps_SIEM` database:

1. **`network_events` (Logs):**
   - `timestamp`: String (YYYY-MM-DD HH:MM:SS)
   - `device`: String (e.g., "Host_Endpoint")
   - `ip`: String (Source IP or Local loopback)
   - `auth_event`: String (MITRE mapped description)
   - `endpoint_event`: String
   - `threat_level`: String (Low, Guarded, Elevated, High, Severe, Critical)
   - `custom_rule_flag`: Boolean
   - `forensics`: Object (Optional - contains EDR process tree, network, DLLs)

2. **`shieldops_rules` (Firewall):**
   - `target_ip`: String
   - `action`: String ("Label Only" | "Block at Firewall")
   - `threat_level`: String

3. **`critical_files` (FIM):**
   - `path`: String (Normalized OS file path)