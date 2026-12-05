# Critical System Flows
**Automated Incident Response (SOAR) Flow:**
1. Daemon thread detects anomaly (e.g., Event 4625, Honeypot port 2121 hit).
2. Backend constructs Critical payload and pushes it to `pending_fim_alerts` queue.
3. Payload bypasses 10-second polling throttle and is instantly pushed via `/ws/telemetry`.
4. Backend concurrently triggers Discord Webhook via background `requests` thread.
5. React UI intercepts Critical threat level, drops persistent red banner, and populates High Threats table.