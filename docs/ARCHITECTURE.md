# Platform Architecture
The DevSecOps Platform is a real-time SIEM/SOAR hybrid.

## Core Engines (main.py)
1. **Telemetry Evaluator:** Runs on a 10-second loop. Calculates composite risk scores based on a time-decay model.
2. **FIM (File Integrity Monitor):** Daemon thread checking SHA-256 hash baselines against a MongoDB watchlist.
3. **EDR (Sysmon Hook):** Daemon thread parsing XML outputs from `wevtutil` to track Process IDs, parent commands, DLL loads, and network injections.
4. **Honeypot:** Decoy FTP service on port 2121 to trap lateral movement.
5. **Correlation Engine:** Groups raw alerts mathematically by Source IP within a 5-minute sliding window to generate Notable Incidents.

## Frontend State Flow (LogDashboard.jsx)
- Driven by a primary `WebSocket` connection (`/ws/telemetry`) with an automated 3-second reconnect loop.
- UI state is managed via `currentView` (dashboard, cefViewer, trends, compliance, diagnostics).
- High Threat/FIM/EDR alerts bypass standard polling and trigger the `activeFimAlert` persistent banner instantly.