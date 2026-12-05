# Technical Constraints
- **Frontend State:** React components must avoid infinite render loops when dealing with the high-frequency 1-second WebSocket telemetry updates.
- **Firewall Logic:** `netsh` defaults to inbound blocks. Active SOAR defense mandates explicit `dir=out` parameters to successfully block outgoing requests to malicious C2 servers.
- **Dependencies:** Do not add heavy external database ORMs (like SQLAlchemy). Use raw PyMongo to maintain minimal overhead.