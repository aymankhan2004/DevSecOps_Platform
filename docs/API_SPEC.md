# Core API Routes
- `WS /ws/telemetry`: Streams evaluated SIEM telemetry every 1 second.
- `GET /history`: Returns top 20 recent standard logs.
- `GET /high-threats`: Returns correlated Notable Incidents (5-minute sliding window algorithm).
- `POST /add-rule`: Injects/updates OS-level `netsh` firewall blocks.
- `DELETE /remove-rule/{ip}`: Lifts OS firewall restrictions.
- `POST /api/diagnostics`: Executes strict whitelisted forensic commands (`netstat`, `taskkill`, `nslookup`).
- `POST /api/steganography`: Encodes/Decodes hidden payloads via LSB, EOF, or Metadata injection.