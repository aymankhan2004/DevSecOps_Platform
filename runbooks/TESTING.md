# Live Demo Testing Procedures
- **Honeypot Testing:** Connect a secondary device to the same Wi-Fi. Ping the host machine's IPv4 address on port `2121` via browser (`http://192.168.x.x:2121`).
- **Firewall Blocking:** Use `neverssl.com` as the target. Add block rule in UI -> verify site drops -> delete rule -> verify site restores.
- **Privilege Escalation / Brute Force:** Press `Win + L` to lock the host machine. Enter a failed password. Log back in to verify the Discord alert and UI banner populated instantly.