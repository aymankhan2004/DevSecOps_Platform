# Forensic Endpoint Security Check
When updating the `/api/diagnostics` endpoint, strictly enforce the following:
1. **Never** pass arbitrary user input into `subprocess.run` via `shell=True`.
2. Always map requested commands through the hardcoded `allowed_cmds` Python dictionary.
3. If accepting a target IP or PID, ensure it is passed as a distinct argument in the subprocess array (e.g., `["taskkill", "/F", "/PID", payload.target]`) to prevent command injection chaining (like `target="10424 & format C:"`).