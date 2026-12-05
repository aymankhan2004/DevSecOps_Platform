# Local Network Deployment (Presentation Mode)
To allow external devices (like a professor's phone or peer's laptop) to view the React dashboard on the local network:
1. Start the React frontend utilizing the host flag: `npm run dev -- --host`
2. Ensure Uvicorn is bound to all interfaces in `main.py` if testing REST API calls externally: `uvicorn.run("main:app", host="0.0.0.0", port=8000)`
3. Ensure Windows Firewall permits inbound connections on TCP ports 5173 and 8000.