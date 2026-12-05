# Development Boot Sequence
1. Ensure MongoDB local server is running on port 27017.
2. Ensure Windows Sysmon is installed and configured to log Event IDs 1, 3, and 7.
3. Open an Administrator Terminal.
4. Navigate to `/backend` and execute: `python -m uvicorn main:app --reload`
5. Open a second terminal.
6. Navigate to `/frontend` and execute: `npm run dev`
7. Access platform at `http://localhost:5173`.