# Project Tech Stack
**Frontend:**
- React (Standard functional components, Hooks)
- Recharts (Data visualization)
- Native WebSockets

**Backend:**
- Python 3.x
- FastAPI & Uvicorn
- MongoDB (PyMongo)
- Scikit-Learn (Isolation Forest ML)
- OS integration: `subprocess`, `psutil`, `socket`, `win32evtlog`

**Target Environment:**
- Primary Host: Windows OS (relies on `netsh`, `wevtutil`, and Windows Event Viewer).
- Port Allocations: Backend (8000), Frontend (5173), Honeypot (2121), MongoDB (27017).