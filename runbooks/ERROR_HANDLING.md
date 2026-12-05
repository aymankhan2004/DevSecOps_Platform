# Known Errors & Resolutions
- **`ERR_CONNECTION_RESET` or `DNS_PROBE_FINISHED_BAD_SECURE_CONFIG` in Chrome:** 
  - *Cause:* Chrome's Secure DNS or QUIC protocol caching dead socket states after a firewall block.
  - *Fix:* Turn off Secure DNS in Chrome settings, or flush sockets via `chrome://net-internals/#sockets`.
- **Backend crashes with `ModuleNotFoundError: sklearn`:**
  - *Cause:* Python environment missing Scikit-Learn.
  - *Fix:* The backend will automatically catch this and fallback to `ML_ENABLED = False`, utilizing statistical Z-Score math instead. No intervention required.