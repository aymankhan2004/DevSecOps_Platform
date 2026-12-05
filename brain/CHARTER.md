# Operational Charter
1. **Security First:** Never expose arbitrary command execution. Any new OS-level integration (like the Diagnostics API) must use strict whitelists.
2. **Graceful Degradation:** The platform must survive if local dependencies drop. If MongoDB is offline, fallback to volatile memory mode. If Scikit-Learn is missing, fallback to statistical Z-score models.
3. **OS-Specific Execution:** Always verify `platform.system() == "Windows"` before attempting to execute Windows-native kernel hooks (Sysmon, Event Viewer, `netsh`).