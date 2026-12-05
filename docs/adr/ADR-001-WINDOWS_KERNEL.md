# ADR 001: Windows-Native Kernel Hooks
**Date:** 21/09/2026
**Decision:** Rely on `subprocess` calls to `netsh` and `wevtutil`, and the `win32evtlog` library, rather than cross-platform abstraction layers.
**Rationale:** To provide authentic, enterprise-grade EDR and SOAR capabilities (like forceful outbound firewall blocks and process tree tracking via Sysmon), the backend requires direct access to the Windows kernel. Cross-platform abstractions strip the forensic depth required for this presentation.