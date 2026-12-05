# Agent Implementation Checklist
Before finalizing any code modification, the AI must verify:
- [ ] Did I maintain the `` constraint and the Token-Efficient context rules?
- [ ] Are WebSockets unblocked? (Avoid long synchronous `time.sleep()` calls in the main thread).
- [ ] Is OS logic safely wrapped in `if platform.system() == "Windows":`?
- [ ] Did I preserve the `pending_fim_alerts` priority queue logic for critical threat escalation?
- [ ] Are UI color codes aligned with the `UI_UX_SYSTEM.md` matrix?