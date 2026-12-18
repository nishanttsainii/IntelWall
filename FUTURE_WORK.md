# IntelWall Future Work

This roadmap records planned work beyond the current Linux CLI implementation. Items are proposals, not implemented capabilities. Current behavior and limitations are documented in [README.md](./README.md).

## IntelBoard web application

- Replace the current read-only CLI rules dashboard with a web application.
- Add web-level identity integration, API role enforcement, and an auditable approval history.
- Provide endpoint inventory, policy status, rule diffs, and centrally managed rollout.
- Keep a CLI dashboard available for local troubleshooting and offline systems.

## IntelGuard analysis

- Add versioned baseline profiles, time windows, model evaluation, and confidence calibration.
- Support configurable local models and document resource requirements for Ollama deployments.
- Add replayable analysis reports and explainable rule provenance linking recommendations to EVE records.
- Expand event types and ensure all model inputs remain minimized and locally processed by default.
- Add persistent, attributable audit records for generated recommendations, approvals, and applied batches.

## Firewall lifecycle

- Add rollback and persistence across reboot for explicitly approved rules.
- Add policy-aware validation against each host's existing nftables ruleset and safe conflict detection.
- Add staged deployment, health checks, and recovery guidance before considering centralized enforcement.
- Add idempotency so repeated approvals do not create duplicate rules.

## Engineering and operations

- Add a packaging and installation flow with declared runtime dependencies.
- Add integration testing against disposable network namespaces and nftables test environments.
- Add configuration management and database backup/upgrade documentation.
- Evaluate support for additional Linux distributions and firewall backends after nftables behavior is stable.
- Design and implement Windows and macOS enforcement backends only after defining platform-specific safety and approval guarantees.
