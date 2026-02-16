# Incident Tabletop Exercise (2026 Q1)

## Exercise Summary

- Date: 2026-03-05
- Scenario: resolver outage + auth degradation + abuse spike during key rotation window
- Participants: SRE on-call, Security on-call, Service owners (resolver/oidc/gateway), Product incident lead

## Objectives

1. Validate alert routing and acknowledgement SLAs.
2. Validate incident command and escalation flow.
3. Validate playbooks for resolver outage, auth degradation, and abuse spikes.

## Drill Results

- critical alerts reached on-call channels.
- page acknowledgement time met target (<5 minutes).
- incident timeline and evidence capture completed.
- identified cross-team communication delay during handoff.

## Remediation Items

| ID | Item | Owner | Due |
| --- | --- | --- | --- |
| TT-2026Q1-01 | Automate resolver failover checklist into incident bot template | SRE | 2026-03-20 |
| TT-2026Q1-02 | Add auth degradation dashboard quick-link to page payload | OIDC owner | 2026-03-18 |
| TT-2026Q1-03 | Improve abuse spike containment decision tree | Security | 2026-03-25 |

## Evidence

- alert screenshots and acknowledgement timestamps
- incident timeline export
- decision log and action owner assignments
