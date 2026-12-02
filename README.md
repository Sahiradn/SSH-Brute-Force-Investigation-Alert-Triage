# SSH Brute-Force Investigation & Alert Triage

## Objective
Investigate repeated failed SSH authentication attempts targeting the `BEKI-Linux` endpoint (`192.168.183.129`) using Wazuh SIEM Threat Hunting and DQL queries to perform L1 alert triage (`Rule 2502`), inspect event details, and verify MITRE ATT&CK mapping (`T1110`).

### Skills Learned
- Security log analysis and targeted event filtering using DQL in Wazuh Threat Hunting.
- Endpoint-to-SIEM telemetry correlation (`sshd` authentication logs to Wazuh alerts).
- L1 Alert Triage for repeated password failures (`Rule 2502`, Severity Level 10) mapped to MITRE ATT&CK `T1110` (Brute Force) and event field inspection (`data.srcip`, `data.dstuser`, `full_log`).

### Tools Used
- Wazuh SIEM & Threat Hunting
- DQL (Dashboards Query Language)
- OpenSSH (`sshd`) on Ubuntu 24.04 (`BEKI-Linux`)
- Windows PowerShell (Attack Simulation)

## Steps

*Ref 1: Simulated Failed SSH Login Attempts (Client Side)*
<img width="701" height="183" alt="image" src="https://github.com/user-attachments/assets/df044c44-5970-44c2-9c71-ef61e0a3a647" />

Demonstrates consecutive failed SSH password authentication attempts initiated from the client host (`192.168.183.130`) against `BEKI-Linux` (`192.168.183.129`).


*Ref 2: Local `sshd` Authentication Failure Logs (`BEKI-Linux` Endpoint)*
<img width="1231" height="457" alt="image" src="https://github.com/user-attachments/assets/4714afae-57c2-4595-85bc-5ba78e02fa71" />
Verifies that the target endpoint's `sshd` service recorded the failed authentication events locally before forwarding telemetry to the Wazuh Manager.


*Ref 3: Targeted Threat Hunting Query (`Rule 2502`)*
<img width="1862" height="636" alt="image" src="https://github.com/user-attachments/assets/f10b09b2-1c54-4589-8b4c-08179d93fb97" />
Isolates the high-severity authentication alert (`Rule 2502` — *syslog: User missed the password more than one time*, Level 10) on `BEKI-Linux` using a targeted DQL query.


*Ref 4: Alert Document Inspection & MITRE ATT&CK Triage*
<img width="911" height="815" alt="image" src="https://github.com/user-attachments/assets/45df1061-eb7a-4674-a0db-17f4fa4662d0" />
<img width="920" height="511" alt="image" src="https://github.com/user-attachments/assets/ccd185b6-7c18-45ac-bed5-d98d633d3f58" />

Displays granular event fields reviewed during L1 triage, confirming source IP (`192.168.183.130`), targeted user (`beki`), raw `full_log` payload, and automated classification under MITRE ATT&CK `T1110` (`Credential Access` — `Brute Force`).
