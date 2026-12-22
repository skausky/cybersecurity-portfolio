# Home SOC lab with the Elastic Stack (planned)

> **Status: planned, build starting January 2027.** This page is the build plan. Each phase gets checked off, with screenshots and a short write-up, as I finish it. I'm doing Phase 3 (Active Directory) before Phase 2, so the domain is ready when the Elastic agents go on.

The [SOC lab design notes](../01-home-soc-lab/) describe how I'd build a lab. This project is me actually building one, end to end:

> **Simulate an attack → collect the telemetry → detect it → triage it → respond → harden → re-test.**

## Why Elastic

- **ELK (Elasticsearch, Logstash, Kibana) is the open-source SIEM most job postings recognise**, alongside Splunk and Microsoft Sentinel. Searching, building dashboards and writing detection rules in Kibana carries over to the others.
- **The free tier covers what a SOC uses:** Fleet and Elastic Agent for collection, Elastic Defend for endpoint telemetry, and the Elastic Security app with prebuilt detection rules, alerts and cases.
- **It runs at home** in Docker on one machine.

## Lab layout

```
Isolated lab network (host-only / internal, no route to my home LAN)

  Ubuntu Server (Docker)          Windows Server 2022          Windows 11
  Elasticsearch + Kibana          Active Directory + DNS       domain-joined workstation
  Fleet Server                    Elastic Agent                Sysmon + Elastic Agent
          ^                              |                            |
          +---------- logs and alerts ---+----------------------------+
          |
  Ubuntu workstation (Elastic Agent + auditd)        Kali Linux (attacker)
```

**Hardware:** one PC or mini-PC with 32 GB RAM is comfortable (16 GB is tight; Elasticsearch alone wants 4 to 8 GB). Hypervisor: Proxmox, or VirtualBox to start.

## Build plan

Each phase ends with something I can show: a screenshot, a config file in this folder, or a write-up.

### Phase 1: Network and hypervisor
- [ ] Install the hypervisor and create an isolated lab network
- [ ] Build a Kali VM and confirm it can't reach my home network
- [ ] Take clean snapshots of every VM
- **Deliverable:** network diagram and a one-paragraph write-up of how the lab is isolated

### Phase 2: Elastic Stack
- [ ] Run Elasticsearch and Kibana in Docker Compose on Ubuntu Server, with security (TLS and passwords) left on
- [ ] Set up Fleet Server and an agent policy
- **Deliverable:** `docker-compose.yml` (no secrets) and a screenshot of Kibana with Fleet healthy

### Phase 3: Active Directory (also help desk practice)
- [ ] Promote Windows Server to a domain controller; join Windows 11 to the domain
- [ ] Create OUs, users and groups; apply a Group Policy (password policy, PowerShell logging)
- [ ] Practise common tickets: password reset, account unlock, adding a user to a group, mapping a drive
- [ ] PowerShell script to onboard users from a CSV (account, groups, home drive) and offboard them (disable, remove groups, move to a Disabled OU)
- **Deliverable:** write-up of the AD setup and the tickets I practised

### Phase 4: Telemetry
- [ ] Install Sysmon on Windows 11 (SwiftOnSecurity config) and collect its log with Elastic Agent
- [ ] Add Elastic Defend to the Windows endpoints, and the System and auditd integrations on Ubuntu
- [ ] Turn on PowerShell Script Block Logging and Windows audit policy through GPO
- **Deliverable:** screenshots of Sysmon events 1 and 3 and Windows logon events in Kibana Discover

### Phase 5: Attack simulation and detection
- [ ] Install Atomic Red Team on Windows 11
- [ ] Run tests for T1059.001 (PowerShell), T1053.005 (scheduled task), T1543.003 (new service) and T1110 (brute force from Kali)
- [ ] Turn on the matching prebuilt Elastic rules and check which tests they catch
- [ ] Convert my [Sigma rules](../02-siem-detection-rules/) with `sigma-cli` and load them as custom rules
- [ ] Record each test as caught, missed, or noisy, and tune the noisy ones
- **Deliverable:** an ATT&CK coverage table (technique · rule · caught? · false positives) and alert screenshots

### Phase 6: Triage and incident report
- [ ] Pick one alert and work it from start to finish using my [IR playbooks](../03-incident-response-playbooks/): scope, timeline, containment, root cause
- [ ] Build a Kibana dashboard: failed logons, new processes, alerts by severity
- **Deliverable:** a one-page incident report written the way I'd hand it to a team lead, plus the dashboard

### Phase 7: Harden and re-test
- [ ] Apply fixes from my [hardening scripts](../05-system-hardening/) and GPO
- [ ] Re-run the same Atomic tests and compare the results
- **Deliverable:** before/after table

### Later
- Rebuild the lab automatically with Vagrant and Ansible
- Add a Suricata or Zeek network sensor, or try the same detections in Wazuh or Splunk Free

## What I'll write up for each phase

1. What I set up, and why
2. What broke and how I fixed it
3. What a SOC analyst would see, with screenshots
