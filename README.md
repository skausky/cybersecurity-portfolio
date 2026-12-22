# Sean Spakausky: Security and IT Support Portfolio

Entry-level **SOC analyst, security analyst or IT help desk** candidate · B.S. Cybersecurity, Illinois State University (May 2026) · CompTIA Security+ in progress · Chicago area, open to on-site, hybrid or remote

[LinkedIn](https://www.linkedin.com/in/sean-spakausky-77b7ba2b8) · [GitHub](https://github.com/skausky)

I learn by building things, testing them against real data, and then working out how a defender would catch them. Every project here is written up: what I built, what went wrong, and what a SOC would see.

## Highlights

- **Built an endpoint monitoring pipeline** ([Insider Threat Detector](./projects/07-insider-threat-detector/)): a Windows agent in C feeds a Flask API that risk-scores events, sends alerts and runs a live dashboard. I also documented the Sysmon events (1 and 3) that would expose the agent itself.
- **Cut false alarms by more than half** ([ackwave](./projects/15-ackwave/)): from 17.3 to 7.1 per hour with no missed detections, by replaying an overnight recording against radar ground truth. Backed by 300+ unit checks.
- **Tracked down silent failures** ([RoadWatch](./projects/16-roadwatch/)): found alerts being dropped during field testing and fixed them with priority queuing and drop counters, then added watchdogs, crash reporting and link-loss alarms so the system reports its own faults.
- **Ran an autonomous AI pentest agent and wrote up the defender's view** ([AI pentest lab](./projects/19-ai-pentest-lab/)): built FailSafe ARTEX from source after checking it for the backdoor found in its prebuilt images, then pointed it at OWASP Juice Shop. It found and confirmed a DOM-based XSS (High, CWE-79) in a headless browser. The payload sits in the URL fragment, so server logs and WAFs never see it; I traced it to the line of Angular code that causes it and wrote a Sigma rule on CSP violation reports, which do see it.
- **Built a wireless IDS sensor for deauth attacks** ([deauthdetect](./projects/18-deauth-detector/)): catches deauth floods and forged frames (802.11w violations, sequence-number and signal-strength mismatches), with zero alerts on benign traffic. Outputs ECS JSON for Elastic and Splunk, with Sigma rules and hunting queries. It's the detection side of my CamJam attack tool.
- **Know how defenses get blinded, and what still sees it** ([AMSI bypass](./projects/06-amsi-defender-bypass/)): wrote the C# that patches AMSI in memory for a team capstone, then mapped the telemetry that survives it (Script Block Logging 4104, Sysmon image loads, kernel ETW) and wrote a Sigma rule for it.
- **Wrote detection and response material**: Sigma rules, Splunk and KQL hunting queries, and incident response playbooks for ransomware, phishing and compromised accounts.
- **Troubleshoot it, fix the cause, write it up** ([IT support tickets](./writeups/it-support/)): traced a Wi-Fi adapter's missing 5 GHz band to the wrong kernel driver, fixed a build failure on a new kernel, and scripted a fix that survives reboots and updates. Each ticket ends with how I'd explain it to the user.

## IT support

What I bring to a help desk role:

- **Customer service in people's homes since 2019** (HVAC assistant): explaining problems to non-technical customers and following electrical and refrigerant safety procedures.
- **Troubleshooting written up as tickets** ([IT support write-ups](./writeups/it-support/)): symptom, step-by-step isolation, root cause, fix, verification, prevention, and a plain-language note for the user.
- **Windows and Linux:** drivers, packages and services on Linux; Windows endpoints, Sysmon and PowerShell from my security projects. Active Directory tasks (password resets, account unlocks, groups, Group Policy, user onboarding and offboarding) are the first part of the lab build below, starting January 2027.
- **Documentation:** every project here has setup steps, troubleshooting notes and a README a new person can follow.

## Next build: home SOC lab

Starting January 2027: a home SOC lab on the **Elastic Stack (ELK)** with Active Directory, Sysmon, Atomic Red Team attack tests and my own Sigma rules, then working each alert through to an incident report. [Build plan](./projects/17-elastic-soc-lab/)

## Detection and response notes

Rules, queries, playbooks and hardening scripts I wrote while studying for SOC work. They're reference material, not labs I ran in production:

- [Detection rules](./projects/02-siem-detection-rules/): Sigma rules for PowerShell download cradles, SSH brute force and new Windows services.
- [Threat hunting](./projects/04-threat-hunting-log-analysis/): Splunk and KQL queries for failed logons and LOLBin execution.
- [IR playbooks](./projects/03-incident-response-playbooks/): ransomware, phishing and compromised account.
- [Hardening](./projects/05-system-hardening/): SSH and Windows audit scripts.
- [SOC lab design](./projects/01-home-soc-lab/) · [network IDS](./projects/10-network-ids-lab/)

## Projects I built

| Project | What it is |
|---|---|
| [Insider Threat Detector](./projects/07-insider-threat-detector/) | A SIEM-style pipeline. A Windows agent in C (processes, USB, clipboard keywords, window titles, uploads) reports to a Flask API that risk-scores events, sends webhook or email alerts and feeds a live dashboard. Started as a team class project; I wrote the agent, the server and the dashboard. [Code](https://github.com/skausky/InsiderThreatDetector) |
| [deauthdetect](./projects/18-deauth-detector/) | A passive wireless IDS sensor in Python. It detects Wi-Fi deauthentication attacks, flags frames the real access point could not have sent, and writes ECS alerts with Sigma rules, SPL/KQL queries and a Filebeat config for a SIEM. 32 tests, zero false positives on the benign lab capture. [Code](https://github.com/skausky/deauth-detector) |
| [ackwave](./projects/15-ackwave/) | An ESP32-S3 that detects people moving by measuring the Wi-Fi signal from a router it never connects to. C firmware, detection on the board, tested overnight against a mmWave radar. [Code](https://github.com/skausky/ackwave) |
| [Home monitoring lab](./projects/12-home-lab/) | Home Assistant on a Raspberry Pi with mmWave radar sensors on ESP32 boards, Frigate for cameras, MQTT and AdGuard DNS. The radar data is what I used to check ackwave. |
| [RTSP Camera Scanner](./projects/14-rtsp-camera-scanner/) | A Python pipeline that automates camera security audits on a network I own: discovery, default-login and CVE checks (CVE-2017-7921, Dahua auth bypass), then JSONL/CSV reports and a live dashboard. [Code](https://github.com/skausky/rtsp-camera-scanner) |
| [RoadWatch](./projects/16-roadwatch/) | Passive RF fingerprinting: three ESP32 boards that identify networked roadside and vehicle devices from the Wi-Fi and Bluetooth data they broadcast. Receive-only and drive-tested, with host-tested alert rules, self-monitoring (watchdog, crash and link-loss reporting) and a write-up of what these devices leak and how vendors could fix it. [Code](https://github.com/skausky/roadwatch) |
| [CamJam](./projects/13-camjam/) | A Wi-Fi monitoring and deauthentication lab tool, run only on my own network, built so I'd know exactly what a deauth attack looks like before writing detections for it. The detections are in [deauthdetect](./projects/18-deauth-detector/). [Code](https://github.com/skausky/camjam) |

## Writeups

- [TryHackMe: Blue](./writeups/tryhackme/blue/): EternalBlue from the defender's side.
- [CVE research](./writeups/cve-research/): root cause, exploitation, detection and patch for specific CVEs.
- [IT support tickets](./writeups/it-support/): real problems on my own machines, troubleshot and documented as help desk tickets.

## Skills

- **Defensive security:** SIEM concepts, incident response, log analysis, threat hunting (SPL, KQL), Sigma rules, MITRE ATT&CK
- **Systems and support:** Windows, Linux administration (drivers, DKMS, apt/dpkg), server management, troubleshooting, ticket-style documentation
- **Networking:** LAN/WAN, TCP/IP, Wireshark, Cisco Packet Tracer
- **Scripting:** Python, Bash, PowerShell, C, C#; REST APIs and webhooks
- **Forensics (coursework):** FTK Imager, Autopsy, Volatility
- **Wireless and embedded:** 802.11 frame analysis, ESP32 / ESP-IDF / FreeRTOS, aircrack-ng

## Attack-and-detect labs

> Lab only: all offensive and wireless work here was done on my own networks, devices and lab VMs. Each one ends with what a defender sees and how to detect it.

| Project | What it is |
|---|---|
| [AMSI and Defender bypass](./projects/06-amsi-defender-bypass/) | Team capstone. I wrote the C# that patches AMSI in memory; we then documented the telemetry that still catches it (Script Block Logging, Sysmon, kernel ETW) with ATT&CK mappings and a Sigma rule. |
| [Wireless attack lab](./projects/08-wireless-attack-lab/) | A CTF lab: passive recon, finding the client, deauthenticating it to capture the WPA handshake, and the alerts a wireless IDS raises. |
| [Cross-platform loader](./projects/09-cross-platform-loader/) | Building a C# payload on Linux and staging it to a Windows lab VM, and where each step shows up in logs. |
| [Privilege escalation research](./projects/11-privesc-research/) | Linux and Windows privilege escalation practised on TryHackMe and my own VMs, mapped to ATT&CK with how to detect each one. |
| [AI pentest lab](./projects/19-ai-pentest-lab/) | Ran FailSafe ARTEX, an autonomous AI pentesting platform, against OWASP Juice Shop on an isolated Docker network, after building it from source and checking it for a known backdoor. It found a DOM-based XSS that server logs can't see; the write-up covers the root cause in Angular, what a defender can and can't see, a Sigma rule on CSP reports, and what the run cost. |

## Education and certifications

B.S. Cybersecurity, Illinois State University, May 2026 ([coursework](./docs/education.md)). CompTIA Security+ in progress ([certifications](./docs/certifications.md)). Practice on TryHackMe and OverTheWire Bandit.
