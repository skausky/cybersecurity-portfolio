# Security projects

I finished my B.S. in Cybersecurity in May 2026 and I'm looking for an entry-level SOC or security analyst role.

I learn by building things and then working out how a defender would catch them. This page shows the projects I've documented so far, and I'm adding more as I write them up. Each one says what I built, what went wrong, and what a SOC would actually see.

**Start here:** [Insider Threat Detector](./projects/07-insider-threat-detector/) (endpoint monitoring and alerting), [ackwave](./projects/15-ackwave/) (tested against ground-truth data), and the [detection rules](./projects/02-siem-detection-rules/) and [IR playbooks](./projects/03-incident-response-playbooks/) in the defender notes below.

> All offensive and wireless work here was done only on my own networks, devices and lab VMs, for learning how to detect and defend against it.

## Projects I built

| Project | What it is |
|---|---|
| [ackwave](./projects/15-ackwave/) | An ESP32-S3 that detects people moving by measuring the Wi-Fi signal from a router it never connects to. C firmware, detection on the board, tested overnight against a mmWave radar. [Code](https://github.com/skausky/ackwave) |
| [Insider Threat Detector](./projects/07-insider-threat-detector/) | A Windows agent in C (processes, USB, clipboard, window titles, uploads) that reports to a Flask API that automatically risk-scores events, sends webhook or email alerts and feeds a live dashboard. Started as a team class project; I wrote the agent, the server and the dashboard. [Code](https://github.com/skausky/InsiderThreatDetector) |
| [Home monitoring lab](./projects/12-home-lab/) | Home Assistant on a Raspberry Pi with mmWave radar sensors on ESP32 boards, Frigate for cameras, MQTT and AdGuard DNS. The radar data is what I used to check ackwave. |
| [RTSP Camera Scanner](./projects/14-rtsp-camera-scanner/) | A Python pipeline that automates camera security audits on a network I own: discovery, default-login and CVE checks (CVE-2017-7921, Dahua auth bypass), then JSONL/CSV reports and a live dashboard. [Code](https://github.com/skausky/rtsp-camera-scanner) |
| [RoadWatch](./projects/16-roadwatch/) | Passive RF fingerprinting: three ESP32 boards that identify networked roadside and vehicle devices (ALPR cameras, fleet routers) from the Wi-Fi and Bluetooth data they broadcast. Receive-only and drive-tested, with a write-up of what these devices leak and how vendors could fix it. [Code](https://github.com/skausky/roadwatch) |
| [CamJam](./projects/13-camjam/) | A Wi-Fi monitoring and deauthentication lab tool, run only on my own network, built so I'd know exactly what a deauth attack looks like before writing detections for it. [Code](https://github.com/skausky/camjam) |

## Detection and response notes

Rules, queries, playbooks and hardening scripts I wrote while studying for SOC work. They're reference material, not labs I ran myself:

- [Detection rules](./projects/02-siem-detection-rules/): Sigma rules for PowerShell download cradles, SSH brute force and new Windows services.
- [Threat hunting](./projects/04-threat-hunting-log-analysis/): Splunk and KQL queries for failed logons and LOLBin execution.
- [IR playbooks](./projects/03-incident-response-playbooks/): ransomware, phishing and compromised account.
- [Hardening](./projects/05-system-hardening/): SSH and Windows audit scripts.
- [SOC lab design](./projects/01-home-soc-lab/) · [network IDS](./projects/10-network-ids-lab/)

## School and lab research (offensive research, with detections)

| Project | What it is |
|---|---|
| [AMSI and Defender bypass](./projects/06-amsi-defender-bypass/) | Team capstone. I wrote the C# that patches AMSI in memory; we then documented how Defender and logging can still catch it. |
| [Wireless attack lab](./projects/08-wireless-attack-lab/) | A CTF lab: passive recon, finding the client, deauthenticating it to capture the WPA handshake, and the alerts a wireless IDS raises. |
| [Cross-platform loader](./projects/09-cross-platform-loader/) | Building a C# payload on Linux and staging it to a Windows lab VM, and where each step shows up in logs. |
| [Privilege escalation research](./projects/11-privesc-research/) | Linux and Windows privilege escalation practised on TryHackMe and my own VMs, mapped to ATT&CK with how to detect each one. |

## Writeups

- [CVE research](./writeups/cve-research/): root cause, exploitation, detection and patch for specific CVEs.
- [TryHackMe: Blue](./writeups/tryhackme/blue/): EternalBlue from the defender's side.

## Skills

- **Languages:** C, Python, C#, PowerShell, Bash
- **Scripting and automation:** Python, Bash, PowerShell, REST APIs, webhooks; automated scanning, alerting, reporting and testing pipelines
- **Wireless and embedded:** 802.11 frame analysis and injection, Wi-Fi CSI, ESP32 / ESP-IDF / FreeRTOS, aircrack-ng
- **Defensive security:** SIEM concepts, incident response, log analysis, threat hunting (SPL, KQL), Sigma rules, MITRE ATT&CK, detection write-ups
- **Offensive research (lab only):** CVE analysis, AMSI and Defender internals, privilege escalation, wireless attacks
- **Forensics and network analysis (coursework):** FTK Imager, Autopsy, Volatility, Wireshark, Cisco Packet Tracer
- **Infrastructure:** Linux, Windows, Home Assistant, MQTT, Raspberry Pi, Flask, Git

## Education

B.S. Cybersecurity, Illinois State University, May 2026 ([coursework](./docs/education.md)). Studying for CompTIA Security+ ([certifications](./docs/certifications.md)). Practice on TryHackMe and OverTheWire Bandit.
