# deauthdetect: Detecting Wi-Fi Deauthentication Attacks

> A passive wireless IDS sensor in Python. It listens to 802.11 management traffic from a monitor-mode adapter, detects deauthentication attacks, tells forged frames apart from the real access point's, and writes ECS-formatted alerts that go straight into Elastic or Splunk.

> **Scope:** Receive-only. The sensor never transmits. Attack traffic for testing comes from synthetic lab captures and from my own [CamJam](../13-camjam/) tool on my own network.

**Code:** [github.com/skausky/deauth-detector](https://github.com/skausky/deauth-detector)

## Why I built it

[CamJam](../13-camjam/) is my deauth lab tool: I built it to see exactly what a deauth attack puts on the air. This project is the other side. A deauth attack is invisible to the wired network, so firewalls, EDR and router logs at most show "client disconnected". Catching it needs a sensor that listens to the radio, and rules that can tell an attack from an access point doing its normal job.

## What it detects

| Rule | Fires when | Severity |
|---|---|---|
| `DEAUTH_FLOOD` | 15+ deauth/disassoc frames for one access point within 10 s (normal is a few per hour) | medium; high if any frame is forged |
| `SPOOFED_DEAUTH` | A deauth claims to come from the access point, but the access point could not have sent it | medium; high for 802.11w violations |
| `BROADCAST_DEAUTH` | Repeated deauths to the broadcast address (`ff:ff:ff:ff:ff:ff`), which disconnects every client at once | medium |
| `RECONNECT_CYCLE` | One client is kicked and re-authenticates 3+ times in 60 s: a device held offline, or WPA handshake harvesting | medium |

**Spotting forged frames.** The sensor learns each access point's normal behaviour from its beacons, which the attacker is not sending, and checks every deauth against it:

- **802.11w (PMF) required but frame unprotected:** on a WPA3 / PMF-required network the real AP *cannot* send that frame. Near-certain forgery.
- **Sequence number gap:** attack tools use their own counter, far from the AP's.
- **Signal strength mismatch:** the attacker is not standing where the AP is.

Deauth frames never update the baseline, so a long flood cannot teach the sensor that forged frames are normal.

## Results

- **Zero false positives on benign traffic:** a capture of normal churn (clients joining, a laptop leaving, the AP dropping an idle camera that rejoins) raises no alerts.
- **All four rules fire on the attack capture,** which reproduces aireplay-ng's pattern (bursts of 64 frames each way, reason code 7) against a camera, plus a broadcast deauth against a WPA3 network. The forged frames were flagged by all three spoofing checks.
- **One alert per attack, not thousands:** a 30 s cooldown per rule and target, with the next alert reporting how many were suppressed.
- **32 unit and end-to-end tests,** including the cases that must *not* alert.

Live testing against CamJam on my own network is next.

## SOC integration

> **Planned, not yet connected:** the pieces below are written and ready, but I haven't sent these alerts into my [Elastic SOC lab](../17-elastic-soc-lab/) yet. I'll do that once the lab and live testing are further along.

- **ECS-shaped JSON output** (`event.kind`, `rule.name`, `log.level`, `threat.technique.id`, `observer.name`), so Filebeat ships it with no ingest pipeline. A Filebeat config is included.
- **Two Sigma rules:** one for high-severity sensor alerts, and a **correlation rule** that recomputes the flood in the SIEM from raw frame events, independent of the sensor's own thresholds.
- **Splunk SPL, Elastic KQL and ES|QL** queries for alerting and hunting (reason-code baselines, most-targeted clients).
- **An analyst triage checklist:** is it my network, real AP or forged, who was targeted, where is the attacker, and what to fix.

## What this shows for a SOC role

- **Detection engineering, not just tool use:** I wrote the rules, picked the thresholds from what normal traffic looks like, and tested that they stay quiet on benign activity as well as fire on attacks.
- **Alert quality:** severity rises only when separate pieces of evidence agree, repeat alerts are suppressed so one attack doesn't produce thousands, and alerts can be scoped to the organisation's own access points.
- **Triage thinking:** every alert says *why* it fired (which spoofing indicators matched), so an analyst can decide quickly, and the triage checklist covers the next steps.
- **Attack knowledge put to defensive use:** I built the attack first ([CamJam](../13-camjam/)), so the detections are based on what the attack actually puts on the air.
- **SIEM-ready output:** ECS fields, Sigma, SPL, KQL and ES|QL, the formats a SOC team already works in.

## Defender's view

| | |
|---|---|
| **What it exploits** | 802.11 management frames are unauthenticated unless 802.11w (PMF) is turned on. Anyone in radio range can disconnect a client by claiming to be its AP. |
| **ATT&CK** | T1498 Network Denial of Service. Also a first step for handshake capture (T1110.002 offline cracking) and evil-twin attacks. |
| **Detection** | A wireless sensor: frame-rate thresholds per AP, plus checks for frames the real AP could not have sent. This project. |
| **Mitigation** | Set PMF to *required* (mandatory in WPA3). Put cameras and IoT on their own SSID/VLAN, or wire them. |

## Skills & Technologies

- **802.11 internals:** management frame subtypes, reason codes, sequence-control field, RSN capabilities (MFPC/MFPR), BIP Management MIC element, radiotap
- **Detection engineering:** stateful sliding-window rules, per-device baselines, alert severity from corroborating evidence, cooldown and suppression, scoping to your own assets to cut noise
- **Python:** scapy capture and pcap replay, detection core with no scapy dependency so it can be unit tested, background webhook delivery
- **SIEM:** ECS, Sigma (including correlation rules), Splunk SPL, Elastic KQL / ES|QL, Filebeat
- **Testing:** synthetic lab captures, plus tests for both firing and non-firing cases
