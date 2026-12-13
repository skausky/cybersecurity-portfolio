# Ticket 01: USB Wi-Fi adapter can't see any 5 GHz networks

| | |
|---|---|
| **Category** | Hardware / drivers (Linux) |
| **Environment** | Linux Mint 22, kernel 6.17, Alfa USB Wi-Fi adapter (Realtek RTL8812AU/8821AU chipset, USB ID `0bda:0811`) |
| **Impact** | The adapter only worked on 2.4 GHz. Half the networks in range, including my own 5 GHz network, were invisible to my wireless tools. |
| **Status** | Resolved, with a repeatable fix script |

## Reported problem

The adapter was plugged in and recognised, and scans found plenty of 2.4 GHz networks, but **no 5 GHz networks at all**, even with the scan explicitly set to the 5 GHz band (`airodump-ng --band a`).

## Troubleshooting

I worked from the hardware up, ruling out one layer at a time:

| Step | Check | Result | Conclusion |
|---|---|---|---|
| 1 | `lsusb` | `0bda:0811 Realtek` present | The hardware is detected. Not a cable or port problem. |
| 2 | `iw phy` | Lists 5 GHz frequencies (Band 2) | The chipset supports 5 GHz. Not a hardware limitation. |
| 3 | `iw reg get` | Regulatory domain checked and set to US | Not a country setting blocking the channels |
| 4 | `iw dev <adapter> info` while scanning | Stuck on a 2.4 GHz channel | The adapter wasn't actually tuning to 5 GHz |
| 5 | `ethtool -i <adapter>` | driver: `rtw88_8821au` | **The cause:** the kernel had picked its own built-in driver (`rtw88`), which has weak 5 GHz support in monitor mode on this chipset |

## Root cause

Linux had loaded the built-in **rtw88** driver for the adapter. It's fine for everyday connections, but on this chipset it doesn't reliably tune to 5 GHz channels in monitor mode. The better driver for this job, **88XXau** (maintained by the aircrack-ng project), wasn't installed.

## Resolution

1. **Install the right driver.** Built `88XXau` with DKMS, which rebuilds it automatically after kernel updates.
   - **Problem along the way:** the build failed on kernel 6.17 with `drv_types.h: No such file or directory`. The driver source was older than the kernel's build system. I applied the community patches for kernel 6.14+ (aircrack-ng pull request #1253), and the build then worked.
   - **Second problem:** `libelf-dev`, a build dependency in most guides, doesn't exist on Mint 22. I confirmed the driver builds without it and made the script skip it instead of failing.
2. **Stop the wrong driver from taking the device.** Blacklisted `rtw88_8812au` and `rtw88_8821au` in `/etc/modprobe.d/`, so the fix survives a reboot.
3. **Switch the adapter over without a reboot.** Unloaded `rtw88`, then unbound the USB device from the old driver and bound it to `88XXau`.
4. **Automated all of it** in one script, [`fix-alfa-5ghz.sh`](../../projects/13-camjam/scripts/fix-alfa-5ghz.sh), with a `--verify-only` mode to re-check after a replug or reboot.

## Verification

```
ethtool -i <adapter> | grep driver       → driver: 88XXau
iw dev <adapter> set channel 36 HT20
iw dev <adapter> info | grep channel     → channel 36 (5180 MHz)
airodump-ng --band a <adapter>           → 5 GHz networks listed
```

## Prevention and documentation

- Wrote a [driver guide](../../projects/13-camjam/scripts/alfa-5ghz-driver.md) with the automated fix, the manual steps, and how to confirm which driver is loaded.
- The script checks before it changes anything: it confirms the USB device is present, installs only missing packages, removes old driver builds first, and tells the user to replug or reboot if the switch doesn't take.

## How I'd explain it to a user

> "Your adapter is fine. The computer was using a generic driver that doesn't handle the 5 GHz band well for this kind of scanning. I've installed a better driver for its Realtek chip and told the system to always use it, so it'll keep working after restarts and updates. If it ever stops seeing 5 GHz networks, run this one check command and send me the output."

## What this shows

Isolating a problem layer by layer (hardware → capability → settings → driver), reading build errors instead of guessing, making a fix that survives reboots and updates, and writing it down so the next person can fix it in one command.
