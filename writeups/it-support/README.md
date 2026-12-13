# IT support tickets

Real problems I hit on my own machines and lab gear, written up the way a help desk ticket should be: what was reported, how I narrowed it down, the root cause, the fix, how I confirmed it, how to stop it happening again, and how I'd explain it to the person who reported it.

| # | Ticket | Category | Skills |
|---|---|---|---|
| 01 | [USB Wi-Fi adapter can't see any 5 GHz networks](./01-wifi-adapter-no-5ghz.md) | Hardware / drivers | Layer-by-layer isolation, Linux drivers (DKMS, modprobe), fixing a build failure, scripting the fix |
| 02 | [Python tool floods the screen with errors on every run](./02-corrupted-data-file.md) | Software / configuration | Reading error output, file inspection, package ownership (`dpkg -S`), fixing the cause, not just the symptom |

More to come from the Active Directory phase of my [Elastic SOC lab](../../projects/17-elastic-soc-lab/): password resets, account lockouts, group membership, mapped drives and user onboarding/offboarding.
