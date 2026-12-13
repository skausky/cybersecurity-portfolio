# Ticket 02: Python tool floods the screen with errors on every run

| | |
|---|---|
| **Category** | Software / configuration (Linux) |
| **Environment** | Linux Mint 22, Wireshark 4.2.2, Python 3.12, Scapy 2.7 |
| **Impact** | Any script using Scapy printed hundreds of lines of tracebacks at startup, burying the real output. The scripts still worked, so the noise hid whether anything was actually wrong. |
| **Status** | Resolved: the bad file was moved aside and the errors went from 109 to 0 |

## Reported problem

While testing [deauthdetect](../../projects/18-deauth-detector/), every run started with a wall of warnings like:

```
WARNING: Couldn't parse one line from [/usr/share/wireshark/manuf] ['dataLayer.push(arguments);']
ValueError: not enough values to unpack (expected 2, got 1)
```

## Troubleshooting

| Step | Check | Result | Conclusion |
|---|---|---|---|
| 1 | Read the warning | Scapy fails to parse `/usr/share/wireshark/manuf` | The problem is in a data file, not in my code |
| 2 | `head` on the file | Starts with `<!DOCTYPE html>` | The file should be a plain-text table of network-card manufacturers (OUI list). It's a **web page**. |
| 3 | `<title>` in the file | `Wireshark • Go Deep` | It's a saved copy of Wireshark's **homepage** |
| 4 | `dpkg -S /usr/share/wireshark/manuf` | No package owns this file | The system's Wireshark package didn't install it. Wireshark 4.2 builds this table into the program itself, so something else put the file there. |
| 5 | Searched my own projects for that path | An older OUI-update script downloads `wireshark.org/download/automated/data/manuf` | **Most likely cause:** that URL now redirects to the homepage, and the script saved whatever came back without checking it |

## Root cause

A download script saved an HTML page where a data file should be. The script didn't check that the download was actually the right kind of file. Programs that read the file (Scapy, and the old script itself) then choke on HTML.

## Resolution

Move the bad file aside instead of deleting it, so it can be put back if anything turns out to need it:

```bash
sudo mv /usr/share/wireshark/manuf /usr/share/wireshark/manuf.broken-html
```

Nothing on the system needs this file: Wireshark 4.2 has the table built in, and Scapy simply skips manufacturer names if the file is missing.

## Verification

```bash
python3 -c "import scapy.all" 2>&1 | grep -c "Couldn't parse"    # was 109, now 0
wireshark --version                                                # still starts normally
```

## Prevention

- **Validate downloads before installing them.** The update script should reject anything that starts with `<` or `<!DOCTYPE`, or that has fewer lines than expected, and keep the old copy.
- **Don't write into package-managed folders** like `/usr/share/<app>/` from your own scripts. Use your own folder (e.g. `~/.local/share/`) so the package manager and your tools can't overwrite each other.

## How I'd explain it to a user

> "One of your tools downloaded a web page instead of the data file it wanted, and saved it where other programs look for that file. Nothing is broken or infected. It's just the wrong file in the wrong place. I've moved it out of the way and everything runs cleanly now."

## What this shows

Reading the error message all the way to the file it names, checking what the file actually contains, using the package manager to tell which files belong to the system and which don't, and fixing the cause (no download validation) rather than only hiding the warnings.
