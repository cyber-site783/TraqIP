# TraqIP — Defensive IP Geolocation Lookup Tool

TraqIP takes an IP address from a server's attack logs and shows only the
**public** information about it — country, region, city estimate, ISP, ASN,
timezone and reverse DNS. Every lookup is timestamped and saved to a report
that can be handed to cybercrime authorities (for example FIA NR3C in
Pakistan).

It is a defensive, blue-team tool for SOC analysts and system owners. It
never tracks a person, never finds an exact address or GPS position, and
never touches the target system — it only asks the free public ip-api.com
database what that database already knows about a public IP address.

> **Use it lawfully.** Check only IP addresses from your own server logs,
> or IPs you have permission to investigate. Tracking a person without
> consent may be illegal — in Pakistan, see the Prevention of Electronic
> Crimes Act 2016 (PECA).

## Features

| # | Feature | What it does |
|---|---------|--------------|
| 1 | **Single IP lookup** | `python3 traqip.py 8.8.8.8` — full public record for one IP |
| 2 | **Bulk lookup from a file** | `python3 traqip.py --file ips.txt` — one IP per line, per-IP results plus a summary |
| 3 | **Public record per IP** | Country + code, region, city estimate, ZIP, latitude/longitude, timezone, ISP, organisation, ASN |
| 4 | **Reverse DNS (PTR)** | Hostname for the IP from the system resolver, or "Not resolved" |
| 5 | **Map link** | Google Maps link from the coordinates, for the report |
| 6 | **Timestamped log** | Every lookup is written to the report as one log line (`date-time \| IP \| country, city \| ISP`) |
| 7 | **Text + JSON reports** | `--output` saves the report; `--json` gives machine-readable output |
| 8 | **Offline demo mode** | `--demo` works with built-in sample data, no network needed |
| 9 | **Safe input handling** | IPv4 and IPv6 validation, private/reserved addresses reported honestly instead of looked up, bad lines in bulk files recorded, never crashed |

## Requirements

- Python 3.8 or newer. **No pip installs, no third-party libraries** — the
  standard library is enough.
- Internet access for live lookups (the free ip-api.com API). `--demo` works
  fully offline.

## Quick start

```bash
git clone https://github.com/cyber-site783/traqip.git
cd traqip
bash demo.sh
```

Or look up one IP directly:

```bash
python3 traqip.py 8.8.8.8
```

Example output:

```
TraqIP -- Defensive IP Geolocation Lookup
==========================================
IP LOOKUP: 8.8.8.8
------------------>
[+] Checked at: 2026-12-03T16:40:00+05:00
[+] IP version: IPv4 (Global unicast)
[+] Country: United States (US)
[+] Region: Virginia
[+] City: Ashburn
[+] ZIP: 20149
[+] Coordinates: 39.03, -77.5
[+] Timezone: America/New_York
[+] ISP: Google LLC
[+] Organisation: Google Public DNS
[+] ASN: AS15169 Google LLC
[+] Reverse DNS: dns.google
[+] Map: https://www.google.com/maps?q=39.03,-77.5
```

## Usage

```bash
python3 traqip.py 8.8.8.8                              # one IP
python3 traqip.py 8.8.8.8 --output report.txt          # save the report
python3 traqip.py 8.8.8.8 --json --output report.json  # JSON report
python3 traqip.py --file ips.txt                       # bulk lookup
python3 traqip.py --file ips.txt --output report.txt   # bulk + saved report
python3 traqip.py --demo                               # offline demo
python3 traqip.py --version
```

The bulk file is one IP address per line. Blank lines and lines starting
with `#` are skipped. A line that is not a valid IP is recorded in the
results as a failed lookup (with its line number) instead of stopping the
whole run.

## Options

| Option | What it does |
|---|---|
| `ip` | One IPv4 or IPv6 address to look up |
| `--file FILE` | Bulk lookup: read IPs from a file, one per line |
| `--output FILE` | Save the report to this file (text, or JSON with `--json`) |
| `--json` | Machine-readable JSON output instead of text |
| `--demo` | Offline demo with built-in sample data (8.8.8.8, 1.1.1.1) |
| `--no-color` | Disable coloured terminal output |
| `--version` | Print the version and exit |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Every lookup succeeded |
| `1` | One or more lookups failed (bad IP in a file, API error, no network, ...) |
| `2` | Usage error (no IP given, bad IP format, file not found, empty file, ...) |

## What this tool does NOT show

This matters, so it is written plainly:

- **No exact address.** The city is an estimate from the ISP's records,
  often the city where the ISP's equipment sits — not where a person lives.
- **No GPS position.** The latitude/longitude are the approximate centre of
  that city/region, not a person's location.
- **No identity.** Nothing here names a person. ISP and ASN name companies,
  not people.
- **No live tracking.** Each lookup is one snapshot from a public database.
  It cannot follow a device or show where an IP "was last" beyond the
  timestamp of your own lookup, which is recorded in the report.

If a case needs a real identity behind an IP, only the ISP (through the
police / FIA, with a lawful request) can provide it.

## Data source and limits

- **ip-api.com** (free tier, no key needed): `http://ip-api.com/json/<ip>`.
  Free tier allows **45 requests per minute**. In bulk mode TraqIP waits
  1.5 seconds between requests to stay under that limit.
- **Reverse DNS** comes from your own system's resolver.
- **Demo data** is built in for 8.8.8.8 and 1.1.1.1 only, and is always
  labelled as demo data in the output.

## Sandbox / network honesty note

In the sandbox where this tool was built, the ip-api.com lookup of 8.8.8.8
returns real values (United States, Ashburn, Google LLC, AS15169) — but the
sandbox reaches the internet through a proxy. On a normal network (for
example your Kali with direct internet) the same lookup returns the live
values for any public IP. If the API is unreachable, blocked, or rate
limited, TraqIP prints the exact reason instead of inventing values, and
the affected lookup is counted as failed.

## Troubleshooting

| Problem | What it means |
|---|---|
| `error: not a valid IPv4 or IPv6 address` | The IP you typed is mistyped. Check it and try again. |
| `Private or reserved address -- no public location data exists` | The IP is from a private range (for example 192.168.x.x). Public databases have no location for it. Use the public IP from the server log. |
| `Network error reaching ip-api.com` | No internet, or the API is unreachable. Check the connection and retry. `--demo` works offline. |
| `Rate limited by ip-api.com (HTTP 429)` | More than 45 requests in a minute. Wait a minute and try again. |
| `error: file not found` | The `--file` path is wrong. Run from inside the `traqip` folder (`cd traqip` first). |
| `error: no IP addresses found in ...` | The file is empty, or every line is blank or a comment. |
| No colours in the output | Colours are on only in a real terminal. Piping, `--no-color`, or `NO_COLOR=1` turns them off. |
| `error: file not found` / `python3: can't open file` | Run the command from inside the `traqip` folder (`cd traqip` first). |

## How the report helps the authorities

When you report an attack, hand over the saved report file. It contains,
for every attacking IP: the date and time you checked it, the country and
city estimate, the ISP and ASN, and the reverse DNS name. That is exactly
the information an investigator needs to ask the right ISP for the next
step — and it is all public information, gathered lawfully.

## Credits

- Built by Muhammad Zohaib as a learning project for defensive security
  and SOC work.
- Data: ip-api.com (free tier).

## License

MIT — see `LICENSE`.
