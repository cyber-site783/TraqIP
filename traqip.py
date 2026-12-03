#!/usr/bin/env python3
"""
TraqIP -- Defensive IP Geolocation Lookup Tool
==============================================

TraqIP takes an IP address from a server's attack logs and shows only the
PUBLIC information about it: country, region, city estimate, ISP, ASN,
timezone and reverse DNS. Every lookup is timestamped and saved to a report
that can be handed to cybercrime authorities (for example FIA NR3C in
Pakistan).

It is a defensive, blue-team tool. It never tracks a person, never finds an
exact address or GPS position, and never touches the target system -- it only
asks the free public ip-api.com database what that database already knows
about a public IP address. Check only IP addresses from your own server logs,
or IPs you have permission to investigate. Unauthorised tracking of people
may be illegal -- in Pakistan, see the Prevention of Electronic Crimes Act
2016 (PECA).

Usage:
    python3 traqip.py 8.8.8.8                     # look up one IP
    python3 traqip.py --file ips.txt              # look up every IP in a file
    python3 traqip.py 8.8.8.8 --json --output report.json
    python3 traqip.py --demo                      # offline demo (no network)

Data source: http://ip-api.com/json/<ip> (free tier, no key, 45 requests
per minute). Reverse DNS comes from the system resolver.

Author: Muhammad Zohaib (https://github.com/cyber-site783)
Version: 1.0.0
License: MIT
"""

import argparse
import ipaddress
import json
import os
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

VERSION = "1.0.0"
AUTHOR = "Muhammad Zohaib"
GITHUB = "https://github.com/cyber-site783/traqip"
API_URL = "http://ip-api.com/json/{ip}"
API_TIMEOUT = 15
BULK_DELAY = 1.5  # seconds between requests (free tier: 45 per minute)
USER_AGENT = "TraqIP/1.0 (Defensive IP lookup; https://github.com/cyber-site783/traqip)"

# ---------------------------------------------------------------------------
# Colours (terminal look). Disabled when output is not a terminal,
# when --no-color is passed, or when NO_COLOR is set -- so report files and
# piped output stay plain text.
# ---------------------------------------------------------------------------

COLOURS = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "red": "\033[91m",
    "green": "\033[92m",
    "yellow": "\033[93m",
    "cyan": "\033[96m",
    "white": "\033[97m",
    "grey": "\033[90m",
}


def make_paint(use_color):
    """Return a paint(text, colour) function for terminal output."""
    def paint(text, colour):
        if not use_color:
            return text
        code = COLOURS.get(colour, "")
        if not code:
            return text
        return code + text + COLOURS["reset"]
    return paint


# ---------------------------------------------------------------------------
# Demo data -- built-in sample results for --demo, so the tool can be shown
# offline without any network call. Clearly marked as demo data wherever it
# appears. Values are representative public records for these well-known IPs
# (a live lookup may show a different city for anycast IPs such as 1.1.1.1,
# depending on where the request comes from).
# ---------------------------------------------------------------------------

DEMO_DATA = {
    "8.8.8.8": {
        "country": "United States",
        "country_code": "US",
        "region": "Virginia",
        "city": "Ashburn",
        "zip": "20149",
        "latitude": 39.03,
        "longitude": -77.5,
        "timezone": "America/New_York",
        "isp": "Google LLC",
        "org": "Google Public DNS",
        "asn": "AS15169 Google LLC",
        "reverse_dns": "dns.google",
    },
    "1.1.1.1": {
        "country": "United States",
        "country_code": "US",
        "region": "California",
        "city": "Los Angeles",
        "zip": "90001",
        "latitude": 34.0522,
        "longitude": -118.2437,
        "timezone": "America/Los_Angeles",
        "isp": "Cloudflare, Inc.",
        "org": "APNIC and Cloudflare DNS Resolver project",
        "asn": "AS13335 Cloudflare, Inc.",
        "reverse_dns": "one.one.one.one",
    },
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def now_iso():
    """Current local time as an ISO-8601 string with timezone offset."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def now_utc_iso():
    """Current UTC time as an ISO-8601 string (for the JSON report)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def address_type(ip_obj):
    """Short human-readable type for an IP address object."""
    if ip_obj.is_loopback:
        return "Loopback"
    if ip_obj.is_private:
        return "Private"
    if ip_obj.is_link_local:
        return "Link-local"
    if ip_obj.is_multicast:
        return "Multicast"
    if ip_obj.is_reserved:
        return "Reserved"
    if ip_obj.is_global:
        return "Global unicast"
    return "Special"


def is_public(ip_obj):
    """True only for a globally routable address (one ip-api can locate)."""
    return bool(ip_obj.is_global)


def map_url(latitude, longitude):
    """Google Maps link for coordinates, or None when coordinates are missing."""
    if latitude is None or longitude is None:
        return None
    return "https://www.google.com/maps?q=%s,%s" % (latitude, longitude)


def empty_result(ip_text, version, addr_type, source):
    """A blank per-IP result record, filled in by the lookup functions."""
    return {
        "ip": ip_text,
        "version": version,
        "address_type": addr_type,
        "checked_at": now_iso(),
        "source": source,
        "ok": False,
        "reason": None,
        "country": None,
        "country_code": None,
        "region": None,
        "city": None,
        "zip": None,
        "latitude": None,
        "longitude": None,
        "timezone": None,
        "isp": None,
        "org": None,
        "asn": None,
        "reverse_dns": None,
        "map_url": None,
    }


def reverse_dns(ip_text):
    """Reverse DNS (PTR) lookup. Returns the hostname or 'Not resolved'."""
    try:
        name, _aliases, _addrs = socket.gethostbyaddr(ip_text)
        return name
    except (socket.herror, socket.gaierror, socket.timeout, OSError):
        return "Not resolved"


# ---------------------------------------------------------------------------
# Lookups
# ---------------------------------------------------------------------------

def lookup_live(ip_text, paint):
    """Look up one IP with the free ip-api.com JSON API (no key needed)."""
    ip_obj = ipaddress.ip_address(ip_text)
    result = empty_result(ip_text, ip_obj.version, address_type(ip_obj), "live")

    if not is_public(ip_obj):
        result["reason"] = (
            "Private or reserved address -- no public location data exists"
        )
        return result

    url = API_URL.format(ip=ip_text)
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=API_TIMEOUT) as response:
            data = json.loads(response.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            result["reason"] = (
                "Rate limited by ip-api.com (HTTP 429) -- free tier allows "
                "45 requests per minute. Wait a minute and try again."
            )
        else:
            result["reason"] = "ip-api.com returned HTTP %s" % exc.code
        return result
    except urllib.error.URLError as exc:
        result["reason"] = "Network error reaching ip-api.com: %s" % exc.reason
        return result
    except (TimeoutError, socket.timeout):
        result["reason"] = "Timed out reaching ip-api.com after %s seconds" % API_TIMEOUT
        return result
    except (ValueError, KeyError) as exc:
        result["reason"] = "Could not read the ip-api.com reply: %s" % exc
        return result

    if data.get("status") != "success":
        result["reason"] = "ip-api.com: %s" % (data.get("message") or "lookup failed")
        return result

    result["ok"] = True
    result["country"] = data.get("country")
    result["country_code"] = data.get("countryCode")
    result["region"] = data.get("regionName")
    result["city"] = data.get("city")
    result["zip"] = data.get("zip")
    result["latitude"] = data.get("lat")
    result["longitude"] = data.get("lon")
    result["timezone"] = data.get("timezone")
    result["isp"] = data.get("isp")
    result["org"] = data.get("org")
    result["asn"] = data.get("as")
    result["reverse_dns"] = reverse_dns(ip_text)
    result["map_url"] = map_url(result["latitude"], result["longitude"])
    return result


def lookup_demo(ip_text):
    """Look up one IP from the built-in offline demo data (no network)."""
    ip_obj = ipaddress.ip_address(ip_text)
    result = empty_result(ip_text, ip_obj.version, address_type(ip_obj), "demo")

    sample = DEMO_DATA.get(ip_text)
    if sample is None:
        result["reason"] = (
            "No demo data for this IP (demo covers 8.8.8.8 and 1.1.1.1 only)"
        )
        return result

    result["ok"] = True
    result["country"] = sample["country"]
    result["country_code"] = sample["country_code"]
    result["region"] = sample["region"]
    result["city"] = sample["city"]
    result["zip"] = sample["zip"]
    result["latitude"] = sample["latitude"]
    result["longitude"] = sample["longitude"]
    result["timezone"] = sample["timezone"]
    result["isp"] = sample["isp"]
    result["org"] = sample["org"]
    result["asn"] = sample["asn"]
    result["reverse_dns"] = sample["reverse_dns"]
    result["map_url"] = map_url(result["latitude"], result["longitude"])
    return result


# ---------------------------------------------------------------------------
# Report output
# ---------------------------------------------------------------------------

def show_value(value):
    """Display helper: None becomes 'Not available'."""
    if value is None or value == "":
        return "Not available"
    return str(value)


def print_result(result, paint):
    """Print one lookup result to the terminal, in the section style."""
    print()
    print(paint("IP LOOKUP: %s" % result["ip"], "cyan"))
    print(paint("-" * (len(result["ip"]) + 11) + "-->", "cyan"))
    if result["source"] == "demo":
        print(paint("[i] Demo data -- offline sample, not a live lookup.", "yellow"))
    print("[+] Checked at: %s" % result["checked_at"])
    if result["version"]:
        print("[+] IP version: IPv%s (%s)" % (
            result["version"], result["address_type"]))
    else:
        print("[+] IP version: Invalid address")
    if not result["ok"]:
        print(paint("[!] Lookup failed: %s" % result["reason"], "red"))
        return
    print("[+] Country: %s (%s)" % (result["country"], result["country_code"]))
    print("[+] Region: %s" % show_value(result["region"]))
    print("[+] City: %s" % show_value(result["city"]))
    print("[+] ZIP: %s" % show_value(result["zip"]))
    print("[+] Coordinates: %s, %s" % (
        show_value(result["latitude"]), show_value(result["longitude"])))
    print("[+] Timezone: %s" % show_value(result["timezone"]))
    print("[+] ISP: %s" % show_value(result["isp"]))
    print("[+] Organisation: %s" % show_value(result["org"]))
    print("[+] ASN: %s" % show_value(result["asn"]))
    print("[+] Reverse DNS: %s" % show_value(result["reverse_dns"]))
    if result["map_url"]:
        print("[+] Map: %s" % result["map_url"])


def log_line(result):
    """One timestamped log line per lookup, for the report file."""
    if result["ok"]:
        place = "%s, %s" % (result["country"], result["city"])
        return "%s | %s | %s | %s" % (
            result["checked_at"], result["ip"], place, result["isp"])
    return "%s | %s | FAILED: %s" % (
        result["checked_at"], result["ip"], result["reason"])


def build_text_report(results, summary, mode):
    """Build the plain-text report (also the log file for the authorities)."""
    lines = []
    lines.append("TraqIP -- Defensive IP Geolocation Lookup Report")
    lines.append("=" * 52)
    lines.append("Generated at: %s" % now_iso())
    lines.append("Mode: %s" % mode)
    lines.append("Tool: TraqIP %s (%s)" % (VERSION, GITHUB))
    lines.append("")
    lines.append("Lookup log (one line per lookup):")
    for result in results:
        lines.append("  " + log_line(result))
    lines.append("")
    for result in results:
        lines.append("IP: %s" % result["ip"])
        lines.append("-" * (len(result["ip"]) + 4))
        lines.append("Checked at: %s" % result["checked_at"])
        lines.append("Source: %s" % result["source"])
        if result["version"]:
            lines.append("IP version: IPv%s (%s)" % (
                result["version"], result["address_type"]))
        else:
            lines.append("IP version: Invalid address")
        if not result["ok"]:
            lines.append("Status: FAILED -- %s" % result["reason"])
            lines.append("")
            continue
        lines.append("Status: OK")
        lines.append("Country: %s (%s)" % (result["country"], result["country_code"]))
        lines.append("Region: %s" % show_value(result["region"]))
        lines.append("City: %s" % show_value(result["city"]))
        lines.append("ZIP: %s" % show_value(result["zip"]))
        lines.append("Latitude: %s" % show_value(result["latitude"]))
        lines.append("Longitude: %s" % show_value(result["longitude"]))
        lines.append("Timezone: %s" % show_value(result["timezone"]))
        lines.append("ISP: %s" % show_value(result["isp"]))
        lines.append("Organisation: %s" % show_value(result["org"]))
        lines.append("ASN: %s" % show_value(result["asn"]))
        lines.append("Reverse DNS: %s" % show_value(result["reverse_dns"]))
        if result["map_url"]:
            lines.append("Map: %s" % result["map_url"])
        lines.append("")
    lines.append("Summary: %d IP(s) checked, %d succeeded, %d failed." % (
        summary["total"], summary["succeeded"], summary["failed"]))
    lines.append("")
    lines.append(
        "Note: this report shows only public IP information. It does not "
        "show an exact address, a GPS position, or the identity of a person.")
    return "\n".join(lines) + "\n"


def build_json_report(results, summary, mode):
    """Build the machine-readable JSON report."""
    return {
        "tool": "TraqIP",
        "version": VERSION,
        "generated_at": now_utc_iso(),
        "mode": mode,
        "results": results,
        "summary": summary,
    }


# ---------------------------------------------------------------------------
# Input handling
# ---------------------------------------------------------------------------

def read_ip_file(path):
    """Read IPs from a file (one per line; blanks and '#' lines skipped).

    Returns (targets, errors): targets is the list of IP strings, errors is
    a list of (line_number, text) for lines that are not valid IPs.
    """
    targets = []
    errors = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for number, raw in enumerate(handle, start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                ipaddress.ip_address(line)
            except ValueError:
                errors.append((number, line))
                continue
            targets.append(line)
    return targets, errors


def make_error_result(text, reason):
    """A failed result record for an invalid entry from a bulk file."""
    result = empty_result(text, None, "Invalid", "file")
    result["reason"] = reason
    return result


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def build_parser():
    """Command-line options."""
    parser = argparse.ArgumentParser(
        prog="traqip",
        description=(
            "TraqIP -- defensive IP geolocation lookup. Shows only public "
            "information (country, city estimate, ISP, ASN, timezone, "
            "reverse DNS) for IPs from your own server logs. Never tracks "
            "a person and never shows an exact address."
        ),
        epilog=(
            "Examples:\n"
            "  python3 traqip.py 8.8.8.8\n"
            "  python3 traqip.py --file ips.txt --output report.txt\n"
            "  python3 traqip.py 8.8.8.8 --json --output report.json\n"
            "  python3 traqip.py --demo\n"
            "\n"
            "Exit codes: 0 = every lookup succeeded; 1 = one or more "
            "lookups failed; 2 = usage error (bad IP, missing file, ...)."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("ip", nargs="?",
                        help="a single IPv4 or IPv6 address to look up")
    parser.add_argument("--file", metavar="FILE",
                        help="file with one IP address per line (bulk lookup)")
    parser.add_argument("--output", metavar="FILE",
                        help="save the report to this file (text, or JSON "
                             "with --json)")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output instead of text")
    parser.add_argument("--demo", action="store_true",
                        help="offline demo with built-in sample data "
                             "(8.8.8.8 and 1.1.1.1), no network needed")
    parser.add_argument("--no-color", action="store_true",
                        help="disable coloured terminal output")
    parser.add_argument("--version", action="version",
                        version="TraqIP %s" % VERSION)
    return parser


def main(argv=None):
    """Run the TraqIP command-line tool."""
    parser = build_parser()
    args = parser.parse_args(argv)
    socket.setdefaulttimeout(API_TIMEOUT)

    use_color = (
        sys.stdout.isatty()
        and not args.no_color
        and os.environ.get("NO_COLOR") is None
    )
    paint = make_paint(use_color)

    # --- decide the mode and collect the targets ---------------------------
    if args.ip and args.file:
        parser.error("give either one IP or --file, not both")
    if not args.ip and not args.file and not args.demo:
        parser.error("give an IP address, or --file, or --demo")

    mode = "demo" if args.demo else ("bulk" if args.file else "single")
    targets = []
    bad_entries = []

    if args.demo and not args.ip and not args.file:
        targets = sorted(DEMO_DATA.keys())
    elif args.file:
        try:
            targets, bad_entries = read_ip_file(args.file)
        except FileNotFoundError:
            print(paint("error: file not found: %s" % args.file, "red"),
                  file=sys.stderr)
            return 2
        except OSError as exc:
            print(paint("error: cannot read %s: %s" % (args.file, exc),
                        "red"), file=sys.stderr)
            return 2
        if not targets and not bad_entries:
            print(paint("error: no IP addresses found in %s" % args.file,
                        "red"), file=sys.stderr)
            return 2
    else:
        try:
            ipaddress.ip_address(args.ip)
        except ValueError:
            print(paint("error: not a valid IPv4 or IPv6 address: %s"
                        % args.ip, "red"), file=sys.stderr)
            return 2
        targets = [args.ip]

    # --- run the lookups -----------------------------------------------------
    if not args.json:
        print(paint("TraqIP -- Defensive IP Geolocation Lookup", "bold"))
        print(paint("=" * 42, "bold"))
        if args.demo:
            print(paint("[i] Demo mode -- offline sample data, no network.",
                        "yellow"))

    results = []
    for bad_line, bad_text in bad_entries:
        results.append(make_error_result(
            bad_text,
            "Invalid IP address format (line %d of %s)" % (bad_line, args.file)))

    # Show the invalid file entries too, so the failed count is explained.
    if not args.json:
        for bad_result in results:
            print_result(bad_result, paint)

    total = len(targets)
    for index, target in enumerate(targets):
        if args.demo:
            result = lookup_demo(target)
        else:
            result = lookup_live(target, paint)
        results.append(result)
        if not args.json:
            print_result(result, paint)
        # Stay under the free-tier limit (45 requests per minute).
        if not args.demo and total > 1 and index < total - 1:
            time.sleep(BULK_DELAY)

    succeeded = sum(1 for r in results if r["ok"])
    summary = {
        "total": len(results),
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
    }

    # --- output --------------------------------------------------------------
    if args.json:
        payload = build_json_report(results, summary, mode)
        text = json.dumps(payload, indent=2)
        if args.output:
            try:
                with open(args.output, "w", encoding="utf-8") as handle:
                    handle.write(text + "\n")
            except OSError as exc:
                print(paint("error: cannot write %s: %s" % (args.output, exc),
                            "red"), file=sys.stderr)
                return 2
            print(paint("JSON report saved to %s" % args.output, "green"))
        else:
            print(text)
    else:
        if args.output:
            report = build_text_report(results, summary, mode)
            try:
                with open(args.output, "w", encoding="utf-8") as handle:
                    handle.write(report)
            except OSError as exc:
                print(paint("error: cannot write %s: %s" % (args.output, exc),
                            "red"), file=sys.stderr)
                return 2
            print(paint("Report saved to %s" % args.output, "green"))

    # With --json and no --output, stdout must contain only the JSON.
    if not args.json:
        print()
        if summary["failed"] == 0:
            print(paint("Done: %d IP(s) checked, all succeeded."
                        % summary["total"], "green"))
        else:
            print(paint("Done: %d IP(s) checked, %d succeeded, %d failed."
                        % (summary["total"], summary["succeeded"],
                           summary["failed"]), "yellow"))
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
