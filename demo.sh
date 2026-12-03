#!/usr/bin/env bash
# TraqIP demo -- shows the offline demo, then a live lookup of 8.8.8.8
# (Google Public DNS, the safe public demo target) and saves the report to
# examples/sample-report.txt
set -e
cd "$(dirname "$0")"

echo "[1/3] Checking Python..."
python3 --version

echo "[2/3] Offline demo (no network needed)..."
python3 traqip.py --demo --no-color

echo "[3/3] Live lookup of 8.8.8.8 (Google Public DNS)..."
if python3 traqip.py 8.8.8.8 --output examples/sample-report.txt --no-color; then
    echo "Live lookup OK."
else
    echo "Live lookup unavailable here -- generating the sample report from demo data instead."
    python3 traqip.py --demo --output examples/sample-report.txt --no-color || true
fi

echo ""
echo "Done. Report saved to examples/sample-report.txt"
echo ""
echo "--- Report preview (first 30 lines) ---"
head -30 examples/sample-report.txt
