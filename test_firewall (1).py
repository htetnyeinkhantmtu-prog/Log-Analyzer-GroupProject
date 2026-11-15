"""
Edge-case checks for the firewall functions.

Run with: python test_firewall.py
Each check prints PASS or FAIL.
"""
import os

from firewallAnalyzer import (
    check_ip_reputation,
    detect_blocked_spikes,
    detect_port_scan,
    export_firewall_report,
    load_firewall_log,
    parse_firewall_line,
    verify_log_integrity,
)


def make_entries(src_ip, count, seconds, dst_ip="192.168.1.10", ports=None):
    """Builds count blocked inbound entries spread over the given seconds."""
    entries = []
    for i in range(count):
        second = i * seconds // count
        port = ports[i % len(ports)] if ports else 1000 + i
        clock = f"10:{second // 60:02d}:{second % 60:02d}"
        line = (f"2026-11-04 {clock} DROP TCP {src_ip} {dst_ip} "
                f"50000 {port} 60 S 1 0 8192 - - - RECEIVE -")
        entries.append(parse_firewall_line(line))
    return entries


def check(name, condition):
    """Prints PASS or FAIL for one check."""
    print(f"{'PASS' if condition else 'FAIL'}  {name}")


attacker = "203.0.113.50"

# Spike detector
check("30 drops in 30 s -> 1 spike alert",
      len(detect_blocked_spikes(make_entries(attacker, 30, 30))) == 1)
check("19 drops in 30 s -> no alert (below threshold)",
      detect_blocked_spikes(make_entries(attacker, 19, 30)) == [])
check("30 drops over 10 min -> no alert (outside window)",
      detect_blocked_spikes(make_entries(attacker, 30, 600)) == [])
check("30 drops to a multicast address -> no alert (noise)",
      detect_blocked_spikes(
          make_entries(attacker, 30, 30, dst_ip="224.0.0.252")) == [])

# Port-scan detector
check("15 ports in 20 s -> 1 port-scan alert",
      len(detect_port_scan(make_entries(attacker, 15, 20))) == 1)
check("9 ports in 20 s -> no alert (below threshold)",
      detect_port_scan(make_entries(attacker, 9, 20)) == [])
check("30 packets to only 3 ports -> no port-scan alert",
      detect_port_scan(
          make_entries(attacker, 30, 20, ports=[22, 80, 443])) == [])

# Invalid input and error handling
check("detectors return None for a non-list",
      detect_blocked_spikes("oops") is None and detect_port_scan(None) is None)
check("wrong hash is rejected",
      verify_log_integrity("sample_logs/firewall_attack.log", "0" * 64)
      is False)
check("missing log file -> None",
      load_firewall_log("sample_logs/missing.log") is None)
check("export to an invalid path -> False",
      export_firewall_report([], "no_such_folder/report.json") is False)
os.environ.pop("ABUSEIPDB_API_KEY", None)
check("reputation lookup without an API key -> None",
      check_ip_reputation(attacker) is None)
