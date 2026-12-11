#!/usr/bin/env python3
"""
merge_logs.py - merge honeypot and Suricata JSON logs into one timeline.

Reads Suricata eve.json, Cowrie and other JSON-lines honeypot logs (plain or
.gz, files or folders), normalizes each event to the same fields and writes
them sorted by time to CSV or JSON lines. Files are streamed, so multi-GB
logs are fine.

Examples:
  python3 merge_logs.py logs/hp1 logs/hp2 logs/mon -o merged.csv
  python3 merge_logs.py logs/ -o merged.jsonl --eve-types alert,ssh,http,dns \
      --exclude-ip 10.0.0.5 --start 2026-10-14 --end 2026-10-15
"""

import argparse
import csv
import gzip
import heapq
import ipaddress
import json
import os
import sys
from datetime import datetime, timezone

FIELDS = ["timestamp", "source", "sensor", "event_type", "src_ip", "src_port",
          "dst_ip", "dst_port", "proto", "signature", "detail", "file"]

LOG_SUFFIXES = (".json", ".jsonl", ".log", ".gz")


def parse_ts(value):
    """Return an aware UTC datetime from the common honeypot/IDS formats."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc)
    s = str(value).strip().replace("Z", "+00:00")
    # Suricata writes +0000 without a colon
    if len(s) > 5 and s[-5] in "+-" and s[-4:].isdigit() and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    for fmt in (None, "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.fromisoformat(s) if fmt is None else datetime.strptime(s, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def dig(d, *paths):
    """First non-empty value among dotted paths, e.g. dig(e, 'src_ip', 'src.ip')."""
    for p in paths:
        cur = d
        for part in p.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                cur = cur[int(part)]
            else:
                cur = None
                break
        if cur not in (None, "", [], {}):
            return cur
    return None


def detect_source(path, event):
    name = os.path.basename(path).lower()
    if "event_type" in event and ("flow_id" in event or "eve" in name):
        return "suricata"
    if "eventid" in event and str(event.get("eventid", "")).startswith("cowrie"):
        return "cowrie"
    for key in ("dionaea", "opencanary", "conpot", "heralding", "elasticpot",
                "redishoneypot", "mailoney", "glastopf", "snare", "tanner",
                "honeytrap", "adbhoney", "citrix", "ciscoasa", "ddospot"):
        if key in name or key in path.lower():
            return key
    return os.path.splitext(name.replace(".gz", ""))[0] or "unknown"


def sensor_name(path, roots):
    """Sensor label: the input folder's name (hp1, hp2, mon). With a single
    input folder, the first subfolder under it is used instead."""
    single = len(roots) == 1
    for r in roots:
        r = os.path.abspath(r)
        p = os.path.abspath(path)
        if os.path.isdir(r) and p.startswith(r + os.sep):
            rel = os.path.relpath(p, r).split(os.sep)
            return rel[0] if single and len(rel) > 1 else os.path.basename(r)
    return os.path.basename(os.path.dirname(path))


def normalize(event, source, sensor, path):
    ts = parse_ts(dig(event, "timestamp", "@timestamp", "time", "local_time",
                      "utc_time", "date"))
    if ts is None:
        return None

    if source == "suricata":
        etype = event.get("event_type", "")
        sig = dig(event, "alert.signature")
        detail = (dig(event, "ssh.client.software_version") or
                  dig(event, "http.hostname", "http.url") or
                  dig(event, "dns.rrname", "dns.query.0.rrname") or
                  dig(event, "alert.category") or "")
    elif source == "cowrie":
        etype = event.get("eventid", "")
        sig = None
        if etype.startswith("cowrie.login"):
            detail = f"{event.get('username')}:{event.get('password')}"
        else:
            detail = (event.get("input") or event.get("url") or
                      event.get("shasum") or event.get("version") or
                      event.get("message") or "")
    else:
        etype = str(dig(event, "event_type", "eventid", "logtype", "type",
                        "connection.type", "event") or "")
        sig = None
        detail = dig(event, "message", "msg", "request", "logdata",
                     "credentials.username", "username", "url") or ""

    def to_int(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return ""

    return {
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "_ts": ts,
        "source": source,
        "sensor": sensor,
        "event_type": etype,
        "src_ip": dig(event, "src_ip", "source_ip", "src_host", "src.ip",
                      "connection.remote_ip", "remote_host", "peerIP") or "",
        "src_port": to_int(dig(event, "src_port", "source_port", "src.port",
                               "connection.remote_port", "peerPort")),
        "dst_ip": dig(event, "dest_ip", "dst_ip", "dst_host", "dst.ip",
                      "connection.local_ip", "hostIP") or "",
        "dst_port": to_int(dig(event, "dest_port", "dst_port", "dst.port",
                               "connection.local_port", "hostPort")),
        "proto": dig(event, "proto", "protocol", "connection.protocol",
                     "connection.transport") or "",
        "signature": sig or "",
        "detail": str(detail)[:500].replace("\n", "\\n"),
        "file": path,
    }


def find_files(paths):
    out = []
    for p in paths:
        if os.path.isfile(p):
            out.append(p)
        elif os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in files:
                    fl = f.lower()
                    if fl.startswith("."):
                        continue
                    # also rotated files, e.g. cowrie.json.2026-10-10
                    if fl.endswith(LOG_SUFFIXES) or ".json." in fl:
                        out.append(os.path.join(root, f))
        else:
            print(f"[!] not found: {p}", file=sys.stderr)
    return sorted(out)


def open_any(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def iter_events(path, roots, args, stats):
    sensor = sensor_name(path, roots)
    source = None
    with open_any(path) as fh:
        for line in fh:
            line = line.strip()
            if not line.startswith("{"):
                continue  # skips fast.log and other plain-text logs
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                stats["bad_json"] += 1
                continue
            if source is None:
                source = detect_source(path, ev)
            if source == "suricata" and args.eve_types and \
                    ev.get("event_type") not in args.eve_types:
                continue
            row = normalize(ev, source, sensor, path)
            if row is None:
                stats["no_ts"] += 1
                continue
            if args.start and row["_ts"] < args.start:
                continue
            if args.end and row["_ts"] >= args.end:
                continue
            if excluded(row["src_ip"], args) or \
                    (args.exclude_both and excluded(row["dst_ip"], args, private=False)):
                stats["excluded"] += 1
                continue
            stats["kept"] += 1
            yield row


def excluded(ip, args, private=True):
    if not ip:
        return False
    if ip in args.exclude_ip:
        return True
    if private and args.exclude_private:
        try:
            a = ipaddress.ip_address(ip)
            return a.is_private or a.is_loopback
        except ValueError:
            return False
    return False


def main():
    ap = argparse.ArgumentParser(description="Merge honeypot + Suricata logs into one sorted timeline.")
    ap.add_argument("inputs", nargs="+", help="log files or folders (searched recursively)")
    ap.add_argument("-o", "--output", default="merged.csv", help=".csv or .jsonl (default merged.csv)")
    ap.add_argument("--eve-types", default="alert",
                    help="Suricata event_types to keep, comma-separated, or 'all' (default: alert)")
    ap.add_argument("--exclude-ip", default="",
                    help="comma-separated source IPs to drop, e.g. your own sensors")
    ap.add_argument("--exclude-private", action="store_true",
                    help="drop events whose source IP is private/loopback")
    ap.add_argument("--exclude-both", action="store_true",
                    help="also drop events where an --exclude-ip address is the destination")
    ap.add_argument("--start", help="keep events at/after this UTC time, e.g. 2026-10-14 or 2026-10-14T12:00")
    ap.add_argument("--end", help="keep events before this UTC time")
    args = ap.parse_args()

    args.eve_types = None if args.eve_types.lower() == "all" else set(
        t.strip() for t in args.eve_types.split(",") if t.strip())
    args.exclude_ip = set(i.strip() for i in args.exclude_ip.split(",") if i.strip())
    args.start = parse_ts(args.start) if args.start else None
    args.end = parse_ts(args.end) if args.end else None

    files = find_files(args.inputs)
    if not files:
        sys.exit("[!] no log files found")
    print(f"[*] {len(files)} file(s):", file=sys.stderr)
    for f in files:
        print(f"    {f}", file=sys.stderr)

    stats = {"kept": 0, "excluded": 0, "bad_json": 0, "no_ts": 0}
    streams = [iter_events(f, args.inputs, args, stats) for f in files]
    merged = heapq.merge(*streams, key=lambda r: r["_ts"])

    as_json = args.output.lower().endswith((".jsonl", ".json"))
    with open(args.output, "w", newline="", encoding="utf-8") as out:
        writer = None if as_json else csv.DictWriter(out, fieldnames=FIELDS, extrasaction="ignore")
        if writer:
            writer.writeheader()
        for i, row in enumerate(merged, 1):
            row.pop("_ts")
            if as_json:
                out.write(json.dumps(row) + "\n")
            else:
                writer.writerow(row)
            if i % 500000 == 0:
                print(f"[*] {i:,} events written...", file=sys.stderr)

    print(f"[+] wrote {stats['kept']:,} events to {args.output}", file=sys.stderr)
    print(f"    excluded by IP: {stats['excluded']:,} | bad JSON lines: {stats['bad_json']:,} "
          f"| no timestamp: {stats['no_ts']:,}", file=sys.stderr)


if __name__ == "__main__":
    main()
