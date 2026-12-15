#!/usr/bin/env python3
"""CodeAlpha Task 1 - Basic Network Sniffer (scapy).
Captures packets and shows source/destination IPs, protocol, ports, flags and payload preview.
Run with admin/root rights, and ONLY on networks you own or are authorised to monitor.
"""
import argparse
from collections import Counter
from datetime import datetime
from scapy.all import (sniff, wrpcap, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, DNSQR, Raw)

stats = Counter()
captured = []
WELL_KNOWN = {80: "HTTP", 443: "HTTPS/TLS", 53: "DNS", 22: "SSH", 21: "FTP", 25: "SMTP", 23: "Telnet", 3389: "RDP"}


def preview(pkt, size):
    """Printable ASCII preview of the raw payload (dots for non-printable bytes)."""
    if Raw not in pkt:
        return ""
    data = bytes(pkt[Raw].load)[:size]
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def describe(pkt, args):
    ts = datetime.now().strftime("%H:%M:%S")
    if ARP in pkt:
        stats["ARP"] += 1
        op = "who-has" if pkt[ARP].op == 1 else "is-at"
        return f"[{ts}] ARP  {op} {pkt[ARP].pdst}  (from {pkt[ARP].psrc} / {pkt[ARP].hwsrc})"
    if IP in pkt:
        ip = pkt[IP]; src, dst = ip.src, ip.dst
    elif IPv6 in pkt:
        ip = pkt[IPv6]; src, dst = ip.src, ip.dst
    else:
        stats["Other"] += 1
        return None

    if TCP in pkt:
        l4 = pkt[TCP]; proto = "TCP"; extra = f"flags={l4.flags}"
    elif UDP in pkt:
        l4 = pkt[UDP]; proto = "UDP"; extra = f"len={l4.len}"
    elif ICMP in pkt:
        stats["ICMP"] += 1
        return f"[{ts}] ICMP {src} -> {dst}  type={pkt[ICMP].type} code={pkt[ICMP].code}  ttl={getattr(ip, 'ttl', '-')}"
    else:
        stats["Other"] += 1
        return None

    app = WELL_KNOWN.get(l4.dport) or WELL_KNOWN.get(l4.sport) or ""
    if DNS in pkt and pkt[DNS].qd is not None and DNSQR in pkt:
        app = "DNS"; extra += f" query={pkt[DNSQR].qname.decode(errors='ignore')}"
    stats[proto] += 1
    if app:
        stats[app] += 1
    line = f"[{ts}] {proto:<4} {src}:{l4.sport} -> {dst}:{l4.dport}  {app:<9} {extra}  size={len(pkt)}"
    if args.payload:
        p = preview(pkt, args.bytes)
        if p:
            line += f"\n          payload: {p}"
    return line


def main():
    ap = argparse.ArgumentParser(description="Basic network sniffer (CodeAlpha Task 1)")
    ap.add_argument("-i", "--iface", help="interface (default: scapy's default)")
    ap.add_argument("-c", "--count", type=int, default=0, help="packets to capture (0 = until Ctrl+C)")
    ap.add_argument("-f", "--filter", default="", help="BPF filter, e.g. 'tcp port 80' or 'udp port 53'")
    ap.add_argument("-p", "--payload", action="store_true", help="show payload preview")
    ap.add_argument("-b", "--bytes", type=int, default=64, help="payload bytes to preview (default 64)")
    ap.add_argument("-w", "--write", help="save capture to a .pcap file (open it in Wireshark)")
    args = ap.parse_args()

    def on_packet(pkt):
        captured.append(pkt)
        line = describe(pkt, args)
        if line:
            print(line)

    print(f"Sniffing on {args.iface or 'default interface'}  filter='{args.filter or 'none'}'  (Ctrl+C to stop)\n")
    try:
        sniff(iface=args.iface, filter=args.filter or None, prn=on_packet, store=False, count=args.count)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        raise SystemExit("Permission denied: run as root/Administrator (Windows also needs Npcap).")

    print("\n--- Summary ---")
    print(f"Total packets: {len(captured)}")
    for k, v in stats.most_common():
        print(f"  {k:<10} {v}")
    if args.write and captured:
        wrpcap(args.write, captured)
        print(f"Saved to {args.write}")


if __name__ == "__main__":
    main()
