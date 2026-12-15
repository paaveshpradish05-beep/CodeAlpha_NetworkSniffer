# CodeAlpha_NetworkSniffer
Task 1: Basic Network Sniffer in Python using `scapy`.

![demo](Screenshots.png)
![demo](dns.png)

## Features
- Captures live packets (TCP, UDP, ICMP, ARP, IPv6, DNS queries)
- Shows source/destination IP and port, protocol, TCP flags, packet size
- Optional payload preview (`-p`), BPF filters (`-f`), pcap export (`-w`)
- Protocol summary on exit

## Setup
```bash
pip install -r requirements.txt
# Windows: install Npcap (https://npcap.com). Linux/macOS: run with sudo.
```

## Usage
```bash
sudo python3 sniffer.py                       # capture until Ctrl+C
sudo python3 sniffer.py -c 20 -p              # 20 packets with payload preview
sudo python3 sniffer.py -f "tcp port 80" -p   # only HTTP (unencrypted) traffic
sudo python3 sniffer.py -f "udp port 53"      # DNS queries
sudo python3 sniffer.py -c 100 -w out.pcap    # save to Wireshark
```

## What you learn (use this in your video)
- **Packet structure:** Ethernet -> IP (src/dst, TTL) -> TCP/UDP (ports, flags) -> payload.
- **TCP handshake:** watch flags `S` -> `SA` -> `A`.
- **Why HTTPS matters:** HTTP payloads are readable; port 443 payloads are encrypted.
- **DNS:** each site visit starts with a DNS query.

## Ethics
Capture only on networks you own or have written permission to monitor.
