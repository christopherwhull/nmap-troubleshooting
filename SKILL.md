---
name: nmap-troubleshooting
description: Network troubleshooting with Nmap: service/port reachability (-sS, -sT, -sU, -sV), TLS/certificate inspection (ssl-enum-ciphers, ssl-cert, ssl-dh-params), OS fingerprinting (-O, -A), L2 MAC/OUI discovery (-sn, --iflist), and subnet scanning with XML/grepable output (-oA, -oX) for network-discovery and solarwinds-excel-visio-pipeline. Triggers on: "nmap", "port scan", "open vs filtered", "ssl-enum-ciphers", "ssl-cert", "OS fingerprinting", "nmap -sn", "OUI discovery", "subnet scan".
---

# Nmap Troubleshooting

Practical Nmap workflows for network engineers: verifying firewall/load-balancer port reachability, inspecting TLS ciphers and certificates, identifying machine OS stacks, discovering L2 MAC/OUI vendors, and exporting structured subnet inventories.

> [!NOTE]
> Always obtain authorization before scanning production or external networks. On Windows, raw-packet scans (`-sS`, `-O`, `-sn` ARP) require Npcap and an elevated (Administrator) shell; unprivileged shells fall back to `-sT` (TCP connect).

---

## 1. Service & Port Troubleshooting

Use targeted port scans to verify whether a firewall, ACL, or load balancer is permitting, dropping, or resetting traffic.

| Flag | Scan Type | When to Use |
| :--- | :--- | :--- |
| `-sS` | TCP SYN (half-open) | Fast, standard reachability check (requires root/Admin + Npcap). |
| `-sT` | TCP Connect | Unprivileged fallback when raw sockets are unavailable. |
| `-sU` | UDP scan | DNS (53), NTP (123), SNMP (161), Syslog (514), TFTP (69). Slow due to OS ICMP rate-limiting; pair with `-p` and `--top-ports`. |
| `-sV` | Service/version detection | Confirms what is actually listening (e.g., nginx vs. IIS vs. F5 BIG-IP) via banner/probe. |
| `-Pn` | Skip host discovery | Skips the default ping phase (ICMP echo, SYN 443, ACK 80, ICMP timestamp) so firewalled hosts are still scanned. |
| `--reason` | Packet-level reason | Prints the exact response (`syn-ack`, `reset`, `no-response`, `admin-prohibited`) that determined each port state. |
| `--traceroute` | Hop-by-hop path | Traces the L3 path to each target using scan probes to pinpoint intermediary routers or firewalls. |
| `-p` | Port specification | `-p 22,80,443`, `-p 8000-8100`, or `-p-` (all 65535 ports). |

### Interpreting Port States

- **`open`**: Target responded with `SYN/ACK` (TCP) or a valid UDP payload. Path is open and service is listening.
- **`closed`**: Target responded with `RST` (TCP) or `ICMP Port Unreachable` (UDP). Host is reachable through firewalls, but no service is listening on that port.
- **`filtered`**: No response (after retransmissions) or `ICMP Administratively Prohibited` (Type 3 Code 13). A firewall, security group, or ACL is dropping or blocking the probe.
- **`open|filtered`**: Common on UDP scans when no response is received (UDP services often ignore empty probes). Use `-sUV` or protocol-specific NSE scripts to disambiguate.

```bash
# Quick TCP reachability check through a firewall (skipping ping) with reason & path
nmap -Pn -sS -p 22,80,443,8443 --reason --traceroute 10.20.30.40

# Confirm service banners on non-standard ports
nmap -Pn -sV --version-intensity 5 -p 8080,8443 10.20.30.40

# Targeted UDP check (SNMP, NTP, DNS)
nmap -Pn -sU -p 53,123,161 --reason 10.20.30.1
```

---

## 2. TLS & Certificate Troubleshooting

Inspect supported TLS versions, cipher suites, weak Diffie-Hellman parameters, certificate expiration, and SAN/CN mismatches without needing a browser.

```bash
# Enumerate ciphers, inspect certificate, and check DH params, Heartbleed, and POODLE
nmap -sV --script ssl-enum-ciphers,ssl-cert,ssl-dh-params,ssl-heartbleed,ssl-poodle -p 443,8443 10.20.30.40
```

### What to Look For

- **Weak ciphers / deprecated protocols (`ssl-enum-ciphers`)**: Grades each cipher suite (`A`–`F`, modeled on Qualys SSL Labs) and flags TLS 1.0/1.1, RC4, 3DES, MD5-signed certs, or export ciphers.
- **Expired or mismatched certificates (`ssl-cert`)**: Prints `Subject`, `Issuer`, `Subject Alternative Name` (SAN), `Not valid before`, and `Not valid after`.
- **SNI (Server Name Indication)**: Nmap sends SNI automatically when given a hostname instead of an IP. If testing a virtual-hosted VIP by IP, pass `--script-args ssl-cert.sni=app.example.com` (or target the hostname directly) so the server presents the intended certificate.
- **Weak DH groups (`ssl-dh-params`)**: Flags Logjam / <2048-bit Diffie-Hellman primes.
- **Known TLS vulnerabilities**: `ssl-heartbleed` tests OpenSSL Heartbleed (**CVE-2014-0160**); `ssl-poodle` checks for CBC-mode ciphers over SSLv3 (**CVE-2014-3566**).

---

## 3. Machine OS Identification

Identify unknown hosts or verify appliance types during incident response or asset audits.

```bash
# OS detection with best-effort guess
nmap -O --osscan-guess 10.20.30.40

# Aggressive scan: OS detection + version detection + default NSE scripts + traceroute
nmap -A -T4 10.20.30.40

# Combined OS guess + aggressive scan on a local gateway
nmap -O --osscan-guess -A -T4 192.168.0.1
```

#### Sample Output (`nmap -O --osscan-guess -A -T4 192.168.0.1`)

```text
Nmap scan report for 192.168.0.1
Host is up (0.00061s latency).
Not shown: 996 closed tcp ports (reset)
PORT     STATE SERVICE        VERSION
53/tcp   open  tcpwrapped
80/tcp   open  http           BusyBox http 1.19.4
443/tcp  open  ssl/tcpwrapped
| ssl-cert: Subject: commonName=tplinkwifi.net
| Subject Alternative Name: DNS:tplinkwifi.net
1900/tcp open  upnp           MiniUPnP 2.2.2 (UPnP 1.1)
MAC Address: 68:7F:F0:76:A7:CA (TP-Link Limited)
Aggressive OS guesses: OpenWrt 0.9 - 7.09 (Linux 2.4.30 - 2.4.34) (97%), DD-WRT v24-sp1 (Linux 2.4.36) (96%)
Network Distance: 1 hop
Service Info: OS: Linux; CPE: cpe:/o:linux:linux_kernel
```

### Fingerprinting & TTL Hints

- Nmap's `-O` compares TCP/IP stack quirks (TCP window size, IP ID sequence, DF bit, TCP options order, ICMP responses) against `nmap-os-db`. It requires at least **one open and one closed** TCP port for highest accuracy.
- **Quick TTL sanity check** (visible with `--reason` or `ping`):
  - `TTL ~64`: Linux, macOS, FreeBSD, F5 BIG-IP, many appliances.
  - `TTL ~128`: Windows Server / Workstation.
  - `TTL ~255`: Cisco IOS / IOS-XE / NX-OS, Juniper Junos, Solaris.
  - *(Subtract hops from `traceroute` to estimate initial TTL.)*

---

## 4. MAC Address & OUI Manufacturer Discovery

On a local Layer 2 broadcast domain, Nmap uses ARP requests instead of ICMP/TCP, bypassing host firewalls and returning hardware MAC addresses with IEEE OUI vendor lookups.

```bash
# Local L2 ARP discovery (fast, accurate MAC + OUI vendor)
nmap -sn 192.168.10.0/24

# List local interfaces, routes, and IPv4/IPv6 addresses seen by Nmap
nmap --iflist
```

- When run from a different routed subnet (L3), Nmap cannot see the target's MAC address; it will only show IP/hostname unless you scan from the same VLAN/broadcast domain.

---

## 5. Subnet Scanning & Output

Perform fast host discovery across routed subnets and export structured XML for downstream automation (`network-discovery`, `solarwinds-excel-visio-pipeline`).

```bash
# Fast host discovery: no port scan (-sn), no DNS (-n), ICMP Echo (-PE) + TCP SYN to 22,80,443
nmap -sn -n -PE -PS22,80,443 -T4 10.20.0.0/22 -oA subnet_discovery
```

### Timing Templates (`-T0` through `-T5`)

| Template | Name | Behavior & When to Use |
| :--- | :--- | :--- |
| `-T0` | Paranoid | Serializes probes with long delays; IDS evasion only (extremely slow). |
| `-T1` | Sneaky | Slow, serialized probes for IDS evasion; faster than `-T0`. |
| `-T2` | Polite | Slows down to use less bandwidth and avoid overloading fragile targets. |
| `-T3` | Normal | Default dynamic timing; balanced for general use. |
| `-T4` | Aggressive | Fast, assumes a reliable LAN/WAN; recommended for most modern networks. |
| `-T5` | Insane | Maximum speed; may drop/miss ports on congested or rate-limited links. |

### Output Formats

- **`-oA <basename>`**: Writes all three formats simultaneously: `.nmap` (human-readable), `.gnmap` (grepable), and `.xml` (structured).
- **`-oX <file.xml>`**: XML output only — ideal for parsing in Python (`xml.etree.ElementTree` / `python-libnmap`) or PowerShell (`[xml](Get-Content ...)`) to feed `network-discovery` or `solarwinds-excel-visio-pipeline`. Use `-oX -` to stream XML directly to `stdout`.
