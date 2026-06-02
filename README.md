# 🛡️ Cybersecurity & Networking Portfolio — Handall Gutiérrez

A portfolio of my hands-on work in **defensive security (blue team)** and **network engineering**.
It includes SOC tooling, IOC detection and threat-intelligence dashboards, live traffic analysis,
and full enterprise network designs built in Cisco Packet Tracer.

🔗 **Live site:** https://Handall0375.github.io/Portafolio-de-proyectos-/
📍 Heredia, Costa Rica · Spanish (native) / English (B2+)

---

## 🧰 Tech Stack

| Area | Tools & techniques |
|------|--------------------|
| **Network Engineering** | VLANs & 802.1Q, Router-on-a-Stick, Subnetting, DHCP, DNS, NAT/PAT, VPN, Port Security, Cisco Packet Tracer |
| **Defensive Security** | IOC detection, Threat Intelligence (VirusTotal · Shodan), YARA-style scanning, Log analysis, Packet sniffing, SOC fundamentals |
| **Programming** | Python, Flask, Scapy, JavaScript, HTML/CSS, Java, REST APIs, Git, Linux |

---

## 📂 Projects

### 1. Enterprise Network Design & Segmentation
A complete enterprise-style network built in Cisco Packet Tracer, segmenting a `192.168.10.0/24`
base into four `/26` subnets. Implements VLAN segmentation with 802.1Q trunking, inter-VLAN routing
(Router-on-a-Stick), internal DNS, NAT/PAT, DHCP and basic port security — validated with ping,
tracert and nslookup. Includes a full technical report.
➡️ [`projects/enterprise-network`](projects/enterprise-network)

### 2. Home SOC Lite
A lightweight Security Operations Center toolkit (Python + Flask) that ingests logs, extracts and
classifies indicators of compromise, enriches them with VirusTotal threat intelligence, runs
YARA-style scans on file samples, and generates analyst-ready JSON/TXT reports.
➡️ [`projects/home-soc-lite`](projects/home-soc-lite)

### 3. IOC Detector 2.0
A real-time threat-detection dashboard (Python + Flask + Scapy) that analyzes IOCs from terminal
input and live logs, enriching IPs, domains and URLs with VirusTotal and Shodan (ASN, country, open
ports), with a Scapy-based ICMP sniffer and in-memory caching.
➡️ [`projects/ioc-detector`](projects/ioc-detector)

### 4. Live Traffic Monitor
A real-time network-traffic dashboard (Python + Scapy + Flask) that captures ICMP packets on the
wire, extracts source/destination/type, and streams them to an auto-refreshing web view.
➡️ [`projects/traffic-monitor`](projects/traffic-monitor)

### 5. Networking Labs
A collection of Cisco Packet Tracer labs: site-to-site VPN, LAN network services, DHCP
auto-addressing, an email server, inter-VLAN routing and NAT/PAT.
➡️ [`projects/networking-labs`](projects/networking-labs)

---

## ⚙️ Running the Python tools

The security tools use external APIs (VirusTotal, Shodan). **API keys are never hardcoded** — they
are read from environment variables. To run a tool:

```bash
pip install -r requirements.txt

# set your keys (see each project's .env.example)
export VT_API_KEY="your_virustotal_key"
export SHODAN_API_KEY="your_shodan_key"

python app.py        # or: python main.py
```

> 🔒 Real keys stay in a local `.env` file (ignored by Git via `.gitignore`). Only `.env.example`
> — with placeholder values — is committed.

---

## 📄 Résumé

My CV is included in this repository: [`CV_Handall_Gutierrez_Murillo.pdf`](CV_Handall_Gutierrez_Murillo.pdf)

---

## 🎓 Education & Certifications

- **VLA Academy** — Cybersecurity training program
- **Universidad Latina de Costa Rica** — Bachelor's in Interactive Technology & Digital Graphics
- Cisco **CCNA 1 & 2** · CompTIA **Security+** *(in progress)*

---

*Built with a dark "security console" theme. Open to opportunities in cybersecurity and network engineering.*
