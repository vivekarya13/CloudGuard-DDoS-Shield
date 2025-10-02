# CloudGuard — DDoS Shield

A cybersecurity project for real-time DDoS attack monitoring and mitigation using Python, Scapy, Tkinter dashboard, and automated iptables firewall management. Designed as a VM-friendly tool for hands-on lab testing and professional demonstrations.

## Features

- **Automated DDoS Detection & Mitigation:** Monitors traffic for SYN, UDP, ICMP, and other flood attacks in real time.
- **Threshold-Based Protection:** Dynamically blocks offending IPs based on configurable packet rate limits and time windows.
- **Live Traffic Dashboard:** Tkinter-powered GUI showing traffic statistics, top attackers, live graphs, recent packet logs, and blocked IPs.
- **Firewall Automation:** Sets up and manages iptables rules with granular controls for common DDoS and port scan patterns.
- **Attack Simulation Script:** Included `attacker.sh` for safe lab demonstration using hping3.

## Project Structure

| File                | Description                                                  |
|---------------------|--------------------------------------------------------------|
| `ddos_monitor.py`    | Main monitoring, detection, mitigation with dashboard GUI    |
| `ddos_monitor2.py`   | Alternative implementation of real-time dashboard            |
| `setup_firewall.sh`  | Bash script for iptables DDoS protection setup               |
| `attacker.sh`        | Bash script for launching flood attacks with hping3          |

