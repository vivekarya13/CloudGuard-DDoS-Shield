#!/bin/bash
#
# DDoS Protection Firewall Configuration Script
# This script sets up iptables rules to protect against common DDoS attacks
#

# Check if running as root
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit 1
fi

# Get target IP and interface from command line
if [ $# -lt 2 ]; then
  echo "Usage: $0 <interface> <target_ip> [rate_limit] [time_window]"
  echo "Example: $0 eth0 192.168.1.10 1000 10"
  exit 1
fi

INTERFACE=$1
TARGET_IP=$2
RATE_LIMIT=${3:-10}
TIME_WINDOW=${4:-2}

echo "Setting up DDoS protection for $TARGET_IP on interface $INTERFACE"
echo "Rate limit: $RATE_LIMIT packets per $TIME_WINDOW seconds"

# Reset iptables
echo "Resetting iptables rules..."
iptables -F
iptables -X
iptables -t nat -F
iptables -t nat -X
iptables -t mangle -F
iptables -t mangle -X

# Set default policies
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT

# Create custom chains for DDoS protection
iptables -N DDOS_PROTECT
iptables -N RATE_LIMIT
iptables -N PORT_SCAN

# Apply protection to all incoming traffic to target IP
iptables -A INPUT -d $TARGET_IP -j DDOS_PROTECT

# Basic protection against SYN flood
echo "Setting up SYN flood protection..."
iptables -A DDOS_PROTECT -p tcp --syn -m limit --limit 1/s --limit-burst 3 -j ACCEPT
iptables -A DDOS_PROTECT -p tcp --syn -j DROP

# Protection against ICMP flood (ping flood)
echo "Setting up ICMP flood protection..."
iptables -A DDOS_PROTECT -p icmp --icmp-type echo-request -m limit --limit 1/s --limit-burst 4 -j ACCEPT
iptables -A DDOS_PROTECT -p icmp --icmp-type echo-request -j DROP

# Protection against port scanning
echo "Setting up port scan protection..."
iptables -A DDOS_PROTECT -p tcp --tcp-flags SYN,ACK,FIN,RST RST -m limit --limit 1/s --limit-burst 2 -j ACCEPT
iptables -A DDOS_PROTECT -p tcp --tcp-flags SYN,ACK,FIN,RST RST -j DROP

# Rate limiting per source IP
echo "Setting up rate limiting per source IP..."
iptables -A DDOS_PROTECT -m recent --name DDOS --set
iptables -A DDOS_PROTECT -m recent --name DDOS --update --seconds $TIME_WINDOW --hitcount $RATE_LIMIT -j DROP

# HTTP/HTTPS specific protection
echo "Setting up HTTP/HTTPS specific protection..."
iptables -A DDOS_PROTECT -p tcp --dport 80 -m limit --limit 20/minute --limit-burst 100 -j ACCEPT
iptables -A DDOS_PROTECT -p tcp --dport 443 -m limit --limit 20/minute --limit-burst 100 -j ACCEPT

# Drop invalid packets
echo "Setting up invalid packet filtering..."
iptables -A DDOS_PROTECT -m state --state INVALID -j DROP

# Allow established and related connections
iptables -A DDOS_PROTECT -m state --state ESTABLISHED,RELATED -j ACCEPT

# Special rule for DNS amplification protection (if target runs DNS)
echo "Setting up DNS amplification protection..."
iptables -A DDOS_PROTECT -p udp --dport 53 -m hashlimit \
  --hashlimit-name DNS_LIMIT \
  --hashlimit-mode srcip \
  --hashlimit-srcmask 24 \
  --hashlimit-above 30/minute \
  --hashlimit-burst 5 \
  --hashlimit-htable-size 32768 \
  --hashlimit-htable-max 32768 \
  --hashlimit-htable-expire 60000 \
  -j DROP

# Log dropped packets (optional - can generate lots of logs during attacks)
# iptables -A DDOS_PROTECT -j LOG --log-prefix "DDoS protection: " --log-level 7

# Final default rule - everything else is allowed
iptables -A DDOS_PROTECT -j ACCEPT

# Save the rules
echo "Saving iptables rules..."
if command -v iptables-save >/dev/null; then
  iptables-save > /etc/iptables/rules.v4 || \
  iptables-save > /etc/iptables.rules || \
  echo "Rules saved in memory only. Install iptables-persistent to save permanently."
else
  echo "iptables-save not found. Rules saved in memory only."
  echo "To save permanently, install iptables-persistent."
fi

echo "Done! DDoS protection is now active."
echo ""
echo "To test the protection, you can use tools like hping3 or ab (Apache Benchmark):"
echo "Example SYN flood test: sudo hping3 -S --flood -p 80 $TARGET_IP"
echo "Example HTTP flood test: ab -n 10000 -c 100 http://$TARGET_IP/"
echo ""
echo "To monitor traffic, use the included DDoS monitoring application."
