#!/usr/bin/env python3
"""
DDoS Monitoring and Protection System
A traffic monitoring tool with firewall capabilities for Metasploitable 2
"""

import os
import time
import datetime
import threading
import argparse
from collections import defaultdict, deque
import subprocess
import socket
import struct
import matplotlib.pyplot as plt
import matplotlib.animation as animation
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
import tkinter as tk
from tkinter import ttk
import pandas as pd

class PacketMonitor:
    def __init__(self, interface, target_ip, rate_limit=1000, time_window=10):
        self.interface = interface
        self.target_ip = target_ip
        self.rate_limit = rate_limit
        self.time_window = time_window
        
        # Storage for packet data
        self.packet_logs = []
        self.packet_count_by_type = defaultdict(int)
        self.packet_count_by_source = defaultdict(int)
        self.blocked_ips = set()
        
        # Rate limiting data structures
        self.ip_packet_counters = defaultdict(lambda: deque(maxlen=self.rate_limit))
        
        # For real-time graphing
        self.timestamps = []
        self.packet_rates = []
        self.packet_types = defaultdict(list)
        
        # Setup tcpdump command
        self.tcpdump_cmd = [
            'sudo', 'tcpdump', 
            '-i', self.interface, 
            f'host {self.target_ip}',
            '-n',   # Don't resolve hostnames
            '-e',   # Include link-level header
            '-l',   # Line-buffered output
            '-x'    # Print packet data in hex
        ]
        
        # Initialize firewall
        self.setup_firewall()
        
    def setup_firewall(self):
        """Initialize iptables rules for protection"""
        try:
            # Flush existing rules
            subprocess.run(['sudo', 'iptables', '-F'], check=True)
            
            # Set default policies
            subprocess.run(['sudo', 'iptables', '-P', 'INPUT', 'ACCEPT'], check=True)
            subprocess.run(['sudo', 'iptables', '-P', 'FORWARD', 'ACCEPT'], check=True)
            subprocess.run(['sudo', 'iptables', '-P', 'OUTPUT', 'ACCEPT'], check=True)
            
            # Create a chain for rate limiting
            subprocess.run(['sudo', 'iptables', '-N', 'RATE_LIMIT'], check=True)
            
            print("[+] Firewall initialized successfully")
        except subprocess.CalledProcessError as e:
            print(f"[!] Error setting up firewall: {e}")
            
    def block_ip(self, ip_address):
        """Add an IP to the block list"""
        if ip_address in self.blocked_ips:
            return
            
        try:
            # Block the IP address
            subprocess.run([
                'sudo', 'iptables', '-A', 'INPUT', 
                '-s', ip_address, 
                '-j', 'DROP'
            ], check=True)
            
            self.blocked_ips.add(ip_address)
            print(f"[!] Blocked IP {ip_address} due to rate limiting violation")
            
            # Log the blocking event
            timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            log_entry = {
                'timestamp': timestamp,
                'source_ip': ip_address,
                'action': 'BLOCKED',
                'reason': f'Rate limit exceeded ({self.rate_limit} packets in {self.time_window}s)'
            }
            self.packet_logs.append(log_entry)
            
        except subprocess.CalledProcessError as e:
            print(f"[!] Error blocking IP {ip_address}: {e}")
    
    def unblock_ip(self, ip_address):
        """Remove an IP from the block list"""
        if ip_address not in self.blocked_ips:
            return
            
        try:
            # Unblock the IP address
            subprocess.run([
                'sudo', 'iptables', '-D', 'INPUT', 
                '-s', ip_address, 
                '-j', 'DROP'
            ], check=True)
            
            self.blocked_ips.remove(ip_address)
            print(f"[+] Unblocked IP {ip_address}")
            
        except subprocess.CalledProcessError as e:
            print(f"[!] Error unblocking IP {ip_address}: {e}")
    
    def check_rate_limit(self, ip_address):
        """Check if an IP has exceeded the rate limit"""
        ip_queue = self.ip_packet_counters[ip_address]
        
        # Add current timestamp
        current_time = time.time()
        ip_queue.append(current_time)
        
        # Check if we have enough packets to analyze
        if len(ip_queue) < self.rate_limit:
            return False
            
        # Check if the oldest packet is within our time window
        oldest_packet_time = ip_queue[0]
        time_diff = current_time - oldest_packet_time
        
        if time_diff <= self.time_window and len(ip_queue) >= self.rate_limit:
            return True
        
        return False
    
    def parse_packet(self, packet_data):
    #"""Parse raw packet data to extract information"""
        packet_info = {}
        try:
            parts = packet_data.split()
            if len(parts) < 5:
                return None

            packet_info['timestamp'] = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]

        # Look for '>' to find source and destination
            for i, part in enumerate(parts):
                if part == '>':
                    if i > 0 and (i + 1) < len(parts):
                        src_str = parts[i - 1]
                        dst_str = parts[i + 1].rstrip(':')  # Remove trailing colon

                    # Extract source IP (handle port if present)
                        src_parts = src_str.split('.')
                        if len(src_parts) >= 4:
                            src_ip = '.'.join(src_parts[:4])  # First four parts are IP
                        else:
                            src_ip = src_str  # Fallback if no port
                        packet_info['source_ip'] = src_ip

                    # Extract destination IP
                        dst_parts = dst_str.split('.')
                        if len(dst_parts) >= 4:
                            dst_ip = '.'.join(dst_parts[:4])
                        else:
                            dst_ip = dst_str
                        packet_info['dest_ip'] = dst_ip

                    # Determine protocol from subsequent parts
                        protocol = 'UNKNOWN'
                        for j in range(i + 2, len(parts)):
                            part_lower = parts[j].lower().rstrip(':')
                            if 'icmp' in part_lower:
                                protocol = 'ICMP'
                                break
                            elif 'tcp' in part_lower:
                                protocol = 'TCP'
                            # Check for SYN flag
                                if any('[S]' in p for p in parts[j:]):
                                    protocol = 'TCP SYN'
                                break
                            elif 'udp' in part_lower:
                                protocol = 'UDP'
                                break
                            elif 'http' in part_lower:
                                protocol = 'HTTP'
                                break
                            elif 'https' in part_lower:
                                protocol = 'HTTPS'
                                break
                            elif 'dns' in part_lower:
                                protocol = 'DNS'
                                break
                            elif 'ssh' in part_lower:
                                protocol = 'SSH'
                                break
                        packet_info['protocol'] = protocol

                    # Extract packet size
                        for k, p in enumerate(parts):
                            if p == 'length':
                                try:
                                    packet_info['size'] = int(parts[k + 1].strip(':'))
                                except (ValueError, IndexError):
                                    packet_info['size'] = 0
                                break
                        break  # Process first occurrence of '>' only

            return packet_info
        except Exception as e:
            print(f"Error parsing packet: {e}")
            return None
        
    def start_monitoring(self):
        """Start capturing and monitoring packets"""
        try:
            # Start tcpdump process
            process = subprocess.Popen(
                self.tcpdump_cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                bufsize=1
            )
            
            print(f"[+] Started monitoring on {self.interface} for traffic to/from {self.target_ip}")
            
            # Process output
            for line in process.stdout:
                if not line.strip():
                    continue
                    
                packet_info = self.parse_packet(line)
                if packet_info:
                    self._process_packet(packet_info)
                    
        except KeyboardInterrupt:
            print("\n[+] Stopping packet capture...")
        except Exception as e:
            print(f"[!] Error in monitoring: {e}")
            
    def _process_packet(self, packet_info):
        """Process a parsed packet and update stats"""
        # Add to logs
        self.packet_logs.append(packet_info)
        
        # Update statistics
        if 'protocol' in packet_info:
            self.packet_count_by_type[packet_info['protocol']] += 1
            
        if 'source_ip' in packet_info:
            src_ip = packet_info['source_ip']
            self.packet_count_by_source[src_ip] += 1
            
            # Check rate limiting only if this IP is sending to our target
            if 'dest_ip' in packet_info and packet_info['dest_ip'] == self.target_ip:
                if self.check_rate_limit(src_ip):
                    self.block_ip(src_ip)
        
        # Add timestamp for plotting
        now = time.time()
        self.timestamps.append(now)
        
        # Clean old timestamps (keep last 300 seconds)
        cutoff = now - 300
        while self.timestamps and self.timestamps[0] < cutoff:
            self.timestamps.pop(0)
            if self.packet_rates:
                self.packet_rates.pop(0)
                
        # Calculate packet rate (packets per second)
        if len(self.timestamps) > 1:
            time_diff = self.timestamps[-1] - self.timestamps[0]
            if time_diff > 0:
                rate = len(self.timestamps) / time_diff
                self.packet_rates.append(rate)
            else:
                self.packet_rates.append(0)
        else:
            self.packet_rates.append(0)
            
        # Update protocol specific rates
        if 'protocol' in packet_info:
            protocol = packet_info['protocol']
            self.packet_types[protocol].append(now)
            
            # Clean old protocol timestamps
            while self.packet_types[protocol] and self.packet_types[protocol][0] < cutoff:
                self.packet_types[protocol].pop(0)
                
    def get_top_sources(self, limit=5):
        """Get the top packet sources by count"""
        sorted_sources = sorted(
            self.packet_count_by_source.items(),
            key=lambda x: x[1],
            reverse=True
        )
        return sorted_sources[:limit]
        
    def get_packet_type_distribution(self):
        """Get distribution of packet types"""
        return dict(self.packet_count_by_type)
        
    def get_packet_logs(self, limit=100):
        """Get recent packet logs"""
        return self.packet_logs[-limit:]
        
    def get_blocked_ips(self):
        """Get list of currently blocked IPs"""
        return list(self.blocked_ips)
        
class MonitoringApp:
    def __init__(self, root, monitor):
        self.root = root
        self.monitor = monitor
        self.root.title("DDoS Monitoring and Protection System")
        self.root.geometry("1000x800")
        
        # Create tabs for different views
        self.tab_control = ttk.Notebook(root)
        
        # Dashboard tab
        self.dashboard_tab = ttk.Frame(self.tab_control)
        self.tab_control.add(self.dashboard_tab, text="Dashboard")
        
        # Packet log tab
        self.logs_tab = ttk.Frame(self.tab_control)
        self.tab_control.add(self.logs_tab, text="Packet Logs")
        
        # Blocked IPs tab
        self.blocked_tab = ttk.Frame(self.tab_control)
        self.tab_control.add(self.blocked_tab, text="Blocked IPs")
        
        # Firewall tab
        self.firewall_tab = ttk.Frame(self.tab_control)
        self.tab_control.add(self.firewall_tab, text="Firewall Rules")
        
        self.tab_control.pack(expand=1, fill="both")
        
        # Setup dashboard
        self.setup_dashboard()
        
        # Setup logs view
        self.setup_logs_view()
        
        # Setup blocked IPs view
        self.setup_blocked_view()
        
        # Setup firewall view
        self.setup_firewall_view()
        
        # Start update loop
        self.update_data()
        
    def setup_dashboard(self):
        """Create the dashboard view with graphs"""
        # Create frames for organizing content
        left_frame = ttk.Frame(self.dashboard_tab)
        left_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        right_frame = ttk.Frame(self.dashboard_tab)
        right_frame.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        # Traffic rate graph (top left)
        self.fig1 = plt.Figure(figsize=(6, 4), dpi=100)
        self.ax1 = self.fig1.add_subplot(111)
        self.line1, = self.ax1.plot([], [], 'b-')
        self.ax1.set_title('Packet Rate (packets/second)')
        self.ax1.set_xlabel('Time (seconds)')
        self.ax1.set_ylabel('Packets/second')
        self.ax1.grid(True)
        
        canvas1 = FigureCanvasTkAgg(self.fig1, left_frame)
        canvas1.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Packet type distribution (top right)
        self.fig2 = plt.Figure(figsize=(6, 4), dpi=100)
        self.ax2 = self.fig2.add_subplot(111)
        self.ax2.set_title('Packet Type Distribution')
        
        canvas2 = FigureCanvasTkAgg(self.fig2, right_frame)
        canvas2.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Top sources (bottom left)
        source_frame = ttk.LabelFrame(left_frame, text="Top Sources")
        source_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.source_tree = ttk.Treeview(source_frame, columns=('IP', 'Count', 'Status'), show='headings')
        self.source_tree.heading('IP', text='Source IP')
        self.source_tree.heading('Count', text='Packet Count')
        self.source_tree.heading('Status', text='Status')
        
        self.source_tree.column('IP', width=150)
        self.source_tree.column('Count', width=100)
        self.source_tree.column('Status', width=100)
        
        self.source_tree.pack(fill=tk.BOTH, expand=True)
        
        # Current stats (bottom right)
        stats_frame = ttk.LabelFrame(right_frame, text="Statistics")
        stats_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Stats labels
        ttk.Label(stats_frame, text="Total Packets:").grid(row=0, column=0, sticky=tk.W, padx=5, pady=2)
        self.total_packets_label = ttk.Label(stats_frame, text="0")
        self.total_packets_label.grid(row=0, column=1, sticky=tk.W, padx=5, pady=2)
        
        ttk.Label(stats_frame, text="Packets/sec:").grid(row=1, column=0, sticky=tk.W, padx=5, pady=2)
        self.packet_rate_label = ttk.Label(stats_frame, text="0")
        self.packet_rate_label.grid(row=1, column=1, sticky=tk.W, padx=5, pady=2)
        
        ttk.Label(stats_frame, text="Blocked IPs:").grid(row=2, column=0, sticky=tk.W, padx=5, pady=2)
        self.blocked_ips_label = ttk.Label(stats_frame, text="0")
        self.blocked_ips_label.grid(row=2, column=1, sticky=tk.W, padx=5, pady=2)
        
        ttk.Label(stats_frame, text="Target IP:").grid(row=3, column=0, sticky=tk.W, padx=5, pady=2)
        self.target_ip_label = ttk.Label(stats_frame, text=self.monitor.target_ip)
        self.target_ip_label.grid(row=3, column=1, sticky=tk.W, padx=5, pady=2)
        
        ttk.Label(stats_frame, text="Interface:").grid(row=4, column=0, sticky=tk.W, padx=5, pady=2)
        self.interface_label = ttk.Label(stats_frame, text=self.monitor.interface)
        self.interface_label.grid(row=4, column=1, sticky=tk.W, padx=5, pady=2)
        
        # Protocol distribution graph (additional graph)
        self.fig3 = plt.Figure(figsize=(6, 4), dpi=100)
        self.ax3 = self.fig3.add_subplot(111)
        self.ax3.set_title('Protocol Traffic Over Time')
        self.ax3.set_xlabel('Time (seconds)')
        self.ax3.set_ylabel('Packets')
        self.ax3.grid(True)
        
        canvas3 = FigureCanvasTkAgg(self.fig3, right_frame)
        canvas3.get_tk_widget().pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
    def setup_logs_view(self):
        """Create the packet logs view"""
        frame = ttk.Frame(self.logs_tab)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Create treeview for logs
        columns = ('Timestamp', 'Source IP', 'Destination IP', 'Protocol', 'Size')
        self.log_tree = ttk.Treeview(frame, columns=columns, show='headings')
        
        for col in columns:
            self.log_tree.heading(col, text=col)
            self.log_tree.column(col, width=100)
            
        self.log_tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)
        
        # Add scrollbar
        scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.log_tree.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.log_tree.configure(yscrollcommand=scrollbar.set)
        
        # Control panel
        control_frame = ttk.Frame(self.logs_tab)
        control_frame.pack(fill=tk.X, padx=10, pady=5)
        
        # Filter options
        ttk.Label(control_frame, text="Filter by protocol:").pack(side=tk.LEFT, padx=5)
        self.protocol_filter = ttk.Combobox(control_frame, values=['All', 'TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'DNS'])
        self.protocol_filter.pack(side=tk.LEFT, padx=5)
        self.protocol_filter.current(0)
        
        ttk.Label(control_frame, text="Filter by IP:").pack(side=tk.LEFT, padx=5)
        self.ip_filter = ttk.Entry(control_frame, width=15)
        self.ip_filter.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(control_frame, text="Apply Filters", command=self.update_logs).pack(side=tk.LEFT, padx=5)
        ttk.Button(control_frame, text="Clear Filters", command=self.clear_filters).pack(side=tk.LEFT, padx=5)
        
    def setup_blocked_view(self):
        """Create the blocked IPs view"""
        frame = ttk.Frame(self.blocked_tab)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Create treeview for blocked IPs
        columns = ('IP Address', 'Blocked Time', 'Packet Count', 'Actions')
        self.blocked_tree = ttk.Treeview(frame, columns=columns, show='headings')
        
        for col in columns:
            self.blocked_tree.heading(col, text=col)
            
        self.blocked_tree.column('IP Address', width=150)
        self.blocked_tree.column('Blocked Time', width=150)
        self.blocked_tree.column('Packet Count', width=100)
        self.blocked_tree.column('Actions', width=100)
            
        self.blocked_tree.pack(fill=tk.BOTH, expand=True, side=tk.LEFT)
        
        # Add scrollbar
        scrollbar = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.blocked_tree.yview)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.blocked_tree.configure(yscrollcommand=scrollbar.set)
        
        # Control panel for manual blocking
        control_frame = ttk.Frame(self.blocked_tab)
        control_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Label(control_frame, text="IP Address:").pack(side=tk.LEFT, padx=5)
        self.block_ip_entry = ttk.Entry(control_frame, width=15)
        self.block_ip_entry.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(control_frame, text="Block IP", command=self.manual_block_ip).pack(side=tk.LEFT, padx=5)
        
        # Bind double-click to unblock
        self.blocked_tree.bind("<Double-1>", self.unblock_selected_ip)
        
    def setup_firewall_view(self):
        """Create the firewall rules view"""
        frame = ttk.Frame(self.firewall_tab)
        frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        # Show current firewall rules
        ttk.Label(frame, text="Current Firewall Rules:").pack(anchor=tk.W, padx=5, pady=5)
        
        # Text widget to display rules
        self.firewall_text = tk.Text(frame, height=20, width=80)
        self.firewall_text.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Control panel for firewall settings
        control_frame = ttk.Frame(self.firewall_tab)
        control_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Label(control_frame, text="Rate Limit (packets):").pack(side=tk.LEFT, padx=5)
        self.rate_limit_entry = ttk.Entry(control_frame, width=5)
        self.rate_limit_entry.insert(0, str(self.monitor.rate_limit))
        self.rate_limit_entry.pack(side=tk.LEFT, padx=5)
        
        ttk.Label(control_frame, text="Time Window (seconds):").pack(side=tk.LEFT, padx=5)
        self.time_window_entry = ttk.Entry(control_frame, width=5)
        self.time_window_entry.insert(0, str(self.monitor.time_window))
        self.time_window_entry.pack(side=tk.LEFT, padx=5)
        
        ttk.Button(control_frame, text="Update Settings", command=self.update_rate_limit).pack(side=tk.LEFT, padx=5)
        ttk.Button(control_frame, text="Refresh Rules", command=self.update_firewall_rules).pack(side=tk.LEFT, padx=5)
        
    def update_data(self):
        """Update all data displays"""
        self.update_dashboard_graphs()
        self.update_top_sources()
        self.update_stats()
        self.update_logs()
        self.update_blocked_ips()
        self.update_firewall_rules()
        
        # Schedule next update
        self.root.after(1000, self.update_data)
        
    def update_dashboard_graphs(self):
        """Update the dashboard graphs"""
        # Update packet rate graph
        timestamps = self.monitor.timestamps
        if timestamps:
            # Convert to relative time (seconds ago)
            now = time.time()
            rel_times = [t - now for t in timestamps]
            
            # Update line graph
            self.line1.set_xdata(rel_times)
            self.line1.set_ydata(self.monitor.packet_rates)
            
            # Adjust limits
            if rel_times:
                self.ax1.set_xlim(min(rel_times), max(rel_times) + 1)
                
            if self.monitor.packet_rates:
                max_rate = max(self.monitor.packet_rates) * 1.1
                self.ax1.set_ylim(0, max(1, max_rate))
                
            self.fig1.canvas.draw_idle()
            
        # Update packet type distribution pie chart
        packet_types = self.monitor.get_packet_type_distribution()
        if packet_types:
            self.ax2.clear()
            self.ax2.set_title('Packet Type Distribution')
            
            labels = list(packet_types.keys())
            sizes = list(packet_types.values())
            
            # Only include non-zero values
            non_zero = [(l, s) for l, s in zip(labels, sizes) if s > 0]
            if non_zero:
                labels, sizes = zip(*non_zero)
                self.ax2.pie(sizes, labels=labels, autopct='%1.1f%%', startangle=90)
                self.ax2.axis('equal')
                
            self.fig2.canvas.draw_idle()
            
        # Update protocol traffic over time
        self.ax3.clear()
        self.ax3.set_title('Protocol Traffic Over Time')
        self.ax3.set_xlabel('Time (seconds)')
        self.ax3.set_ylabel('Packets')
        
        now = time.time()
        for protocol, timestamps in self.monitor.packet_types.items():
            if timestamps:
                # Create histogram data - count packets in 5-second bins
                bins = 30  # 30 bins over 150 seconds = 5 sec per bin
                bin_counts, _ = np.histogram(
                    timestamps, 
                    bins=bins,
                    range=(now-150, now)
                )
                bin_edges = np.linspace(-150, 0, bins+1)[:-1]  # Convert to relative time
                
                self.ax3.plot(bin_edges, bin_counts, label=protocol)
                
        self.ax3.grid(True)
        self.ax3.legend()
        self.fig3.canvas.draw_idle()
        
    def update_top_sources(self):
        """Update the top sources treeview"""
        # Clear existing entries
        for item in self.source_tree.get_children():
            self.source_tree.delete(item)
            
        # Get top sources
        top_sources = self.monitor.get_top_sources(10)
        
        # Add to treeview
        for ip, count in top_sources:
            status = "BLOCKED" if ip in self.monitor.blocked_ips else "ALLOWED"
            self.source_tree.insert('', tk.END, values=(ip, count, status))
            
    def update_stats(self):
        """Update the statistics labels"""
        total_packets = sum(self.monitor.packet_count_by_type.values())
        self.total_packets_label.config(text=str(total_packets))
        
        # Calculate current packet rate
        if self.monitor.packet_rates:
            current_rate = self.monitor.packet_rates[-1]
            self.packet_rate_label.config(text=f"{current_rate:.2f}")
        else:
            self.packet_rate_label.config(text="0")
            
        # Update blocked IPs count
        blocked_count = len(self.monitor.blocked_ips)
        self.blocked_ips_label.config(text=str(blocked_count))
        
    def update_logs(self):
        """Update the packet logs view"""
        # Clear existing entries
        for item in self.log_tree.get_children():
            self.log_tree.delete(item)
            
        # Get logs
        logs = self.monitor.get_packet_logs(1000)
        
        # Apply filters
        protocol_filter = self.protocol_filter.get()
        ip_filter = self.ip_filter.get().strip()
        
        filtered_logs = []
        for log in logs:
            # Check protocol filter
            if protocol_filter != 'All' and log.get('protocol') != protocol_filter:
                continue
                
            # Check IP filter
            if ip_filter and ip_filter not in log.get('source_ip', '') and ip_filter not in log.get('dest_ip', ''):
                continue
                
            filtered_logs.append(log)
            
        # Display logs (most recent first)
        for log in reversed(filtered_logs[-100:]):  # Limit to 100 entries for performance
            values = (
                log.get('timestamp', ''),
                log.get('source_ip', ''),
                log.get('dest_ip', ''),
                log.get('protocol', ''),
                log.get('size', '')
            )
            self.log_tree.insert('', tk.END, values=values)
            
    def clear_filters(self):
        """Clear all filters in the logs view"""
        self.protocol_filter.current(0)
        self.ip_filter.delete(0, tk.END)
        self.update_logs()
        
    def update_blocked_ips(self):
        """Update the blocked IPs view"""
        # Clear existing entries
        for item in self.blocked_tree.get_children():
            self.blocked_tree.delete(item)
            
        # Add blocked IPs to the tree
        for ip in self.monitor.blocked_ips:
            timestamp = "Unknown"
            
            # Find timestamp when this IP was blocked
            for log in reversed(self.monitor.packet_logs):
                if log.get('action') == 'BLOCKED' and log.get('source_ip') == ip:
                    timestamp = log.get('timestamp')
                    break
                    
            count = self.monitor.packet_count_by_source.get(ip, 0)
            self.blocked_tree.insert('', tk.END, values=(ip, timestamp, count, "Unblock"))
            
    def manual_block_ip(self):
        """Manually block an IP address"""
        ip = self.block_ip_entry.get().strip()
        if not ip:
            return
            
        # Validate IP format (simple check)
        if not self.is_valid_ip(ip):
            messagebox.showerror("Invalid IP", "Please enter a valid IP address")
            return
            
        # Block the IP
        self.monitor.block_ip(ip)
        
        # Clear the entry
        self.block_ip_entry.delete(0, tk.END)
        
        # Update the display
        self.update_blocked_ips()
        
    def is_valid_ip(self, ip):
        """Simple validation for IP address format"""
        parts = ip.split('.')
        if len(parts) != 4:
            return False
            
        for part in parts:
            try:
                num = int(part)
                if num < 0 or num > 255:
                    return False
            except ValueError:
                return False
                
        return True
        
    def unblock_selected_ip(self, event):
        """Unblock the selected IP address on double-click"""
        selected_item = self.blocked_tree.selection()
        if not selected_item:
            return
            
        # Get the IP address
        item = self.blocked_tree.item(selected_item[0])
        ip = item['values'][0]
        
        # Confirm unblock
        if messagebox.askyesno("Confirm Unblock", f"Unblock IP {ip}?"):
            self.monitor.unblock_ip(ip)
            self.update_blocked_ips()
            
    def update_firewall_rules(self):
        """Update the firewall rules display"""
        self.firewall_text.delete(1.0, tk.END)
        
        # Run iptables -L to get current rules
        try:
            process = subprocess.run(
                ['sudo', 'iptables', '-L', '-v', '-n'],
                capture_output=True,
                text=True,
                check=True
            )
            
            self.firewall_text.insert(tk.END, process.stdout)
        except subprocess.CalledProcessError as e:
            self.firewall_text.insert(tk.END, f"Error fetching firewall rules: {e}\n")
            if e.stderr:
                self.firewall_text.insert(tk.END, e.stderr)
                
    def update_rate_limit(self):
        """Update the rate limit settings"""
        try:
            rate_limit = int(self.rate_limit_entry.get())
            time_window = int(self.time_window_entry.get())
            
            if rate_limit <= 0 or time_window <= 0:
                messagebox.showerror("Invalid Input", "Values must be positive integers")
                return
                
            # Update monitor settings
            self.monitor.rate_limit = rate_limit
            self.monitor.time_window = time_window
            
            messagebox.showinfo("Settings Updated", "Rate limit settings have been updated")
            
        except ValueError:
            messagebox.showerror("Invalid Input", "Please enter valid numbers")
            
def main():
    # Parse command line arguments
    parser = argparse.ArgumentParser(description='DDoS Monitoring and Protection System')
    parser.add_argument('-i', '--interface', required=True, help='Network interface to monitor')
    parser.add_argument('-t', '--target', required=True, help='Target IP to monitor')
    parser.add_argument('-r', '--rate-limit', type=int, default=1000, 
                        help='Rate limit (packets per time window)')
    parser.add_argument('-w', '--time-window', type=int, default=10,
                        help='Time window for rate limiting in seconds')
    args = parser.parse_args()
    
    # Check if running as root
    if os.geteuid() != 0:
        print("[!] This program must be run as root to capture packets and configure firewall")
        sys.exit(1)
        
    # Create monitor in a separate thread
    monitor = PacketMonitor(
        interface=args.interface,
        target_ip=args.target,
        rate_limit=args.rate_limit,
        time_window=args.time_window
    )
    
    # Start packet monitoring in a separate thread
    monitor_thread = threading.Thread(target=monitor.start_monitoring, daemon=True)
    monitor_thread.start()
    
    # Start the GUI
    root = tk.Tk()
    app = MonitoringApp(root, monitor)
    root.protocol("WM_DELETE_WINDOW", lambda: on_closing(root))
    root.mainloop()
    
def on_closing(root):
    """Clean up when closing the application"""
    print("[+] Cleaning up and exiting...")
    root.destroy()
    sys.exit(0)
    
if __name__ == "__main__":
    # Make sure numpy is imported for histogram functionality
    try:
        import numpy as np
    except ImportError:
        print("[!] Error: NumPy is required for this program")
        print("[!] Install with: pip install numpy")
        sys.exit(1)
        
    import sys  # Import sys for exit function
    from tkinter import messagebox  # Import messagebox for dialog boxes
    
    main()
