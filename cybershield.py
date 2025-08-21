import os
import socket
import struct
import numpy as np
from sklearn.ensemble import IsolationForest
from datetime import datetime
import time
import threading
import json
import logging
from collections import defaultdict
from flask import Flask, render_template, jsonify, app
import plotly.graph_objs as go
from plotly.subplots import make_subplots
import dash
from dash import dcc, html, dash_table
from dash.dependencies import Input, Output
import psutil

# Set up logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('netshield.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger('NetShield')


class BasicPacketSniffer:
    def __init__(self):
        self.setup_network()
        self.initialize_models()
        self.setup_data_structures()
        self.running = False
        self.start_time = time.time()

    def setup_network(self):
        """Configure network interface settings"""
        self.interface = self.get_default_interface()
        self.my_ip = self.get_local_ip()
        logger.info(f"Monitoring on interface: {self.interface}, IP: {self.my_ip}")

    def get_default_interface(self):
        """Get default network interface"""
        interfaces = psutil.net_if_addrs()
        for interface, addrs in interfaces.items():
            for addr in addrs:
                if addr.family == socket.AF_INET and not addr.address.startswith('127.'):
                    return interface
        return next(iter(interfaces), 'eth0')

    def get_local_ip(self):
        """Get local IP address"""
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('10.255.255.255', 1))
            ip = s.getsockname()[0]
        except Exception:
            ip = '127.0.0.1'
        finally:
            s.close()
        return ip

    def initialize_models(self):
        """Initialize machine learning models"""
        self.anomaly_detector = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42
        )
        dummy_data = np.random.rand(10, 5)
        self.anomaly_detector.fit(dummy_data)

    def setup_data_structures(self):
        """Initialize data storage"""
        self.packet_count = 0
        self.anomaly_count = 0
        self.network_stats = defaultdict(int)
        self.connection_stats = defaultdict(int)
        self.realtime_data = {
            'timestamps': [],
            'packet_rates': [],
            'anomaly_scores': []
        }

    def start_sniffing(self):
        """Start packet capture"""
        if self.running:
            return

        self.running = True
        self.sniffer_thread = threading.Thread(
            target=self.raw_socket_capture,
            daemon=True
        )
        self.sniffer_thread.start()
        logger.info("Started network monitoring")

    def stop_sniffing(self):
        """Stop packet capture"""
        self.running = False
        logger.info("Stopped network monitoring")

    def raw_socket_capture(self):
        """Basic packet capture using raw sockets"""
        try:
            # Create raw socket
            sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            sniffer.bind((self.my_ip, 0))
            sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

            while self.running:
                try:
                    # Capture packet
                    packet = sniffer.recvfrom(65535)
                    self.packet_count += 1
                    self.process_packet(packet[0])

                    # Update rates
                    now = datetime.now().strftime("%H:%M:%S")
                    self.realtime_data['timestamps'].append(now)
                    if len(self.realtime_data['timestamps']) > 60:
                        self.realtime_data['timestamps'].pop(0)

                    elapsed = time.time() - self.start_time
                    current_rate = self.packet_count / elapsed if elapsed > 0 else 0
                    self.realtime_data['packet_rates'].append(current_rate)
                    if len(self.realtime_data['packet_rates']) > 60:
                        self.realtime_data['packet_rates'].pop(0)

                except socket.error as e:
                    logger.error(f"Socket error: {e}")
                    time.sleep(1)

        finally:
            sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            sniffer.close()

    def process_packet(self, packet):
        """Basic packet processing"""
        # Extract IP header (first 20 bytes)
        ip_header = packet[0:20]
        iph = struct.unpack('!BBHHHBBH4s4s', ip_header)

        version_ihl = iph[0]
        version = version_ihl >> 4
        ihl = version_ihl & 0xF
        iph_length = ihl * 4
        ttl = iph[5]
        protocol = iph[6]
        src_addr = socket.inet_ntoa(iph[8])
        dst_addr = socket.inet_ntoa(iph[9])

        # Store basic info
        self.network_stats['total_packets'] += 1
        self.connection_stats[(src_addr, dst_addr)] += 1

        # Protocol detection
        if protocol == 6:  # TCP
            self.network_stats['tcp_packets'] += 1
            tcp_header = packet[iph_length:iph_length + 20]
            tcph = struct.unpack('!HHLLBBHHH', tcp_header)
            dst_port = tcph[1]
            self.network_stats[f"port_{dst_port}"] += 1
        elif protocol == 17:  # UDP
            self.network_stats['udp_packets'] += 1
            udp_header = packet[iph_length:iph_length + 8]
            udph = struct.unpack('!HHHH', udp_header)
            dst_port = udph[1]
            self.network_stats[f"port_{dst_port}"] += 1
        else:
            self.network_stats['other_packets'] += 1


# [Rest of the implementation remains the same as previous example]
# (Flask/Dash setup, dashboard components, etc.)

if __name__ == '__main__':
    # Make sure we're running with admin privileges
    if os.geteuid() != 0:
        logger.error("This program requires root privileges to sniff network traffic")
        exit(1)

    sniffer = BasicPacketSniffer()
    sniffer.start_sniffing()

    # Start web interface
    app.run(host='0.0.0.0', port=5000)