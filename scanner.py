#!/usr/bin/env python3
"""
Port Scanner Application
"""

import socket
import threading
import time
import requests
import json
import logging
import os
import psutil
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

class PortScanner:
    def __init__(self):
        self.setup_logging()
        self.load_config()
        self.hostname = socket.gethostname()
        self.host_ip = self.get_host_ip()
        
    def setup_logging(self):
        """Setup logging configuration"""
        log_level = os.getenv('LOG_LEVEL', 'INFO').upper()
        log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        
        logging.basicConfig(
            level=getattr(logging, log_level),
            format=log_format,
            handlers=[
                logging.StreamHandler(),
                logging.FileHandler('scanner.log')
            ]
        )
        self.logger = logging.getLogger('PortScanner')
        self.logger.info("Port Scanner initialized")
        
    def load_config(self):
        """Load configuration from environment variables"""
        self.receiver_url = os.getenv('RECEIVER_URL', 'http://localhost:5000/scan-results')
        self.scan_interval = int(os.getenv('SCAN_INTERVAL', '300'))  # 5 minutes default
        self.tcp_port_range = self.parse_port_range(os.getenv('TCP_PORT_RANGE', '1-1024'))
        self.udp_port_range = self.parse_port_range(os.getenv('UDP_PORT_RANGE', '53,67,68,123,161'))
        self.max_threads = int(os.getenv('MAX_THREADS', '100'))
        self.timeout = float(os.getenv('SOCKET_TIMEOUT', '1.0'))
        
        # Target endpoints to scan (can be multiple IPs/hostnames)
        target_hosts = os.getenv('TARGET_HOSTS', 'localhost')
        self.target_hosts = [host.strip() for host in target_hosts.split(',')]
        
        self.logger.info(f"Scanner configured - Receiver: {self.receiver_url}, Targets: {self.target_hosts}")
    
    def parse_port_range(self, port_string):
        """Parse port range string into list of ports"""
        ports = []
        for part in port_string.split(','):
            if '-' in part:
                start, end = map(int, part.split('-'))
                ports.extend(range(start, end + 1))
            else:
                ports.append(int(part))
        return ports
    
    def get_host_ip(self):
        """Get the primary IP address of the host"""
        try:
            # Connect to a remote address to determine local IP
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(("8.8.8.8", 80))
                return s.getsockname()[0]
        except Exception:
            return "127.0.0.1"
    
    def scan_tcp_port(self, target_host, port):
        """Scan a single TCP port on target host"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                result = sock.connect_ex((target_host, port))
                if result == 0:
                    return port
        except Exception as e:
            self.logger.debug(f"TCP port {port} scan error on {target_host}: {e}")
        return None
    
    def scan_udp_port(self, target_host, port):
        """Scan a single UDP port on target host"""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.timeout)
                # Send empty packet to check if port is open
                sock.sendto(b'', (target_host, port))
                try:
                    sock.recvfrom(1024)
                    # Got a response - port is definitely open
                    return port
                except socket.timeout:
                    # Timeout usually means port is closed/filtered for UDP
                    # Only return as open for localhost (where we can detect better)
                    if target_host in ['localhost', '127.0.0.1']:
                        return port
                    return None
        except Exception as e:
            self.logger.debug(f"UDP port {port} scan error on {target_host}: {e}")
        return None
    
    def get_process_info(self, port, protocol):
        """Get process information for a specific port"""
        try:
            connections = psutil.net_connections(kind='inet')
            for conn in connections:
                if conn.laddr.port == port and conn.type.name.lower() == protocol.lower():
                    if conn.pid:
                        try:
                            process = psutil.Process(conn.pid)
                            return {
                                'pid': conn.pid,
                                'name': process.name(),
                                'cmdline': ' '.join(process.cmdline()[:3])  # Limit cmdline length
                            }
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            pass
        except Exception as e:
            self.logger.debug(f"Error getting process info for {protocol} port {port}: {e}")
        return None
    
    def scan_ports(self):
        """Scan all configured ports on all target hosts"""
        self.logger.info(f"Starting port scan on targets: {self.target_hosts}")
        all_results = {}
        
        for target_host in self.target_hosts:
            self.logger.info(f"Scanning {target_host}")
            open_ports = {'tcp': [], 'udp': []}
            
            # Scan TCP ports
            with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
                tcp_futures = {executor.submit(self.scan_tcp_port, target_host, port): port 
                              for port in self.tcp_port_range}
                
                for future in as_completed(tcp_futures):
                    result = future.result()
                    if result:
                        # Only get process info if scanning localhost
                        process_info = None
                        if target_host in ['localhost', '127.0.0.1', self.host_ip]:
                            process_info = self.get_process_info(result, 'tcp')
                        
                        open_ports['tcp'].append({
                            'port': result,
                            'process': process_info
                        })
            
            # Scan UDP ports
            with ThreadPoolExecutor(max_workers=min(self.max_threads, 20)) as executor:
                udp_futures = {executor.submit(self.scan_udp_port, target_host, port): port 
                              for port in self.udp_port_range}
                
                for future in as_completed(udp_futures):
                    result = future.result()
                    if result:
                        # Only get process info if scanning localhost
                        process_info = None
                        if target_host in ['localhost', '127.0.0.1', self.host_ip]:
                            process_info = self.get_process_info(result, 'udp')
                        
                        open_ports['udp'].append({
                            'port': result,
                            'process': process_info
                        })
            
            all_results[target_host] = open_ports
            self.logger.info(f"Scan completed for {target_host} - TCP: {len(open_ports['tcp'])}, UDP: {len(open_ports['udp'])}")
        
        return all_results
    
    def send_results(self, scan_results):
        """Send scan results to the receiving application"""
        # Send results for each target host separately
        for target_host, results in scan_results.items():
            payload = {
                'timestamp': datetime.utcnow().isoformat(),
                'hostname': self.hostname,
                'host_ip': self.host_ip,
                'target_host': target_host,
                'scan_results': results,
                'scanner_version': '1.0.0'
            }
            
            try:
                response = requests.post(
                    self.receiver_url,
                    json=payload,
                    timeout=30,
                    headers={'Content-Type': 'application/json'}
                )
                response.raise_for_status()
                self.logger.info(f"Results sent successfully for {target_host} to {self.receiver_url}")
            except requests.exceptions.RequestException as e:
                self.logger.error(f"Failed to send results for {target_host} to {self.receiver_url}: {e}")
                return False
        
        return True
    
    def run_continuous(self):
        """Run scanner continuously at specified intervals"""
        self.logger.info(f"Starting continuous scanning every {self.scan_interval} seconds")
        
        while True:
            try:
                scan_results = self.scan_ports()
                # Check if any target has open ports
                has_results = any(
                    results['tcp'] or results['udp'] 
                    for results in scan_results.values()
                )
                
                if has_results:
                    self.send_results(scan_results)
                else:
                    self.logger.info("No open ports found on any target")
                
                self.logger.info(f"Sleeping for {self.scan_interval} seconds")
                time.sleep(self.scan_interval)
                
            except KeyboardInterrupt:
                self.logger.info("Scanner stopped by user")
                break
            except Exception as e:
                self.logger.error(f"Unexpected error in scan loop: {e}")
                time.sleep(60)  # Wait before retrying
    
    def run_once(self):
        """Run scanner once and exit"""
        self.logger.info("Running single scan")
        scan_results = self.scan_ports()
        
        # Check if any target has open ports
        has_results = any(
            results['tcp'] or results['udp'] 
            for results in scan_results.values()
        )
        
        if has_results:
            success = self.send_results(scan_results)
            return success
        else:
            self.logger.info("No open ports found on any target")
            return True

def main():
    scanner = PortScanner()
    
    # Check if running in single-shot mode
    run_once = os.getenv('RUN_ONCE', 'false').lower() == 'true'
    
    if run_once:
        scanner.run_once()
    else:
        scanner.run_continuous()

if __name__ == "__main__":
    main()
