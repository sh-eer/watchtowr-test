#!/usr/bin/env python3
"""
Port Scan Results Receiver
"""

from flask import Flask, request, jsonify
import sqlite3
import json
import logging
import os
from datetime import datetime
from contextlib import contextmanager
from dotenv import load_dotenv
import threading

# Load environment variables
load_dotenv()

app = Flask(__name__)

class ScanResultsReceiver:
    def __init__(self):
        self.setup_logging()
        self.load_config()
        self.init_database()
        self.db_lock = threading.Lock()
        
    def setup_logging(self):
        """Setup logging configuration"""
        log_level = os.getenv('LOG_LEVEL', 'INFO').upper()
        log_format = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        
        logging.basicConfig(
            level=getattr(logging, log_level),
            format=log_format,
            handlers=[
                logging.StreamHandler(),
                logging.FileHandler('receiver.log')
            ]
        )
        self.logger = logging.getLogger('ScanResultsReceiver')
        self.logger.info("Scan Results Receiver initialized")
        
    def load_config(self):
        """Load configuration from environment variables"""
        self.db_path = os.getenv('DATABASE_PATH', 'scan_results.db')
        self.host = os.getenv('RECEIVER_HOST', '0.0.0.0')
        self.port = int(os.getenv('RECEIVER_PORT', '5000'))
        self.max_results_per_host = int(os.getenv('MAX_RESULTS_PER_HOST', '1000'))
        
        self.logger.info(f"Receiver configured on {self.host}:{self.port}")
    
    def init_database(self):
        """Initialize SQLite database with required tables"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # Create scan_results table
                cursor.execute('''
                    CREATE TABLE IF NOT EXISTS scan_results (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        hostname TEXT NOT NULL,
                        host_ip TEXT NOT NULL,
                        target_host TEXT,
                        scanner_version TEXT,
                        tcp_ports TEXT,
                        udp_ports TEXT,
                        raw_data TEXT,
                        created_at TEXT DEFAULT CURRENT_TIMESTAMP
                    )
                ''')
                
                # Create index for better query performance
                cursor.execute('''
                    CREATE INDEX IF NOT EXISTS idx_hostname_timestamp 
                    ON scan_results(hostname, timestamp)
                ''')
                
                # Create index for host_ip
                cursor.execute('''
                    CREATE INDEX IF NOT EXISTS idx_host_ip 
                    ON scan_results(host_ip)
                ''')
                
                conn.commit()
                self.logger.info("Database initialized successfully")
                
        except Exception as e:
            self.logger.error(f"Failed to initialize database: {e}")
            raise
    
    @contextmanager
    def get_db_connection(self):
        """Context manager for database connections"""
        conn = None
        try:
            conn = sqlite3.connect(self.db_path, timeout=30.0)
            conn.row_factory = sqlite3.Row  # Enable column access by name
            yield conn
        except Exception as e:
            if conn:
                conn.rollback()
            self.logger.error(f"Database error: {e}")
            raise
        finally:
            if conn:
                conn.close()
    
    def cleanup_old_results(self, hostname):
        """Remove old results if exceeding max_results_per_host"""
        try:
            with self.get_db_connection() as conn:
                cursor = conn.cursor()
                
                # Count current results for this host
                cursor.execute(
                    "SELECT COUNT(*) FROM scan_results WHERE hostname = ?",
                    (hostname,)
                )
                count = cursor.fetchone()[0]
                
                if count >= self.max_results_per_host:
                    # Delete oldest results
                    delete_count = count - self.max_results_per_host + 1
                    cursor.execute('''
                        DELETE FROM scan_results 
                        WHERE hostname = ? 
                        ORDER BY timestamp ASC 
                        LIMIT ?
                    ''', (hostname, delete_count))
                    
                    conn.commit()
                    self.logger.info(f"Cleaned up {delete_count} old results for {hostname}")
                    
        except Exception as e:
            self.logger.error(f"Failed to cleanup old results: {e}")
    
    def store_scan_results(self, data):
        """Store scan results in database"""
        try:
            with self.db_lock:
                # Extract port information
                tcp_ports = []
                udp_ports = []
                
                scan_results = data.get('scan_results', {})
                
                for tcp_result in scan_results.get('tcp', []):
                    port_info = {'port': tcp_result['port']}
                    if tcp_result.get('process'):
                        port_info['process'] = tcp_result['process']
                    tcp_ports.append(port_info)
                
                for udp_result in scan_results.get('udp', []):
                    port_info = {'port': udp_result['port']}
                    if udp_result.get('process'):
                        port_info['process'] = udp_result['process']
                    udp_ports.append(port_info)
                
                # Cleanup old results first
                self.cleanup_old_results(data['hostname'])
                
                # Store new results
                with self.get_db_connection() as conn:
                    cursor = conn.cursor()
                    cursor.execute('''
                        INSERT INTO scan_results 
                        (timestamp, hostname, host_ip, target_host, scanner_version, tcp_ports, udp_ports, raw_data)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        data['timestamp'],
                        data['hostname'],
                        data['host_ip'],
                        data.get('target_host', data['host_ip']),
                        data.get('scanner_version', 'unknown'),
                        json.dumps(tcp_ports),
                        json.dumps(udp_ports),
                        json.dumps(data)
                    ))
                    
                    result_id = cursor.lastrowid
                    conn.commit()
                    
                    self.logger.info(f"Stored scan results (ID: {result_id}) from {data['hostname']} "
                                   f"({data['host_ip']}) - TCP: {len(tcp_ports)}, UDP: {len(udp_ports)}")
                    
                    return result_id
                    
        except Exception as e:
            self.logger.error(f"Failed to store scan results: {e}")
            raise
    
    def get_recent_results(self, hostname=None, limit=100):
        """Get recent scan results"""
        try:
            with self.get_db_connection() as conn:
                cursor = conn.cursor()
                
                if hostname:
                    cursor.execute('''
                        SELECT * FROM scan_results 
                        WHERE hostname = ? 
                        ORDER BY timestamp DESC 
                        LIMIT ?
                    ''', (hostname, limit))
                else:
                    cursor.execute('''
                        SELECT * FROM scan_results 
                        ORDER BY timestamp DESC 
                        LIMIT ?
                    ''', (limit,))
                
                results = []
                for row in cursor.fetchall():
                    result = {
                        'id': row['id'],
                        'timestamp': row['timestamp'],
                        'hostname': row['hostname'],
                        'host_ip': row['host_ip'],
                        'target_host': row['target_host'] or row['host_ip'],
                        'scanner_version': row['scanner_version'],
                        'tcp_ports': json.loads(row['tcp_ports']) if row['tcp_ports'] else [],
                        'udp_ports': json.loads(row['udp_ports']) if row['udp_ports'] else [],
                        'created_at': row['created_at']
                    }
                    results.append(result)
                
                return results
                
        except Exception as e:
            self.logger.error(f"Failed to get recent results: {e}")
            return []
    
    def get_host_summary(self):
        """Get summary of all hosts"""
        try:
            with self.get_db_connection() as conn:
                cursor = conn.cursor()
                cursor.execute('''
                    SELECT 
                        hostname,
                        host_ip,
                        COUNT(*) as scan_count,
                        MAX(timestamp) as last_scan,
                        MIN(timestamp) as first_scan
                    FROM scan_results 
                    GROUP BY hostname, host_ip
                    ORDER BY last_scan DESC
                ''')
                
                results = []
                for row in cursor.fetchall():
                    results.append({
                        'hostname': row['hostname'],
                        'host_ip': row['host_ip'],
                        'scan_count': row['scan_count'],
                        'last_scan': row['last_scan'],
                        'first_scan': row['first_scan']
                    })
                
                return results
                
        except Exception as e:
            self.logger.error(f"Failed to get host summary: {e}")
            return []

# Initialize receiver
receiver = ScanResultsReceiver()

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.utcnow().isoformat(),
        'database': os.path.exists(receiver.db_path)
    })

@app.route('/scan-results', methods=['POST'])
def receive_scan_results():
    """Receive and store scan results"""
    try:
        if not request.is_json:
            receiver.logger.warning("Received non-JSON request")
            return jsonify({'error': 'Content-Type must be application/json'}), 400
        
        data = request.get_json()
        
        # Validate required fields
        required_fields = ['timestamp', 'hostname', 'host_ip', 'scan_results']
        missing_fields = [field for field in required_fields if field not in data]
        
        if missing_fields:
            receiver.logger.warning(f"Missing required fields: {missing_fields}")
            return jsonify({'error': f'Missing required fields: {missing_fields}'}), 400
        
        # Store the results
        result_id = receiver.store_scan_results(data)
        
        return jsonify({
            'status': 'success',
            'message': 'Scan results stored successfully',
            'result_id': result_id,
            'timestamp': datetime.utcnow().isoformat()
        }), 201
        
    except Exception as e:
        receiver.logger.error(f"Error processing scan results: {e}")
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/results', methods=['GET'])
def get_results():
    """Get recent scan results"""
    try:
        hostname = request.args.get('hostname')
        limit = min(int(request.args.get('limit', 100)), 1000)  # Max 1000 results
        
        results = receiver.get_recent_results(hostname, limit)
        
        return jsonify({
            'status': 'success',
            'results': results,
            'count': len(results),
            'timestamp': datetime.utcnow().isoformat()
        })
        
    except Exception as e:
        receiver.logger.error(f"Error getting results: {e}")
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/hosts', methods=['GET'])
def get_hosts():
    """Get summary of all hosts"""
    try:
        hosts = receiver.get_host_summary()
        
        return jsonify({
            'status': 'success',
            'hosts': hosts,
            'count': len(hosts),
            'timestamp': datetime.utcnow().isoformat()
        })
        
    except Exception as e:
        receiver.logger.error(f"Error getting hosts: {e}")
        return jsonify({'error': 'Internal server error'}), 500

@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    receiver.logger.error(f"Internal server error: {error}")
    return jsonify({'error': 'Internal server error'}), 500

def main():
    """Main function to run the Flask application"""
    receiver.logger.info(f"Starting receiver on {receiver.host}:{receiver.port}")
    
    # Run with gunicorn in production, Flask dev server otherwise
    if os.getenv('FLASK_ENV') == 'production':
        # This would typically be handled by gunicorn command
        app.run(host=receiver.host, port=receiver.port, debug=False)
    else:
        app.run(host=receiver.host, port=receiver.port, debug=True)

if __name__ == "__main__":
    main()