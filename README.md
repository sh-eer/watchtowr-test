# Port Scanning Service MVP

A cloud-native internal port scanning service that monitors open TCP and UDP ports on configurable target endpoints and stores the results for security analysis.

## Overview

This MVP consists of two main components:
- **Scanner Application** (`scanner.py`): Scans open ports on configurable target hosts and sends results via HTTP
- **Receiver Application** (`receiver.py`): Receives and stores scan results in SQLite database with host information

The system is designed to work across mixed infrastructure including VMs (EC2), container orchestration platforms (ECS, Kubernetes), and laptops (macOS, Linux, Windows).

## Features

- **Universal Target Scanning**: Scan any IP address, hostname, or domain (google.com, 192.168.1.100, etc.)
- **Comprehensive Port Scanning**: TCP and UDP port scanning with configurable ranges
- **Process Detection**: Identifies processes running on open ports (only available when scanning localhost/same machine)
- **Persistent Storage**: SQLite database with automatic cleanup of old results
- **Cloud-Native Configuration**: Environment variable-based configuration
- **Comprehensive Logging**: Structured logging for monitoring and debugging
- **RESTful API**: HTTP endpoints for retrieving scan results
- **Docker Support**: Containerized applications with Docker Compose orchestration
- **Health Checks**: Built-in health monitoring endpoints
- **Multi-Target Support**: Scan multiple hosts simultaneously

## Architecture

```
┌─────────────────┐    HTTP POST     ┌─────────────────┐
│   Scanner App   │ ──────────────► │  Receiver App   │
│                 │  /scan-results   │                 │
│ - Port scanning │                  │ - Data storage  │
│ - Multi-target  │                  │ - REST API      │
│ - Any IP/domain │                  │ - Health checks │
└─────────────────┘                  └─────────────────┘
        │                                     │
        ▼                                     ▼
┌─────────────────┐                  ┌─────────────────┐
│  Target Hosts   │                  │  SQLite Database│
│                 │                  │                 │
│ - google.com    │                  │ - Scan results  │
│ - 192.168.1.x   │                  │ - Host metadata │
│ - your-server   │                  │ - Target info   │
└─────────────────┘                  └─────────────────┘
```

## Quick Start

### Prerequisites

- Python 3.11+
- Docker and Docker Compose (for containerized deployment)

### Local Development Setup

1. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

2. **Configure targets**:
   ```bash
   cp env.example .env
   # Edit .env and set TARGET_HOSTS to your desired targets
   # Example: TARGET_HOSTS=google.com,github.com,192.168.1.100
   ```

3. **Start the receiver application**:
   ```bash
   python receiver.py
   ```

4. **In another terminal, start the scanner**:
   ```bash
   python scanner.py
   ```

5. **Test the API**:
   ```bash
   # Check receiver health
   curl http://localhost:5000/health
   
   # View scan results
   curl http://localhost:5000/results
   
   # View host summary
   curl http://localhost:5000/hosts
   ```

### Docker Deployment

1. **Configure your targets**:
   ```bash
   # Copy and edit the environment file
   cp env.example .env
   
   # Edit .env and set your target hosts, for example:
   TARGET_HOSTS=google.com,github.com,192.168.1.10,your-server.company.com
   ```

2. **Build and start all services**:
   ```bash
   docker compose up --build
   ```

This will start:
- 1 receiver application (port 5000)
- 2 scanner instances that will scan your configured targets
- Persistent volumes for data storage in `./data/` folder

3. **Test the setup**:
   ```bash
   # Check receiver health
   curl http://localhost:5000/health
   
   # View scan results
   curl http://localhost:5000/results
   
   # View host summary
   curl http://localhost:5000/hosts
   ```

4. **View logs**:
   ```bash
   docker compose logs -f
   ```

5. **Stop services**:
   ```bash
   docker compose down
   ```

## Configuration

All applications use environment variables for configuration. Create a `.env` file from the provided example:

```bash
cp env.example .env
```

### Scanner Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `RECEIVER_URL` | `http://localhost:5000/scan-results` | URL of the receiver application |
| `SCAN_INTERVAL` | `300` | Seconds between scans (continuous mode) |
| `TCP_PORT_RANGE` | `1-1024` | TCP ports to scan (e.g., "80,443,8080" or "1-1024") |
| `UDP_PORT_RANGE` | `53,67,68,123,161,162` | UDP ports to scan |
| `MAX_THREADS` | `100` | Maximum concurrent scanning threads |
| `SOCKET_TIMEOUT` | `1.0` | Socket timeout in seconds |
| `RUN_ONCE` | `false` | Run once and exit (true) or continuously (false) |
| `TARGET_HOSTS` | `localhost` | Comma-separated list of hosts to scan |
| `LOG_LEVEL` | `INFO` | Logging level (DEBUG, INFO, WARNING, ERROR) |

### Receiver Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_PATH` | `scan_results.db` | Path to SQLite database file |
| `RECEIVER_HOST` | `0.0.0.0` | Host to bind the receiver |
| `RECEIVER_PORT` | `5000` | Port for the receiver application |
| `MAX_RESULTS_PER_HOST` | `1000` | Maximum stored results per host |
| `LOG_LEVEL` | `INFO` | Logging level |
| `FLASK_ENV` | `development` | Flask environment |

### Target Host Configuration Examples

```bash
# Public websites and services
TARGET_HOSTS=google.com,github.com,stackoverflow.com

# Internal infrastructure
TARGET_HOSTS=192.168.1.10,192.168.1.20,10.0.0.5

# Company servers
TARGET_HOSTS=web-server.company.com,database.company.com,api.company.com

# Mixed environments
TARGET_HOSTS=localhost,google.com,192.168.1.100,internal-server.local

# IP ranges (specify individual IPs)
TARGET_HOSTS=10.0.1.1,10.0.1.2,10.0.1.3,10.0.1.4

# Development environments
TARGET_HOSTS=dev-server.company.com,staging-api.company.com,test-db.company.com
```

## API Endpoints

### Receiver Application

- **POST /scan-results**: Receive scan results from scanners
- **GET /results**: Get recent scan results (optional: `?hostname=<host>&limit=<n>`)
- **GET /hosts**: Get summary of all scanned hosts
- **GET /health**: Health check endpoint

### Example API Usage

```bash
# Get recent results for all hosts
curl http://localhost:5000/results

# Get results for specific hostname
curl http://localhost:5000/results?hostname=scanner-host&limit=50

# Get host summary
curl http://localhost:5000/hosts

# Health check
curl http://localhost:5000/health
```

## Data Storage

The receiver stores scan results in SQLite with the following schema:

```sql
CREATE TABLE scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    hostname TEXT NOT NULL,        -- Scanner hostname
    host_ip TEXT NOT NULL,         -- Scanner IP
    target_host TEXT,              -- Target being scanned
    scanner_version TEXT,
    tcp_ports TEXT,                -- JSON array of port objects
    udp_ports TEXT,                -- JSON array of port objects
    raw_data TEXT,                 -- Complete JSON payload
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
```

### Example Scan Results:

**Scanning Google.com:**
```json
{
  "id": 1,
  "timestamp": "2023-01-01T12:00:00.000000",
  "hostname": "scanner-container-id",
  "host_ip": "172.20.0.3",
  "target_host": "google.com",
  "scanner_version": "1.0.0",
  "tcp_ports": [
    {"port": 80},
    {"port": 443}
  ],
  "udp_ports": [],
  "created_at": "2023-01-01 12:00:01"
}
```

**Scanning Internal Server (with process info only available for localhost):**
```json
{
  "id": 2,
  "timestamp": "2023-01-01T12:01:00.000000",
  "hostname": "scanner-container-id",
  "host_ip": "172.20.0.3",
  "target_host": "192.168.1.100",
  "scanner_version": "1.0.0",
  "tcp_ports": [
    {"port": 22},
    {"port": 80},
    {"port": 443}
  ],
  "udp_ports": [
    {"port": 53}
  ],
  "created_at": "2023-01-01 12:01:01"
}
```

**Scanning Localhost (with process information):**
```json
{
  "id": 3,
  "timestamp": "2023-01-01T12:02:00.000000",
  "hostname": "scanner-container-id",
  "host_ip": "172.20.0.3",
  "target_host": "localhost",
  "scanner_version": "1.0.0",
  "tcp_ports": [
    {
      "port": 80,
      "process": {
        "pid": 1234,
        "name": "nginx",
        "cmdline": "nginx -g daemon off;"
      }
    }
  ],
  "udp_ports": [
    {
      "port": 53,
      "process": {
        "pid": 5678,
        "name": "systemd-resolved",
        "cmdline": "systemd-resolved"
      }
    }
  ],
  "created_at": "2023-01-01 12:02:01"
}
```

## Logging

Both applications provide structured logging:

- **Scanner**: Logs to `scanner.log` and console
- **Receiver**: Logs to `receiver.log` and console

Log levels can be configured via `LOG_LEVEL` environment variable.

Database files are stored in `./data/scan_results.db` when using Docker.

## Production Improvements

For production environments, the current code would need several enhancements:

### **1. Database Improvements**
- **Replace SQLite with PostgreSQL**: SQLite doesn't handle concurrent writes well
- **Add connection pooling**: Prevent database connection exhaustion
- **Implement proper migrations**: Version control for database schema changes
- **Add database indexes**: Improve query performance for large datasets
- **Backup and recovery**: Automated backups and disaster recovery procedures

### **2. Security Enhancements**
- **API Authentication**: Add API keys or JWT tokens for scanner authentication
- **HTTPS/TLS**: Encrypt all communications between scanner and receiver
- **Input validation**: Sanitize and validate all incoming data
- **Rate limiting**: Prevent abuse and DoS attacks on the receiver
- **Network security**: IP whitelisting for allowed scanners
- **Secrets management**: Don't store credentials in environment variables

### **3. Error Handling & Resilience**
- **Retry logic**: Automatic retries for failed HTTP requests and database operations
- **Circuit breakers**: Stop attempting failed operations temporarily
- **Graceful degradation**: Continue operating even if some components fail
- **Dead letter queues**: Handle failed scan results that can't be processed
- **Health checks**: More comprehensive health monitoring

### **4. Performance Optimizations**
- **Async/await**: Use asynchronous programming for better concurrency
- **Connection pooling**: Reuse HTTP connections for better performance
- **Caching**: Cache frequently accessed data (Redis or Memcached)
- **Database optimization**: Query optimization and proper indexing
- **Resource limits**: CPU and memory limits to prevent resource exhaustion

### **5. Monitoring & Observability**
- **Metrics collection**: Prometheus metrics for monitoring
- **Distributed tracing**: Track requests across multiple services
- **Structured logging**: JSON logs for better parsing and analysis
- **Alerting**: Real-time alerts for failures and anomalies
- **Performance monitoring**: Track response times and throughput

### **6. Configuration Management**
- **Configuration validation**: Validate all configuration at startup
- **Dynamic configuration**: Update configuration without restarts
- **Environment-specific configs**: Different settings for dev/staging/prod
- **Secret rotation**: Automatic rotation of API keys and passwords

### **7. Data Management**
- **Data retention policies**: Automatically delete old scan results
- **Data archiving**: Move old data to cheaper storage
- **Data compression**: Compress stored scan results to save space
- **GDPR compliance**: Handle data deletion requests properly

### **8. Scanning Improvements**
- **Rate limiting**: Avoid overwhelming target systems
- **Scan scheduling**: Distribute scans across time to reduce load
- **Target validation**: Validate targets before scanning
- **Timeout handling**: Better handling of slow or unresponsive targets
- **Result validation**: Validate scan results before storing

## Troubleshooting

### Common Issues

1. **Permission Errors**: Scanner may need elevated privileges for certain port scans
2. **Network Connectivity**: Ensure scanner can reach receiver URL and target hosts
3. **DNS Resolution**: Verify target hostnames can be resolved
4. **Firewall Blocking**: Check if firewalls are blocking scanner traffic
5. **Rate Limiting**: Some targets may rate-limit or block scanning attempts
6. **Database Locks**: SQLite may lock under high concurrency (use PostgreSQL in production)

### Debug Mode
```bash
# Enable debug logging
export LOG_LEVEL=DEBUG
python scanner.py

# Test specific target
export TARGET_HOSTS=google.com
export RUN_ONCE=true
python scanner.py

# Check receiver health
curl http://localhost:5000/health

# Verify database
sqlite3 scan_results.db "SELECT COUNT(*) FROM scan_results;"
```

### Performance Tuning
```bash
# Increase scanning speed (be careful not to overwhelm targets)
export MAX_THREADS=200
export SOCKET_TIMEOUT=0.5

# Reduce scanning frequency
export SCAN_INTERVAL=3600  # 1 hour

# Limit port ranges for faster scans
export TCP_PORT_RANGE=80,443,22,21,25
export UDP_PORT_RANGE=53,123,161
```

## Security Considerations

### Ethical Scanning Guidelines
- **Only scan systems you own or have explicit permission to scan**
- **Respect rate limits and avoid overwhelming target systems**
- **Be aware of legal implications in different jurisdictions**
- **Consider notifying system administrators before scanning**
- **Use appropriate scan timing to minimize business impact**

### Production Security
- **Network Security**: Use TLS for all HTTP communications
- **Access Control**: Implement proper authentication and authorization
- **Data Protection**: Encrypt sensitive data at rest and in transit
- **Audit Logging**: Maintain comprehensive audit trails
- **Regular Updates**: Keep dependencies updated for security patches
- **Network Segmentation**: Isolate scanning infrastructure
- **Secrets Management**: Use proper secret management (HashiCorp Vault, AWS Secrets Manager)

### Compliance Considerations
- **Data Retention**: Implement appropriate data retention policies
- **Privacy**: Handle scan data according to privacy regulations
- **Audit Requirements**: Maintain audit trails for compliance
- **Access Controls**: Implement role-based access controls
- **Encryption**: Encrypt data both in transit and at rest

---

**Note**: This is an MVP implementation designed for demonstration purposes. For production deployment, implement the security hardening, monitoring, and scalability improvements outlined above. Always ensure you have proper authorization before scanning any systems.

