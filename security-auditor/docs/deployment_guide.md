# Deployment Guide

## Production Deployment Considerations

### System Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| **CPU** | 4 cores | 8+ cores (AMD/Intel/ARM) |
| **RAM** | 16 GB | 32+ GB for 13B models, 64+ GB for 70B |
| **Storage** | 50 GB SSD | 100+ GB NVMe SSD |
| **GPU** | Not required | NVIDIA 8GB+ VRAM, AMD ROCm 8GB+ |
| **Network** | Local only | Isolated VLAN for scanning |
| **OS** | Linux (Ubuntu 22.04+) | Ubuntu 24.04 LTS, RHEL 9 |

### Docker Deployment

#### Prerequisites
- Docker 24+ and Docker Compose v2
- NVIDIA Container Toolkit (for GPU support)

#### Quick Start
```bash
# Clone and configure
git clone <repository-url>
cd security-auditor

# Start Neo4j
docker compose up -d neo4j

# Run a one-off audit
docker compose run --rm auditor --target http://target-service:8080

# Start API server
docker compose up -d auditor-api
```

#### Docker Compose Profiles
```bash
# With Redis caching
docker compose --profile with-cache up -d

# With Prometheus/Grafana monitoring
docker compose --profile with-monitoring up -d

# Full stack
docker compose --profile with-cache --profile with-monitoring up -d
```

#### Environment Variables
| Variable | Default | Description |
|----------|---------|-------------|
| `NEO4J_PASSWORD` | `changeme` | Neo4j database password |
| `MODEL_PATH` | `models/model.gguf` | LLM model file path |
| `LOG_LEVEL` | `INFO` | Logging verbosity |
| `API_PORT` | `8080` | API server port |
| `GRAFANA_PASSWORD` | `admin` | Grafana admin password |

### Bare Metal Deployment

#### 1. System Preparation
```bash
# Update system
sudo apt-get update && sudo apt-get upgrade -y

# Install Python 3.11+
sudo apt-get install -y python3.11 python3.11-venv python3.11-dev

# Install Docker (optional, for Neo4j)
sudo apt-get install -y docker.io docker-compose-v2
```

#### 2. Application Setup
```bash
# Clone repository
git clone <repository-url>
cd security-auditor

# Create virtual environment
python3.11 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
playwright install chromium --with-deps

# Configure
cp config/default.yaml config/local.yaml
# Edit config/local.yaml with your settings
```

#### 3. Neo4j Setup
```bash
# Option A: Docker
docker run -d \
  --name neo4j \
  -p 7474:7474 -p 7687:7687 \
  -e NEO4J_AUTH=neo4j/your-secure-password \
  -v neo4j_data:/data \
  neo4j:5-community

# Option B: Native install (Linux)
wget -O - https://debian.neo4j.com/neotechnology.gpg.key | sudo apt-key add -
echo "deb https://debian.neo4j.com stable 5" | sudo tee /etc/apt/sources.list.d/neo4j.list
sudo apt-get update
sudo apt-get install -y neo4j
sudo systemctl enable neo4j
sudo systemctl start neo4j
```

#### 4. LLM Model Setup
```bash
# Create models directory
mkdir -p models

# Download a Q4_K_M quantized model (example)
# Visit https://huggingface.co/TheBloke for recommended models
wget -O models/model.gguf \
  https://huggingface.co/TheBloke/Mistral-7B-Instruct-v0.2-GGUF/resolve/main/mistral-7b-instruct-v0.2.Q4_K_M.gguf

# Update config to point to your model
# Edit config/local.yaml or set MODEL_PATH env var
```

#### 5. Service Configuration
```bash
# Create systemd service (optional)
sudo cat > /etc/systemd/system/security-auditor.service << 'EOF'
[Unit]
Description=Security Auditor API Server
After=network.target neo4j.service

[Service]
Type=simple
User=auditor
WorkingDirectory=/opt/security-auditor
Environment=PATH=/opt/security-auditor/venv/bin:/usr/bin
Environment=NEO4J_PASSWORD=your-secure-password
ExecStart=/opt/security-auditor/venv/bin/python -m src.main --api --port 8080
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable security-auditor
sudo systemctl start security-auditor
```

### Network Configuration

#### Firewall Rules
```
# Allow Neo4j HTTP interface (admin)
iptables -A INPUT -p tcp --dport 7474 -s 127.0.0.1 -j ACCEPT

# Allow Neo4j Bolt protocol (application)
iptables -A INPUT -p tcp --dport 7687 -s 10.0.0.0/8 -j ACCEPT

# Allow API server
iptables -A INPUT -p tcp --dport 8080 -s 10.0.0.0/8 -j ACCEPT

# Deny all other access
iptables -A INPUT -p tcp --dport 7474 -j DROP
iptables -A INPUT -p tcp --dport 7687 -j DROP
```

#### Air-Gap Verification
```bash
# Verify no outbound connections
sudo tcpdump -i any 'outbound and not port 53 and not port 123'

# Block all outbound except local network
sudo iptables -A OUTPUT -d 10.0.0.0/8 -j ACCEPT
sudo iptables -A OUTPUT -j DROP
```

### Performance Tuning

#### LLM Inference
```yaml
# config/local.yaml
llm:
  model_profile: "balanced"
  inference:
    threads: 8  # Set to number of CPU cores
    batch_size: 512
    offload_layers: -1  # Offload all layers to GPU
```

#### Database
```yaml
database:
  connection:
    max_connection_pool_size: 50
  graph:
    batch_size: 1000
```

#### Scanner
```yaml
scanner:
  payload_generation:
    max_payloads_per_test: 50
  fuzzing:
    max_fuzz_iterations: 1000
```

### Monitoring

#### Prometheus Metrics
The application exposes Prometheus metrics at `/metrics` when running with monitoring enabled.

#### Logging
- Application logs: `logs/security-auditor.log`
- Neo4j logs: `docker logs security-auditor-neo4j`
- Audit reports: `reports/` directory

### Backup & Recovery

#### Database Backup
```bash
# Neo4j backup
docker exec security-auditor-neo4j neo4j-admin dump --to=/backups/neo4j-$(date +%Y%m%d).dump
```

#### Configuration Backup
```bash
tar -czf config-backup-$(date +%Y%m%d).tar.gz config/ .env
```

### Security Hardening

1. Change default passwords immediately
2. Run Neo4j with TLS enabled
3. Use API authentication in production
4. Restrict network access to trusted subnets
5. Encrypt sensitive findings at rest
6. Regularly update dependencies
7. Audit system access regularly
8. Run as non-root user (already configured in Docker)
