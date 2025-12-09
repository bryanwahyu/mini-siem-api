# Advanced Features

This document describes the advanced security features added to Mini SIEM API.

## 🛡️ Features Overview

1. **Threat Intelligence Integration** - Enriches events with IP reputation data
2. **Time-Windowed Correlation** - Detects attack patterns across multiple events
3. **Automated IP Blocking** - Automatically blocks malicious IPs using firewall

---

## 1. Threat Intelligence Integration

### Overview
Automatically checks IP reputation using free threat intelligence services:
- **AlienVault OTX** (Unlimited, free)
- **AbuseIPDB** (1,000 checks/day, free)

### Configuration

```bash
# Enable threat intelligence
export MINI_SIEM_THREAT_INTEL_ENABLED=true

# AlienVault OTX API Key (recommended - unlimited free!)
export MINI_SIEM_ALIENVAULT_API_KEY="your_otx_api_key"

# AbuseIPDB API Key (optional - 1000/day free)
export MINI_SIEM_ABUSEIPDB_API_KEY="your_abuseipdb_key"
```

### Getting API Keys

**AlienVault OTX (Recommended):**
1. Sign up at https://otx.alienvault.com/
2. Go to Settings → API Key
3. Copy your API key

**AbuseIPDB (Optional):**
1. Sign up at https://www.abuseipdb.com/
2. Go to Account → API
3. Copy your API key

### How It Works

When an event is ingested:
1. IP address is extracted from the event
2. IP reputation is checked against threat intel providers
3. Event metadata is enriched with:
   - Reputation score (0-100, higher = more malicious)
   - Malicious flag (true/false)
   - Categories (brute-force, spam, proxy, etc.)
   - Country code
   - ISP information
   - Total reports

Example enriched event metadata:
```json
{
  "reputation": {
    "score": 85,
    "is_malicious": true,
    "categories": ["brute-force", "ssh"],
    "total_reports": 142,
    "country_code": "CN",
    "isp": "China Telecom",
    "provider": "AlienVault OTX",
    "last_reported": "2024-12-09T10:30:00Z"
  }
}
```

### Benefits
- ✅ Automatic IP reputation checking
- ✅ Reduces false positives (whitelists known good IPs)
- ✅ Increases detection accuracy
- ✅ Provides context for investigations
- ✅ 100% free with AlienVault OTX

---

## 2. Time-Windowed Correlation Engine

### Overview
Detects attack patterns by correlating multiple events within time windows.

### Configuration

```bash
# Enable correlation engine
export MINI_SIEM_CORRELATION_ENABLED=true
```

### Built-in Correlation Rules

#### 1. Brute Force Attack Detection
- **Trigger:** 5+ failed login attempts from same IP within 5 minutes
- **Severity:** High
- **Keywords:** "failed login", "authentication failed", "invalid password"

#### 2. Port Scan Detection
- **Trigger:** 10+ connection attempts from same IP within 2 minutes
- **Severity:** Medium
- **Keywords:** "connection attempt", "port scan", "syn scan", "probe"

#### 3. HTTP Flood (DoS)
- **Trigger:** 50+ HTTP requests from same IP within 1 minute
- **Severity:** Critical
- **Source:** web, nginx, apache logs

#### 4. SQL Injection Campaign
- **Trigger:** 3+ SQL injection attempts from same IP within 10 minutes
- **Severity:** High
- **Keywords:** "union select", "information_schema", "sql injection"

### Example Detection

When 5 failed logins occur within 5 minutes:
```json
{
  "detection": {
    "summary": "Brute Force Attack: 5 events from 192.168.1.100 in 5m",
    "severity": "high",
    "metadata": {
      "correlation_rule": "Brute Force Attack",
      "event_count": 5,
      "threshold": 5,
      "window": "5m",
      "first_seen": "2024-12-09T10:25:00Z",
      "last_seen": "2024-12-09T10:29:30Z"
    }
  }
}
```

### Benefits
- ✅ Detects multi-stage attacks
- ✅ Reduces alert fatigue (single alert for correlated events)
- ✅ Provides attack timeline context
- ✅ No external dependencies

---

## 3. Automated IP Blocking

### Overview
Automatically blocks malicious IPs using iptables or UFW firewall.

### Configuration

```bash
# Enable auto-blocking
export MINI_SIEM_AUTO_BLOCK_ENABLED=true

# DRY RUN MODE (recommended for testing)
# When true, logs actions but doesn't actually block
export MINI_SIEM_AUTO_BLOCK_DRY_RUN=true

# Blocking method: "iptables" or "ufw"
export MINI_SIEM_AUTO_BLOCK_METHOD="iptables"
```

### Blocking Criteria

IPs are automatically blocked when:
- Detection severity is **High** or **Critical**
- IP is public (not private/localhost)
- IP not already blocked

### Blocking Methods

#### Option 1: iptables (Default)
```bash
export MINI_SIEM_AUTO_BLOCK_METHOD="iptables"
```

**Requirements:**
- Root/sudo access
- iptables installed (built-in on most Linux)

**How it works:**
- Creates custom chain `MINI_SIEM_BLOCK`
- Adds DROP rules for blocked IPs
- Preserves rules across application restarts

**Manual operations:**
```bash
# List blocked IPs
iptables -L MINI_SIEM_BLOCK -n -v

# Manually block IP
iptables -A MINI_SIEM_BLOCK -s 1.2.3.4 -j DROP

# Manually unblock IP
iptables -D MINI_SIEM_BLOCK -s 1.2.3.4 -j DROP

# Clear all blocks
iptables -F MINI_SIEM_BLOCK
```

#### Option 2: UFW (Uncomplicated Firewall)
```bash
export MINI_SIEM_AUTO_BLOCK_METHOD="ufw"
```

**Requirements:**
- Root/sudo access
- UFW installed (`apt install ufw`)

**How it works:**
- Adds deny rules using UFW
- Easier to manage than raw iptables

**Manual operations:**
```bash
# List blocked IPs
ufw status numbered

# Manually block IP
ufw deny from 1.2.3.4

# Manually unblock IP
ufw delete deny from 1.2.3.4
```

### Dry Run Mode

**Always test in dry run mode first!**

```bash
export MINI_SIEM_AUTO_BLOCK_DRY_RUN=true
```

In dry run mode:
- ✅ Logs all blocking actions
- ✅ No actual firewall changes
- ✅ Safe for testing

Example dry run log:
```
{"level":"info","ip":"192.168.1.100","reason":"Auto-blocked: Brute Force Attack","message":"[DRY RUN] Would block IP"}
```

### Production Deployment

1. **Test with dry run:**
```bash
export MINI_SIEM_AUTO_BLOCK_DRY_RUN=true
```

2. **Monitor logs for 24-48 hours** to ensure no false positives

3. **Enable production blocking:**
```bash
export MINI_SIEM_AUTO_BLOCK_DRY_RUN=false
```

4. **Run application with sudo/root:**
```bash
sudo -E ./mini-siem-api
```

### Safety Considerations

⚠️ **Important:**
- Test thoroughly before production use
- Monitor for false positives
- Private IPs are never blocked
- Maintain manual override capability
- Keep whitelist of trusted IPs

### Benefits
- ✅ Immediate response to threats
- ✅ Reduces attack surface
- ✅ No manual intervention needed
- ✅ Works with standard Linux firewalls

---

## 🚀 Complete Setup Example

```bash
# Threat Intelligence
export MINI_SIEM_THREAT_INTEL_ENABLED=true
export MINI_SIEM_ALIENVAULT_API_KEY="YOUR_OTX_KEY"
export MINI_SIEM_ABUSEIPDB_API_KEY="YOUR_ABUSEIPDB_KEY"

# Correlation Engine
export MINI_SIEM_CORRELATION_ENABLED=true

# Auto-blocking (start with dry run)
export MINI_SIEM_AUTO_BLOCK_ENABLED=true
export MINI_SIEM_AUTO_BLOCK_DRY_RUN=true
export MINI_SIEM_AUTO_BLOCK_METHOD="iptables"

# Standard config
export MINI_SIEM_ADDRESS=":8085"
export MINI_SIEM_DB_DRIVER="sqlite"
export MINI_SIEM_ADMIN_API_KEY="changeme"

# Run
sudo -E ./mini-siem-api
```

---

## 📊 Feature Interactions

The features work together in this flow:

```
Event Ingestion
    ↓
1. Threat Intelligence Enrichment
   (Check IP reputation)
    ↓
2. Regex-based Detection
   (Match rules.yml patterns)
    ↓
3. Correlation Detection
   (Time-windowed pattern matching)
    ↓
4. Automated Blocking
   (Block if severity High/Critical)
    ↓
Event Stored + Detection Recorded
```

---

## 🔍 Testing

### Test Threat Intelligence
```bash
curl -X POST http://localhost:8085/events \
  -H 'Content-Type: application/json' \
  -d '{
    "source":"test",
    "ip":"89.248.165.2",
    "message":"test event from known malicious IP"
  }'

# Check event metadata for reputation data
curl http://localhost:8085/events | jq '.[] | select(.ip == "89.248.165.2") | .metadata.reputation'
```

### Test Correlation Engine
```bash
# Send 5 failed login events rapidly
for i in {1..5}; do
  curl -X POST http://localhost:8085/events \
    -H 'Content-Type: application/json' \
    -d "{\"source\":\"ssh\",\"ip\":\"192.168.1.100\",\"message\":\"failed login attempt $i\"}"
  sleep 1
done

# Check for correlation detection
curl http://localhost:8085/detections | jq '.[] | select(.metadata.correlation_rule)'
```

### Test Auto-blocking (Dry Run)
```bash
# Send high-severity event
curl -X POST http://localhost:8085/events \
  -H 'Content-Type: application/json' \
  -d '{
    "source":"test",
    "ip":"1.2.3.4",
    "message":"union select * from information_schema"
  }'

# Check logs for "[DRY RUN] Would block IP"
```

---

## 💰 Cost Breakdown

| Feature | Service | Cost | Limit |
|---------|---------|------|-------|
| Threat Intel | AlienVault OTX | **FREE** | Unlimited |
| Threat Intel | AbuseIPDB | **FREE** | 1,000/day |
| Correlation | Built-in | **FREE** | Unlimited |
| Auto-blocking | iptables/UFW | **FREE** | Unlimited |
| **TOTAL** | | **$0/month** | ✅ |

---

## 📝 Troubleshooting

### Threat Intelligence not working
```bash
# Check if API keys are set
echo $MINI_SIEM_ALIENVAULT_API_KEY
echo $MINI_SIEM_ABUSEIPDB_API_KEY

# Check logs for errors
tail -f /var/log/mini-siem-api.log | grep -i "threat\|reputation"
```

### Correlation not triggering
- Ensure events have same IP address
- Check time window hasn't expired
- Verify event messages match keywords

### Auto-blocking permission denied
```bash
# Run with sudo
sudo -E ./mini-siem-api

# Or add CAP_NET_ADMIN capability
sudo setcap cap_net_admin=+ep ./mini-siem-api
```

---

## 🎯 Next Steps

1. ✅ Get AlienVault OTX API key (5 minutes)
2. ✅ Enable threat intelligence
3. ✅ Enable correlation engine
4. ✅ Test auto-blocking in dry run mode
5. ✅ Monitor for 24-48 hours
6. ✅ Enable production blocking

---

## 📞 Support

For issues or questions, check:
- Application logs
- This documentation
- GitHub issues
