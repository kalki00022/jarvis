# AI Bug Hunter - Quick Installation Guide

## 🚀 One-Command Installation

```bash
# Clone and start the platform
git clone https://github.com/your-org/ai-bug-hunter.git
cd ai-bug-hunter
./start.sh
```

## 📋 Prerequisites

Before installation, ensure you have:

- **Docker** (20.10+) and **Docker Compose** (2.0+)
- **OpenAI API Key** (for GPT-5/GPT-4 integration)
- **8GB+ RAM** (recommended)
- **20GB+ disk space**
- **Linux/macOS/Windows with WSL2**

## 🔧 Step-by-Step Setup

### 1. Get OpenAI API Key
1. Visit [OpenAI Platform](https://platform.openai.com)
2. Create account and navigate to API Keys
3. Generate new API key
4. Copy the key (you'll need it for configuration)

### 2. Clone Repository
```bash
git clone https://github.com/your-org/ai-bug-hunter.git
cd ai-bug-hunter
```

### 3. Configure Environment
```bash
# Copy environment template
cp .env.example .env

# Edit configuration
nano .env  # or your preferred editor
```

**Required Configuration:**
```bash
OPENAI_API_KEY=your_openai_api_key_here
SECRET_KEY=your_super_secret_key_32_chars_minimum
DB_PASSWORD=secure_database_password
```

### 4. Start Platform
```bash
# Option 1: Use startup script (recommended)
./start.sh

# Option 2: Manual Docker Compose
docker-compose up -d
```

### 5. Access Platform
- **Web Dashboard**: http://localhost:3000
- **API Documentation**: http://localhost:8000/docs
- **Default Login**: admin / admin123

## 🎯 Quick Start Guide

### First Scan

1. **Login to Dashboard**
   - Go to http://localhost:3000
   - Login with admin/admin123
   - Change password immediately

2. **Add Target**
   ```bash
   curl -X POST "http://localhost:8000/api/targets" \
     -H "Authorization: Bearer YOUR_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{
       "name": "Test Website",
       "url": "https://testphp.vulnweb.com",
       "target_type": "web",
       "is_authorized": true,
       "authorization_proof": "Educational testing site"
     }'
   ```

3. **Start Scan**
   ```bash
   curl -X POST "http://localhost:8000/api/scans" \
     -H "Authorization: Bearer YOUR_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{
       "name": "Security Assessment",
       "target_id": "target-uuid-from-step-2",
       "scan_type": "full"
     }'
   ```

4. **Monitor Progress**
   - Watch real-time updates in the web dashboard
   - View scan logs: `docker-compose logs -f backend`

## 🔧 Management Commands

```bash
# Start platform
./start.sh start

# Stop platform  
./start.sh stop

# View logs
./start.sh logs [service]

# Check status
./start.sh status

# Update platform
./start.sh update

# Get help
./start.sh help
```

## 🚨 Important Security Notes

### ⚠️ ONLY SCAN AUTHORIZED TARGETS
- This platform performs actual security testing
- Only scan systems you own or have explicit permission to test
- Unauthorized scanning may violate laws and ethics

### 🔒 Security Best Practices
- Change default admin password immediately
- Use strong passwords and API keys
- Configure authorized domains in .env
- Enable HTTPS in production
- Regular security updates

### 📝 Legal Compliance
- Obtain written authorization before scanning
- Follow responsible disclosure practices
- Comply with bug bounty program rules
- Document authorization proof

## 🔍 Platform Components

### Core Services
- **Backend API** (FastAPI) - Port 8000
- **Frontend Dashboard** (React) - Port 3000
- **PostgreSQL Database** - Port 5432
- **Redis Cache** - Port 6379

### Monitoring
- **Prometheus** - Port 9090
- **Grafana** - Port 3001
- **MinIO** - Port 9000/9001

### Browser Automation
- **Selenium Hub** - Port 4444
- **Chrome/Firefox Nodes** - Auto-scaled

## 🐛 Troubleshooting

### Common Issues

**Port Conflicts**
```bash
# Check what's using ports
sudo netstat -tulpn | grep :3000
sudo netstat -tulpn | grep :8000

# Stop conflicting services or change ports in docker-compose.yml
```

**Database Connection Issues**
```bash
# Check database status
docker-compose exec postgres pg_isready -U ai_bug_hunter_user

# View database logs
docker-compose logs postgres
```

**OpenAI API Issues**
```bash
# Test API key
curl -H "Authorization: Bearer YOUR_API_KEY" \
     "https://api.openai.com/v1/models"

# Check backend logs for AI errors
docker-compose logs backend | grep -i openai
```

**Memory Issues**
```bash
# Check system resources
docker stats

# Reduce concurrent scans in .env
MAX_CONCURRENT_SCANS=2
```

### Reset Platform
```bash
# Complete reset (WARNING: Deletes all data)
docker-compose down -v
docker system prune -f
./start.sh
```

## 📞 Support

### Documentation
- [Complete Documentation](README.md)
- [API Reference](http://localhost:8000/docs)
- [Architecture Guide](docs/architecture.md)

### Community
- **Issues**: GitHub Issues
- **Discussions**: GitHub Discussions
- **Security**: security@aibughunter.com

### Enterprise Support
- Custom deployment assistance
- Professional training
- 24/7 support available
- Contact: support@aibughunter.com

## 🎓 Learning Resources

### Test Targets (Legal & Safe)
- **DVWA**: http://dvwa.co.uk
- **bWAPP**: http://www.itsecgames.com
- **WebGoat**: https://owasp.org/www-project-webgoat
- **VulnHub**: https://www.vulnhub.com

### Bug Bounty Platforms
- **HackerOne**: https://hackerone.com
- **Bugcrowd**: https://bugcrowd.com
- **Intigriti**: https://intigriti.com

### Educational Resources
- **OWASP**: https://owasp.org
- **PortSwigger Academy**: https://portswigger.net/web-security
- **PentesterLab**: https://pentesterlab.com

---

**Happy Ethical Hacking! 🐛🔫**

*Remember: With great power comes great responsibility. Use this tool ethically and legally.*