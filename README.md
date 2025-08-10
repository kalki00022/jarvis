# AI Bug Hunter - Advanced Vulnerability Scanning Platform

![AI Bug Hunter Logo](docs/images/logo.png)

A comprehensive AI-powered bug hunting and vulnerability scanning platform that uses GPT-5 as its core reasoning engine to automatically scan, analyze, and test authorized websites, applications, APIs, databases, and systems end-to-end, just like a professional human bug hunter.

## 🚀 Features

### Core Capabilities
- **AI-Powered Analysis**: GPT-5 integration for intelligent vulnerability detection and code interpretation
- **Comprehensive Scanning**: Full-stack security testing from UI to database queries
- **Real-time Monitoring**: Live scan progress with WebSocket updates
- **Automated Reporting**: Professional vulnerability reports with remediation advice
- **Multi-target Support**: Web apps, APIs, mobile apps, databases, and infrastructure
- **Modular Architecture**: Extensible scanner modules and tool integrations

### Advanced Features
- **Human-like Testing**: Simulates professional pentester workflows
- **Intelligent Strategy**: AI-generated scan strategies based on target analysis
- **Vulnerability Validation**: AI-powered false positive reduction
- **Exploit Suggestions**: Ethical PoC development for vulnerability validation
- **Technology Detection**: Automated tech stack fingerprinting
- **API Security**: REST/GraphQL endpoint testing and analysis

### Security & Compliance
- **Authorized Scanning Only**: Built-in scope validation and authorization checks
- **Rate Limiting**: Respectful scanning with configurable rate limits
- **Audit Logging**: Comprehensive logging for compliance and forensics
- **User Management**: Role-based access control and API keys
- **Data Protection**: GDPR compliance and secure data handling

## 🏗️ Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   React UI      │    │   FastAPI       │    │   PostgreSQL    │
│   Dashboard     │◄──►│   Backend       │◄──►│   Database      │
└─────────────────┘    └─────────────────┘    └─────────────────┘
         │                       │                       │
         │              ┌─────────────────┐              │
         │              │   Redis Cache   │              │
         │              │   & Queue       │              │
         │              └─────────────────┘              │
         │                       │                       │
    ┌─────────────────────────────────────────────────────────┐
    │                 AI Analysis Engine                      │
    │  ┌─────────────┐ ┌─────────────┐ ┌─────────────────┐    │
    │  │  GPT-5 API  │ │ Vulnerability│ │   Report        │    │
    │  │  Integration│ │ Validation   │ │   Generation    │    │
    │  └─────────────┘ └─────────────┘ └─────────────────┘    │
    └─────────────────────────────────────────────────────────┘
         │                       │                       │
    ┌─────────────────────────────────────────────────────────┐
    │               Scanning Modules                          │
    │  ┌─────────────┐ ┌─────────────┐ ┌─────────────────┐    │
    │  │ Web Crawler │ │ Security    │ │ Vulnerability   │    │
    │  │ & Discovery │ │ Scanner     │ │ Scanner         │    │
    │  └─────────────┘ └─────────────┘ └─────────────────┘    │
    └─────────────────────────────────────────────────────────┘
         │                       │                       │
    ┌─────────────────────────────────────────────────────────┐
    │              External Tools Integration                 │
    │  ┌─────────────┐ ┌─────────────┐ ┌─────────────────┐    │
    │  │    Nmap     │ │   SQLMap    │ │    Nikto        │    │
    │  │             │ │             │ │                 │    │
    │  └─────────────┘ └─────────────┘ └─────────────────┘    │
    └─────────────────────────────────────────────────────────┘
```

## 🚀 Quick Start

### Prerequisites
- Docker and Docker Compose
- OpenAI API key (for GPT-5/GPT-4)
- 8GB+ RAM recommended
- 20GB+ disk space

### Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/your-org/ai-bug-hunter.git
   cd ai-bug-hunter
   ```

2. **Configure environment**
   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   nano .env
   ```

3. **Set required environment variables**
   ```bash
   export OPENAI_API_KEY="your-openai-api-key"
   export SECRET_KEY="your-super-secret-key-at-least-32-chars"
   export DB_PASSWORD="secure_database_password"
   ```

4. **Start the platform**
   ```bash
   docker-compose up -d
   ```

5. **Initialize the database**
   ```bash
   docker-compose exec backend python -m alembic upgrade head
   ```

6. **Access the dashboard**
   - Frontend: http://localhost:3000
   - Backend API: http://localhost:8000
   - API Docs: http://localhost:8000/docs

## 🔧 Configuration

### Environment Variables

The platform is configured through environment variables. Key settings include:

```bash
# Core Configuration
OPENAI_API_KEY=your_openai_api_key
SECRET_KEY=your_secret_key_32_chars_minimum
DATABASE_URL=postgresql+asyncpg://user:pass@host:port/db

# Scanning Configuration
MAX_CONCURRENT_SCANS=5
SCAN_TIMEOUT_MINUTES=60
RATE_LIMIT_RPS=10

# Security Configuration
AUTHORIZED_DOMAINS=example.com,testsite.local
CORS_ORIGINS=http://localhost:3000
```

### Authorized Scanning

**IMPORTANT**: This platform is designed for authorized security testing only. Always ensure you have explicit permission before scanning any target.

- Configure `AUTHORIZED_DOMAINS` to limit scanning scope
- Provide authorization proof for each target
- Follow responsible disclosure practices
- Comply with bug bounty program rules

## 📊 Usage

### Creating a Scan Target

1. **Add Target**
   ```bash
   curl -X POST "http://localhost:8000/api/targets" \
     -H "Authorization: Bearer YOUR_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{
       "name": "Example Website",
       "url": "https://example.com",
       "target_type": "web",
       "is_authorized": true,
       "authorization_proof": "Bug bounty program participation"
     }'
   ```

2. **Start Comprehensive Scan**
   ```bash
   curl -X POST "http://localhost:8000/api/scans" \
     -H "Authorization: Bearer YOUR_TOKEN" \
     -H "Content-Type: application/json" \
     -d '{
       "name": "Full Security Assessment",
       "target_id": "target-uuid",
       "scan_type": "full"
     }'
   ```

3. **Monitor Progress**
   - Use the web dashboard for real-time updates
   - WebSocket endpoint: `ws://localhost:8000/ws/{client_id}`
   - REST API: `GET /api/scans/{scan_id}/status`

### Scan Types

- **Full Scan**: Comprehensive security assessment (30-60 minutes)
- **Quick Scan**: Basic vulnerability check (5-10 minutes)
- **Targeted Scan**: Specific vulnerability testing
- **Continuous Scan**: Ongoing monitoring

## 🔍 Scanning Modules

### Web Crawler
- Deep site exploration and mapping
- Form discovery and analysis
- JavaScript analysis and DOM inspection
- API endpoint enumeration
- Technology stack detection

### Security Scanner
- OWASP Top 10 vulnerability testing
- Authentication and session analysis
- Input validation testing
- Security header analysis
- SSL/TLS configuration assessment

### Vulnerability Scanner
- SQL injection testing
- Cross-site scripting (XSS) detection
- CSRF vulnerability testing
- Server-side request forgery (SSRF)
- Business logic flaw identification

### AI Analysis Engine
- Code interpretation and analysis
- Vulnerability pattern recognition
- False positive reduction
- Exploit scenario generation
- Remediation recommendation

## 🔧 API Reference

### Authentication
```bash
POST /api/auth/login
POST /api/auth/register
POST /api/auth/refresh
```

### Targets
```bash
GET    /api/targets           # List targets
POST   /api/targets           # Create target
GET    /api/targets/{id}      # Get target
PUT    /api/targets/{id}      # Update target
DELETE /api/targets/{id}      # Delete target
```

### Scans
```bash
GET    /api/scans             # List scans
POST   /api/scans             # Start scan
GET    /api/scans/{id}        # Get scan details
GET    /api/scans/{id}/status # Get scan status
POST   /api/scans/{id}/cancel # Cancel scan
GET    /api/scans/{id}/report # Download report
```

### Vulnerabilities
```bash
GET    /api/vulnerabilities           # List vulnerabilities
GET    /api/vulnerabilities/{id}      # Get vulnerability details
PUT    /api/vulnerabilities/{id}      # Update vulnerability
POST   /api/vulnerabilities/{id}/verify # Verify vulnerability
```

## 🚀 Development

### Development Setup

1. **Backend Development**
   ```bash
   cd backend
   python -m venv venv
   source venv/bin/activate  # or venv\Scripts\activate on Windows
   pip install -r requirements.txt
   uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
   ```

2. **Frontend Development**
   ```bash
   cd frontend
   npm install
   npm start
   ```

3. **Database Migrations**
   ```bash
   # Generate migration
   alembic revision --autogenerate -m "Description"
   
   # Apply migration
   alembic upgrade head
   ```

### Testing

```bash
# Backend tests
cd backend
pytest

# Frontend tests
cd frontend
npm test

# Integration tests
docker-compose -f docker-compose.test.yml up --abort-on-container-exit
```

### Adding Custom Scanners

1. Create scanner module in `backend/app/scanners/`
2. Implement the scanner interface
3. Register in the orchestrator
4. Add configuration options
5. Write tests

Example scanner structure:
```python
class CustomScanner:
    async def scan_target(self, target, context):
        # Implementation
        return results
```

## 🔐 Security Considerations

### Data Protection
- All scan data is encrypted at rest
- Sensitive information is masked in logs
- PII detection and handling
- Secure API key management

### Network Security
- Rate limiting and DDoS protection
- Input validation and sanitization
- SQL injection prevention
- XSS protection headers

### Compliance
- GDPR compliance features
- SOC 2 compatible logging
- Audit trail maintenance
- Data retention policies

## 📈 Monitoring & Analytics

### Metrics
- Scan success rates
- Vulnerability detection accuracy
- System performance metrics
- User activity analytics

### Health Checks
- Application health: `/health`
- Database connectivity
- Redis availability
- External service status

### Logging
- Structured JSON logging
- Log rotation and archival
- Error tracking and alerting
- Security event monitoring

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details.

### Development Workflow
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

### Code Style
- Python: Black formatter, flake8 linting
- JavaScript: ESLint, Prettier
- Documentation: Markdown with proper formatting

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## ⚖️ Legal Notice

This tool is intended for authorized security testing only. Users are responsible for:
- Obtaining proper authorization before scanning
- Complying with applicable laws and regulations
- Following responsible disclosure practices
- Respecting target system resources

Unauthorized use of this tool may violate laws and could result in criminal charges.

## 🆘 Support

### Documentation
- [User Guide](docs/user-guide.md)
- [API Documentation](docs/api.md)
- [Scanner Development](docs/scanner-development.md)
- [Deployment Guide](docs/deployment.md)

### Community
- GitHub Issues: Bug reports and feature requests
- Discussions: Community support and questions
- Security Issues: security@aibughunter.com

### Commercial Support
For enterprise support, custom development, and consulting services, contact: support@aibughunter.com

## 🏆 Acknowledgments

- OpenAI for GPT-5/GPT-4 API
- OWASP for security standards and guidelines
- Security research community
- Open source security tools and libraries

---

**Built with ❤️ for the security community**

For more information, visit our [website](https://aibughunter.com) or follow us on [Twitter](https://twitter.com/aibughunter).