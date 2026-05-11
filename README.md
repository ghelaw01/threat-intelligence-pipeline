# Real-time Threat Intelligence Pipeline (NLP + MITRE ATT&CK)

> **Author:** [Zemen Matebe Ghelaw](https://github.com/ghelaw01) — Data Scientist & AI/ML Specialist
> **Repository:** [`ghelaw01/threat-intelligence-pipeline`](https://github.com/ghelaw01/threat-intelligence-pipeline)

Production-ready threat intelligence collection, NLP analysis, and real-time monitoring for cybersecurity SOC operations.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![React](https://img.shields.io/badge/React-18.0+-61DAFB.svg)](https://reactjs.org/)
[![Flask](https://img.shields.io/badge/Flask-3.1+-000000.svg)](https://flask.palletsprojects.com/)

A sophisticated, production-ready threat intelligence collection, analysis, and real-time monitoring platform designed for cybersecurity professionals, security operations centers (SOCs), and threat intelligence analysts.

## 🚀 Features

### Core Capabilities
- **Real-time Feed Processing**: Automated collection from multiple threat intelligence sources
- **Advanced NLP Analysis**: Sophisticated content analysis using machine learning
- **IOC Extraction**: Automatic extraction of Indicators of Compromise (IP addresses, domains, hashes, etc.)
- **Threat Classification**: ML-powered threat type and severity assessment
- **Real-time Alerting**: Intelligent alert generation based on threat analysis
- **Interactive Dashboard**: Modern React-based interface with real-time updates

### Intelligence Processing
- **Multi-format Support**: RSS, JSON, and custom feed formats
- **Entity Recognition**: Extraction of organizations, persons, locations, and technologies
- **Attack Technique Mapping**: MITRE ATT&CK framework integration
- **Malware Family Identification**: Recognition of known malware families
- **Sentiment Analysis**: Content sentiment scoring for threat assessment
- **Confidence Scoring**: ML-based confidence assessment for all analysis

### Security Features
- **Ethical AI Framework**: Built-in bias detection and fairness assessment
- **Secure Processing**: Sandboxed analysis environment
- **Data Validation**: Comprehensive IOC validation and verification
- **Access Control**: Role-based access control and authentication
- **Audit Logging**: Complete audit trail for all operations

## 🏗️ Architecture

```
threat-intelligence-pipeline/
├── threat-intel-backend/          # Flask API backend
│   ├── src/
│   │   ├── models/               # Database models
│   │   │   ├── threat_intelligence.py
│   │   │   └── user.py
│   │   ├── routes/               # API endpoints
│   │   │   ├── threat_intelligence.py
│   │   │   └── user.py
│   │   ├── utils/                # Core processing logic
│   │   │   └── threat_processor.py
│   │   └── main.py               # Application entry point
│   ├── requirements.txt
│   └── venv/                     # Virtual environment
├── threat-intel-dashboard/        # React frontend
│   ├── src/
│   │   ├── components/           # UI components
│   │   ├── App.jsx              # Main application
│   │   └── main.jsx             # Entry point
│   ├── package.json
│   └── dist/                     # Built assets
└── README.md
```

## 🛠️ Technology Stack

### Backend
- **Flask 3.1+**: Web framework with RESTful API design
- **SQLAlchemy**: ORM for database operations
- **Flask-SocketIO**: Real-time WebSocket communication
- **scikit-learn**: Machine learning for threat classification
- **NLTK**: Natural language processing
- **TextBlob**: Sentiment analysis
- **feedparser**: RSS/Atom feed processing
- **SQLite**: Lightweight database for development

### Frontend
- **React 18+**: Modern UI framework
- **Tailwind CSS**: Utility-first CSS framework
- **shadcn/ui**: High-quality UI components
- **Recharts**: Data visualization library
- **Lucide React**: Icon library
- **Vite**: Fast build tool and development server

### Infrastructure
- **Docker**: Containerization support
- **CORS**: Cross-origin resource sharing
- **WebSocket**: Real-time data streaming
- **RESTful API**: Standard HTTP API design

## 📋 Prerequisites

- Python 3.11 or higher
- Node.js 18.0 or higher
- npm or pnpm package manager
- Git for version control

## 🚀 Quick Start

### 1. Clone the Repository
```bash
git clone https://github.com/your-username/threat-intelligence-pipeline.git
cd threat-intelligence-pipeline
```

### 2. Backend Setup
```bash
cd threat-intel-backend

# Create and activate virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Initialize database
python src/main.py
```

### 3. Frontend Setup
```bash
cd ../threat-intel-dashboard

# Install dependencies
npm install
# or
pnpm install

# Start development server
npm run dev
# or
pnpm dev
```

### 4. Access the Application
- **Frontend Dashboard**: http://localhost:5173
- **Backend API**: http://localhost:5000
- **API Documentation**: http://localhost:5000/api/docs

## 📖 Usage Guide

### Initial Setup

1. **Start the Backend Server**
   ```bash
   cd threat-intel-backend
   source venv/bin/activate
   python src/main.py
   ```

2. **Start the Frontend Dashboard**
   ```bash
   cd threat-intel-dashboard
   npm run dev
   ```

3. **Create Sample Feeds**
   - Navigate to the "Feeds" tab in the dashboard
   - Click "Create Sample Feeds" to add pre-configured threat intelligence sources
   - Sample feeds include CISA, US-CERT, SANS ISC, and other reputable sources

### Feed Management

**Adding Custom Feeds:**
```bash
curl -X POST http://localhost:5000/api/threat/feeds \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Custom Threat Feed",
    "url": "https://example.com/threat-feed.xml",
    "feed_type": "rss",
    "description": "Custom threat intelligence source",
    "update_frequency": 3600,
    "reliability_score": 0.8
  }'
```

**Processing Feeds:**
- Use the dashboard to manually process feeds
- Enable real-time processing for automatic updates
- Monitor feed performance and reliability scores

### Threat Analysis

**Manual Analysis:**
```bash
curl -X POST http://localhost:5000/api/threat/intelligence/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "content": "APT29 has been observed using spear phishing emails...",
    "title": "APT29 Campaign Analysis",
    "description": "Latest APT29 threat intelligence"
  }'
```

**Real-time Processing:**
- Start/stop real-time processing from the dashboard
- Monitor processing status and performance metrics
- View real-time alerts and notifications

## 🔧 Configuration

### Environment Variables
```bash
# Backend Configuration
export FLASK_ENV=development
export SECRET_KEY=your-secret-key
export DATABASE_URL=sqlite:///threat_intel.db

# API Configuration
export OPENAI_API_KEY=your-openai-key  # Optional: for enhanced NLP
export OPENAI_API_BASE=your-api-base   # Optional: custom API endpoint
```

### Feed Configuration
```python
# Custom feed configuration
CUSTOM_FEEDS = [
    {
        'name': 'Internal Threat Feed',
        'url': 'https://internal.company.com/threats.json',
        'feed_type': 'json',
        'headers': {'Authorization': 'Bearer token'},
        'update_frequency': 1800,  # 30 minutes
        'reliability_score': 0.95
    }
]
```

## 📊 API Reference

### Core Endpoints

#### Threat Intelligence
- `GET /api/threat/intelligence` - List threat intelligence items
- `GET /api/threat/intelligence/{id}` - Get specific intelligence item
- `POST /api/threat/intelligence/analyze` - Analyze raw content

#### Feeds Management
- `GET /api/threat/feeds` - List all feeds
- `POST /api/threat/feeds` - Create new feed
- `PUT /api/threat/feeds/{id}` - Update feed
- `DELETE /api/threat/feeds/{id}` - Delete feed
- `POST /api/threat/feeds/{id}/process` - Process specific feed

#### IOCs (Indicators of Compromise)
- `GET /api/threat/iocs` - List IOCs
- `POST /api/threat/iocs/search` - Search IOCs

#### Alerts
- `GET /api/threat/alerts` - List alerts
- `PUT /api/threat/alerts/{id}/status` - Update alert status

#### Statistics
- `GET /api/threat/statistics` - Get platform statistics

#### Real-time Processing
- `POST /api/threat/processing/start` - Start real-time processing
- `POST /api/threat/processing/stop` - Stop real-time processing
- `GET /api/threat/processing/status` - Get processing status

### Response Format
```json
{
  "intelligence": [
    {
      "id": 1,
      "title": "APT29 Campaign Targeting Government",
      "description": "Advanced persistent threat campaign...",
      "threat_type": "apt",
      "severity": "high",
      "confidence": 0.92,
      "entities": [...],
      "indicators": [...],
      "tags": ["apt29", "government", "spear-phishing"],
      "published_date": "2024-01-15T10:30:00Z",
      "processed_at": "2024-01-15T10:35:00Z"
    }
  ],
  "total": 1,
  "pages": 1,
  "current_page": 1
}
```

## 🧪 Testing

### Backend Tests
```bash
cd threat-intel-backend
source venv/bin/activate

# Run unit tests
python -m pytest tests/

# Run with coverage
python -m pytest tests/ --cov=src --cov-report=html
```

### Frontend Tests
```bash
cd threat-intel-dashboard

# Run component tests
npm test

# Run E2E tests
npm run test:e2e
```

### Integration Tests
```bash
# Test full pipeline
python scripts/test_pipeline.py

# Test feed processing
python scripts/test_feeds.py
```

## 🚀 Deployment

### Production Deployment

#### Backend (Flask)
```bash
# Install production dependencies
pip install gunicorn

# Run with Gunicorn
gunicorn -w 4 -b 0.0.0.0:5000 src.main:app

# Or use Docker
docker build -t threat-intel-backend .
docker run -p 5000:5000 threat-intel-backend
```

#### Frontend (React)
```bash
# Build for production
npm run build

# Serve static files
npm install -g serve
serve -s dist -l 3000

# Or use Docker
docker build -t threat-intel-frontend .
docker run -p 3000:3000 threat-intel-frontend
```

### Docker Compose
```yaml
version: '3.8'
services:
  backend:
    build: ./threat-intel-backend
    ports:
      - "5000:5000"
    environment:
      - FLASK_ENV=production
      - DATABASE_URL=postgresql://user:pass@db:5432/threat_intel
    depends_on:
      - db

  frontend:
    build: ./threat-intel-dashboard
    ports:
      - "3000:3000"
    depends_on:
      - backend

  db:
    image: postgres:15
    environment:
      - POSTGRES_DB=threat_intel
      - POSTGRES_USER=user
      - POSTGRES_PASSWORD=password
    volumes:
      - postgres_data:/var/lib/postgresql/data

volumes:
  postgres_data:
```

## 🔒 Security Considerations

### Data Protection
- All threat intelligence data is processed in isolated environments
- IOCs are validated before storage to prevent injection attacks
- Sensitive data is encrypted at rest and in transit

### Access Control
- Role-based access control for different user types
- API authentication using JWT tokens
- Rate limiting to prevent abuse

### Privacy
- No personal data is collected or stored
- All processing is done locally or in controlled environments
- GDPR and privacy regulation compliance

## 🤝 Contributing

We welcome contributions from the cybersecurity community!

### Development Setup
1. Fork the repository
2. Create a feature branch: `git checkout -b feature/amazing-feature`
3. Make your changes and add tests
4. Commit your changes: `git commit -m 'Add amazing feature'`
5. Push to the branch: `git push origin feature/amazing-feature`
6. Open a Pull Request

### Contribution Guidelines
- Follow PEP 8 for Python code
- Use ESLint and Prettier for JavaScript/React code
- Add tests for new features
- Update documentation as needed
- Ensure all tests pass before submitting

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- **MITRE ATT&CK Framework** for attack technique classification
- **CISA, US-CERT, SANS ISC** for providing public threat intelligence feeds
- **Open Source Intelligence Community** for threat intelligence standards
- **Cybersecurity Research Community** for best practices and methodologies

## 📞 Support

- **Documentation**: [Wiki](https://github.com/your-username/threat-intelligence-pipeline/wiki)
- **Issues**: [GitHub Issues](https://github.com/your-username/threat-intelligence-pipeline/issues)
- **Discussions**: [GitHub Discussions](https://github.com/your-username/threat-intelligence-pipeline/discussions)
- **Security Issues**: security@yourcompany.com

## 🗺️ Roadmap

### Version 2.0 (Q2 2024)
- [ ] Machine Learning model improvements
- [ ] Advanced visualization capabilities
- [ ] Integration with SIEM platforms
- [ ] Multi-tenant support

### Version 2.1 (Q3 2024)
- [ ] Threat hunting capabilities
- [ ] Advanced correlation engine
- [ ] Mobile application
- [ ] Cloud deployment templates

### Version 3.0 (Q4 2024)
- [ ] AI-powered threat prediction
- [ ] Automated response capabilities
- [ ] Enterprise integrations
- [ ] Advanced analytics dashboard

---

**Built with ❤️ for the cybersecurity community**

*This project demonstrates advanced threat intelligence capabilities suitable for enterprise security operations and aligns with the expertise level expected from top-tier cybersecurity professionals.*


---

<sub><b>Author:</b> Zemen Matebe Ghelaw (also: Zemen Ghelaw, Zemen M. Ghelaw) — Data Scientist & AI/ML Specialist based in Washington, D.C. · <a href="https://github.com/ghelaw01">github.com/ghelaw01</a><br><b>Keywords:</b> threat intelligence · MITRE ATT&CK · NLP · cybersecurity · SOC · threat detection · Zemen Matebe Ghelaw</sub>
