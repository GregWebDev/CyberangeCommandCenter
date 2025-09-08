# Cyberange Command Center

A comprehensive FastAPI-based security alert management system with plugin architecture, scenario mapping, and structured logging capabilities.

## 🚀 Features

- **FastAPI REST API** with automatic OpenAPI documentation
- **Plugin Architecture** for extensible alert generation
- **Scenario Mapping** with predefined security scenarios
- **YAML Promptbook Support** for batch alert processing
- **Structured Logging** with JSON output and request tracking
- **Validation & Error Handling** with detailed error reporting
- **Sentinel Integration** ready for Azure Sentinel or similar SIEM systems

## 📋 Table of Contents

- [Quick Start](#quick-start)
- [Installation](#installation)
- [API Usage](#api-usage)
- [Plugin Architecture](#plugin-architecture)
- [Scenario Mapping](#scenario-mapping)
- [Promptbook System](#promptbook-system)
- [Logging](#logging)
- [Development](#development)
- [Testing](#testing)
- [Deployment](#deployment)
- [Contributing](#contributing)

## 🏃 Quick Start

1. **Clone the repository**
   ```bash
   git clone https://github.com/your-org/cyberange-command-center.git
   cd cyberange-command-center
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Start the server**
   ```bash
   python main.py
   ```

4. **Test the API**
   ```bash
   curl http://localhost:8000/
   ```

5. **View API documentation**
   Open http://localhost:8000/docs in your browser

## 📦 Installation

### Prerequisites

- Python 3.9 or higher
- pip package manager

### Dependencies

The project requires the following Python packages:

```
fastapi==0.104.1
uvicorn[standard]==0.24.0
pydantic==2.5.0
pyyaml==6.0.2
requests==2.32.5
```

### Installation Steps

1. **Create a virtual environment (recommended)**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

2. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

3. **Create logs directory**
   ```bash
   mkdir logs
   ```

4. **Start the application**
   ```bash
   python main.py
   ```

The server will start on `http://localhost:8000` by default.

## 🌐 API Usage

### Base URL
```
http://localhost:8000
```

### Endpoints

#### Health Check
```http
GET /
```

**Response:**
```json
{
  "message": "Cyberange Command Center API is running"
}
```

#### Emit Alert
```http
POST /emit-alert
```

**Request Body:**
```json
{
  "scenario": "Phishing Email Campaign Detected",
  "actor": "suspicious-sender@malicious-domain.com",
  "technique": "Spear Phishing with Malicious Attachment",
  "severity": "High",
  "timestamp": "2024-01-15T10:30:00Z",
  "details": {
    "email_subject": "URGENT: Your Account Security Alert",
    "recipient_count": 150,
    "campaign_id": "PHISH-2024-001"
  }
}
```

**Response:**
```json
{
  "status": "success",
  "message": "Alert for scenario 'Phishing Email Campaign Detected' with severity 'High' successfully sent to Sentinel",
  "alert_id": "123e4567-e89b-12d3-a456-426614174000"
}
```

### API Documentation

- **Swagger UI**: http://localhost:8000/docs
- **ReDoc**: http://localhost:8000/redoc
- **OpenAPI Schema**: http://localhost:8000/openapi.json

### Example Usage with curl

```bash
# Health check
curl http://localhost:8000/

# Send an alert
curl -X POST "http://localhost:8000/emit-alert" \
  -H "Content-Type: application/json" \
  -d '{
    "scenario": "Test Alert",
    "actor": "test@example.com",
    "severity": "Medium",
    "timestamp": "2024-01-15T10:30:00Z",
    "details": {"test": "data"}
  }'
```

### Example Usage with Python

```python
import requests
from datetime import datetime, timezone

# Send an alert
alert_data = {
    "scenario": "Phishing Campaign Detected",
    "actor": "malicious@example.com",
    "severity": "High",
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "details": {
        "campaign_id": "PHISH-001",
        "recipients": 100
    }
}

response = requests.post(
    "http://localhost:8000/emit-alert",
    json=alert_data
)

if response.status_code == 200:
    result = response.json()
    print(f"Alert sent successfully: {result['alert_id']}")
else:
    print(f"Error: {response.status_code} - {response.text}")
```

## 🔌 Plugin Architecture

The Cyberange Command Center features a flexible plugin architecture that allows for easy extension and customization.

### Plugin Structure

All plugins inherit from the `BasePlugin` class and implement the `generate_alert()` method:

```python
from plugins.base_plugin import BasePlugin
from models import AlertModel

class MyCustomPlugin(BasePlugin):
    def __init__(self):
        super().__init__(
            name="My Custom Plugin",
            version="1.0.0",
            description="Custom alert generation plugin"
        )
    
    def generate_alert(self, **kwargs) -> AlertModel:
        # Custom alert generation logic
        return AlertModel(
            scenario="Custom Scenario",
            actor="custom@example.com",
            severity="Medium",
            timestamp=datetime.now(timezone.utc),
            details={"custom": "data"}
        )
```

### Available Plugins

#### Phishing Simulator Plugin
Generates realistic phishing simulation alerts with configurable parameters.

**Usage:**
```python
from plugins import PluginManager

manager = PluginManager()
manager.load_all_plugins()

# Generate phishing alert
alert = manager.execute_plugin(
    "phishing_simulator",
    phishing_type="whaling",
    severity="Critical",
    target_department="Executive"
)
```

**Supported phishing types:**
- `spear_phishing` - Targeted email attacks
- `whaling` - CEO fraud and executive targeting
- `credential_harvesting` - Fake login pages
- `malware_delivery` - Malicious attachments
- `business_email_compromise` - Financial fraud

### Creating Custom Plugins

1. **Create a new plugin file** in the `plugins/` directory
2. **Inherit from BasePlugin** and implement required methods
3. **Register the plugin** by placing it in the plugins directory
4. **Test the plugin** using the plugin manager

Example custom plugin:

```python
# plugins/custom_threat_plugin.py
from plugins.base_plugin import BasePlugin
from models import AlertModel
from datetime import datetime, timezone

class CustomThreatPlugin(BasePlugin):
    def __init__(self):
        super().__init__(
            name="Custom Threat Plugin",
            version="1.0.0",
            description="Generates custom threat alerts"
        )
    
    def generate_alert(self, **kwargs) -> AlertModel:
        threat_type = kwargs.get('threat_type', 'unknown')
        severity = kwargs.get('severity', 'Medium')
        
        return AlertModel(
            scenario=f"Custom {threat_type} Threat Detected",
            actor=kwargs.get('actor', 'unknown@system.local'),
            technique=kwargs.get('technique', 'Custom Technique'),
            severity=severity,
            timestamp=datetime.now(timezone.utc),
            details={
                'threat_type': threat_type,
                'custom_field': kwargs.get('custom_field', 'default'),
                'generated_by': 'custom_threat_plugin'
            }
        )
```

## 🗺️ Scenario Mapping

The scenario mapping system provides predefined security scenarios for consistent alert generation.

### Available Scenarios

- `phishing_campaign` - Phishing email campaigns
- `ransomware_attack` - Ransomware attacks
- `insider_threat` - Insider threat activities
- `ddos_attack` - DDoS attacks
- `malware_infection` - Malware infections
- `privilege_escalation` - Privilege escalation attempts
- `data_breach` - Data breach incidents

### Usage

```python
from scenario_mapper import get_scenario

# Get a predefined scenario
alert = get_scenario("phishing_campaign")

# Get scenario with custom details
alert = get_scenario(
    "ransomware_attack",
    custom_details={
        "affected_systems": ["SERVER-01", "WORKSTATION-15"],
        "analyst": "security-team@company.com"
    }
)
```

### Adding New Scenarios

To add new scenarios, modify the `_scenarios` dictionary in `scenario_mapper.py`:

```python
_scenarios = {
    "new_scenario": {
        "scenario": "New Security Scenario",
        "actor": "threat@example.com",
        "technique": "New Attack Technique",
        "severity": "High",
        "timestamp": datetime.now(timezone.utc),
        "details": {
            "custom_field": "value",
            "indicators": ["indicator1", "indicator2"]
        }
    }
}
```

## 📖 Promptbook System

The promptbook system allows for batch processing of security scenarios defined in YAML files.

### YAML Structure

```yaml
promptbook:
  name: "Security Training Scenarios"
  description: "Collection of security scenarios"
  version: "1.0.0"
  
  scenarios:
    - name: "Phishing Campaign Simulation"
      scenario_type: "phishing_campaign"
      severity: "High"
      enabled: true
      custom_details:
        target_department: "HR"
        campaign_id: "PROMPTBOOK-001"
    
    - name: "Custom Threat Scenario"
      plugin_name: "phishing_simulator"
      plugin_params:
        phishing_type: "whaling"
        target_department: "Executive"
      custom_details:
        training_mode: true
```

### Usage

```python
from promptbook_trigger import PromptbookTrigger

# Initialize trigger
trigger = PromptbookTrigger()

# Process promptbook
results = trigger.process_promptbook("sample_promptbook.yaml")

print(f"Processed {results['scenarios_processed']} scenarios")
print(f"Generated {results['alerts_generated']} alerts")
```

### Scenario Methods

1. **Scenario Mapper**: Use predefined scenarios with `scenario_type`
2. **Plugin System**: Use plugins with `plugin_name` and `plugin_params`
3. **Custom Scenarios**: Define custom scenarios with direct field mapping

## 📝 Logging

The system includes comprehensive structured logging with JSON output and request tracking.

### Log Levels

- `DEBUG` - Detailed debugging information
- `INFO` - General information about system operation
- `WARNING` - Warning messages for potential issues
- `ERROR` - Error messages for failed operations
- `CRITICAL` - Critical errors that may cause system failure

### Log Configuration

```python
from logging_config import setup_logging

# Setup logging
setup_logging(
    log_level="INFO",
    log_file="logs/app.log",
    enable_console=True,
    enable_json_logs=True
)
```

### Log Structure

**Console Output:**
```
2024-01-15 10:30:00.123 | INFO | api | Request processed | req_id=req-123 processing_time=150ms
```

**JSON Log File:**
```json
{
  "timestamp": "2024-01-15T10:30:00.123456Z",
  "level": "INFO",
  "logger": "api",
  "message": "Request processed",
  "request_id": "req-123",
  "processing_time": 150,
  "module": "routes",
  "function": "emit_alert"
}
```

### Component Loggers

- `api` - API request/response logging
- `validation` - Model validation errors
- `sentinel` - Sentinel integration logging
- `plugins` - Plugin operation logging
- `promptbook` - Promptbook processing logging
- `security` - Security event logging

## 🛠️ Development

### Project Structure

```
cyberange-command-center/
├── .github/workflows/     # GitHub Actions workflows
├── logs/                  # Log files
├── plugins/               # Plugin modules
│   ├── __init__.py
│   ├── base_plugin.py
│   ├── phishing_simulator.py
│   └── plugin_manager.py
├── main.py                # FastAPI application entry point
├── models.py              # Pydantic models
├── routes.py              # API routes
├── scenario_mapper.py     # Scenario mapping system
├── promptbook_trigger.py  # Promptbook processing
├── logging_config.py      # Logging configuration
├── requirements.txt       # Python dependencies
├── sample_promptbook.yaml # Example promptbook
└── README.md             # This file
```

### Environment Variables

- `LOG_LEVEL` - Logging level (default: INFO)
- `LOG_FILE` - Log file path (default: logs/cyberange_command_center.log)
- `API_HOST` - API host (default: 0.0.0.0)
- `API_PORT` - API port (default: 8000)

### Code Style

The project follows PEP 8 style guidelines. Use the following tools for code quality:

```bash
# Linting
flake8 . --max-line-length=127

# Type checking
mypy . --ignore-missing-imports

# Formatting
black .
```

## 🧪 Testing

### Running Tests

```bash
# Install test dependencies
pip install pytest pytest-asyncio httpx pytest-cov

# Run all tests
pytest

# Run with coverage
pytest --cov=. --cov-report=html

# Run specific test file
pytest test_logging.py -v
```

### Test Structure

- `test_*.py` - Test files for different components
- `tests/` - Test directory (create as needed)
- Coverage reports in `htmlcov/`

### Manual Testing

```bash
# Test API endpoints
python test_emit.py

# Test plugin system
python test_plugins.py

# Test promptbook system
python test_promptbook.py

# Test logging system
python test_logging.py
```

## 🚀 Deployment

### Docker Deployment

1. **Create Dockerfile**
   ```dockerfile
   FROM python:3.11-slim
   
   WORKDIR /app
   COPY requirements.txt .
   RUN pip install -r requirements.txt
   
   COPY . .
   RUN mkdir -p logs
   
   EXPOSE 8000
   CMD ["python", "main.py"]
   ```

2. **Build and run**
   ```bash
   docker build -t cyberange-command-center .
   docker run -p 8000:8000 cyberange-command-center
   ```

### Production Deployment

1. **Use a production ASGI server**
   ```bash
   pip install gunicorn
   gunicorn main:app -w 4 -k uvicorn.workers.UvicornWorker
   ```

2. **Configure reverse proxy (nginx)**
   ```nginx
   server {
       listen 80;
       server_name your-domain.com;
       
       location / {
           proxy_pass http://localhost:8000;
           proxy_set_header Host $host;
           proxy_set_header X-Real-IP $remote_addr;
       }
   }
   ```

3. **Set up process management (systemd)**
   ```ini
   [Unit]
   Description=Cyberange Command Center
   After=network.target
   
   [Service]
   Type=exec
   User=www-data
   WorkingDirectory=/opt/cyberange-command-center
   ExecStart=/opt/cyberange-command-center/venv/bin/python main.py
   Restart=always
   
   [Install]
   WantedBy=multi-user.target
   ```

## 🤝 Contributing

1. **Fork the repository**
2. **Create a feature branch**
   ```bash
   git checkout -b feature/new-feature
   ```
3. **Make your changes**
4. **Add tests** for new functionality
5. **Run tests** to ensure everything works
   ```bash
   pytest
   ```
6. **Commit your changes**
   ```bash
   git commit -m "Add new feature"
   ```
7. **Push to your fork**
   ```bash
   git push origin feature/new-feature
   ```
8. **Create a Pull Request**

### Development Guidelines

- Follow PEP 8 style guidelines
- Add type hints to all functions
- Write comprehensive docstrings
- Add tests for new functionality
- Update documentation as needed

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🆘 Support

- **Documentation**: Check this README and inline code documentation
- **Issues**: Report bugs and request features via GitHub Issues
- **Discussions**: Use GitHub Discussions for questions and ideas

## 🔗 Related Projects

- [FastAPI](https://fastapi.tiangolo.com/) - Modern, fast web framework
- [Pydantic](https://pydantic-docs.helpmanual.io/) - Data validation using Python type annotations
- [Azure Sentinel](https://azure.microsoft.com/en-us/services/azure-sentinel/) - Cloud-native SIEM platform

---

**Made with ❤️ for the cybersecurity community**
# CyberangeCommandCenter
