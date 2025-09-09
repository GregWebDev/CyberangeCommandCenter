# Project Structure Overview

This document provides a comprehensive overview of the Cyberange Command Center project structure and components.

## 📁 Directory Structure

```
cyberange-command-center/
├── .github/
│   └── workflows/
│       └── ci.yml                    # GitHub Actions CI/CD pipeline
├── logs/                             # Log files directory
├── plugins/                          # Plugin system
│   ├── __init__.py                   # Plugin package initialization
│   ├── base_plugin.py                # Base plugin interface
│   ├── phishing_simulator.py         # Phishing simulation plugin
│   └── plugin_manager.py             # Plugin management system
├── .dockerignore                     # Docker ignore file
├── .github/workflows/ci.yml          # CI/CD workflow
├── docker-compose.yml                # Docker Compose configuration
├── Dockerfile                        # Docker container definition
├── main.py                           # FastAPI application entry point
├── models.py                         # Pydantic data models
├── nginx.conf                        # Nginx reverse proxy configuration
├── promptbook_trigger.py             # YAML promptbook processing
├── PROJECT_STRUCTURE.md              # This file
├── README.md                         # Project documentation
├── requirements.txt                  # Python dependencies
├── routes.py                         # API route definitions
├── sample_promptbook.yaml            # Example YAML promptbook
├── scenario_mapper.py                # Predefined scenario mapping
├── logging_config.py                 # Structured logging configuration
├── test_*.py                         # Test scripts
├── example_*.py                      # Usage examples
└── validate_setup.py                 # Setup validation script
```

## 🏗️ Architecture Components

### Core Application
- **`main.py`** - FastAPI application entry point with server configuration
- **`routes.py`** - API endpoint definitions and request handling
- **`models.py`** - Pydantic models for data validation and serialization

### Plugin System
- **`plugins/base_plugin.py`** - Abstract base class for all plugins
- **`plugins/phishing_simulator.py`** - Sample phishing simulation plugin
- **`plugins/plugin_manager.py`** - Plugin loading and management system

### Scenario Management
- **`scenario_mapper.py`** - Predefined security scenario mapping
- **`promptbook_trigger.py`** - YAML-based batch scenario processing

### Logging & Monitoring
- **`logging_config.py`** - Structured logging with JSON output
- **`logs/`** - Directory for log files (created at runtime)

### Configuration & Deployment
- **`requirements.txt`** - Python package dependencies
- **`Dockerfile`** - Container image definition
- **`docker-compose.yml`** - Multi-container orchestration
- **`nginx.conf`** - Reverse proxy configuration

### Testing & Validation
- **`validate_setup.py`** - Comprehensive setup validation
- **`test_*.py`** - Component-specific test scripts
- **`example_*.py`** - Usage examples and demonstrations

### CI/CD & Documentation
- **`.github/workflows/ci.yml`** - GitHub Actions workflow
- **`README.md`** - Comprehensive project documentation
- **`PROJECT_STRUCTURE.md`** - This architecture overview

## 🔄 Data Flow

```
API Request → routes.py → models.py (validation) → 
Plugin/Scenario Mapper → AlertModel → Sentinel Integration → 
Response + Logging
```

## 🧩 Component Interactions

### 1. API Layer (`routes.py`)
- Receives HTTP requests
- Validates input using Pydantic models
- Calls appropriate processing functions
- Returns structured responses
- Logs all operations

### 2. Data Models (`models.py`)
- Defines AlertModel structure
- Validates field values and types
- Provides serialization/deserialization
- Logs validation errors

### 3. Plugin System (`plugins/`)
- Loads and manages plugins dynamically
- Executes plugin-specific alert generation
- Provides plugin lifecycle management
- Supports plugin configuration

### 4. Scenario Mapping (`scenario_mapper.py`)
- Provides predefined security scenarios
- Supports custom scenario parameters
- Generates consistent alert structures
- Enables scenario reuse

### 5. Promptbook Processing (`promptbook_trigger.py`)
- Parses YAML promptbook files
- Extracts scenario metadata
- Supports multiple generation methods
- Processes scenarios in batch

### 6. Logging System (`logging_config.py`)
- Provides structured JSON logging
- Supports multiple log levels
- Includes request tracking
- Enables performance monitoring

## 🚀 Deployment Options

### Development
```bash
python main.py
```

### Docker
```bash
docker build -t cyberange-command-center .
docker run -p 8000:8000 cyberange-command-center
```

### Docker Compose
```bash
docker-compose up -d
```

### Production
```bash
gunicorn main:app -w 4 -k uvicorn.workers.UvicornWorker
```

## 🔧 Configuration

### Environment Variables
- `LOG_LEVEL` - Logging verbosity (DEBUG, INFO, WARNING, ERROR, CRITICAL)
- `LOG_FILE` - Log file path
- `API_HOST` - API server host
- `API_PORT` - API server port

### Logging Configuration
- Console output with colors
- JSON file output for analysis
- Request ID tracking
- Performance metrics

### Plugin Configuration
- Automatic plugin discovery
- Plugin-specific parameters
- Enable/disable functionality
- Configuration validation

## 📊 Monitoring & Observability

### Logging
- Structured JSON logs
- Request/response tracking
- Performance metrics
- Error classification

### Health Checks
- API endpoint monitoring
- Docker health checks
- Nginx health endpoints

### Metrics
- Request processing time
- Alert generation metrics
- Plugin execution statistics
- Error rates and types

## 🔒 Security Considerations

### Input Validation
- Pydantic model validation
- Field type checking
- Severity level validation
- Timestamp validation

### Security Headers
- X-Frame-Options
- X-Content-Type-Options
- X-XSS-Protection

### Container Security
- Non-root user execution
- Minimal base image
- Dependency scanning
- Health checks

## 🧪 Testing Strategy

### Unit Tests
- Model validation tests
- Plugin functionality tests
- Scenario mapping tests
- Logging system tests

### Integration Tests
- API endpoint tests
- Plugin system integration
- Promptbook processing
- End-to-end workflows

### CI/CD Pipeline
- Multi-Python version testing
- Linting and type checking
- Security scanning
- Docker image building

## 📈 Scalability Considerations

### Horizontal Scaling
- Stateless API design
- Load balancer support
- Container orchestration
- Database externalization

### Performance Optimization
- Async request handling
- Plugin caching
- Log rotation
- Resource monitoring

### Monitoring
- Application metrics
- Infrastructure monitoring
- Alert generation tracking
- Performance analysis

This architecture provides a robust, scalable, and maintainable foundation for the Cyberange Command Center security alert management system.
