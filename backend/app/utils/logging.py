import logging
import logging.config
import sys
from pathlib import Path
from ..config import settings


def setup_logging():
    """Setup application logging configuration"""
    
    # Create logs directory if it doesn't exist
    log_dir = Path("logs")
    log_dir.mkdir(exist_ok=True)
    
    # Logging configuration
    config = {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {
            "default": {
                "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
                "datefmt": "%Y-%m-%d %H:%M:%S"
            },
            "detailed": {
                "format": "%(asctime)s - %(name)s - %(levelname)s - %(module)s - %(funcName)s - %(lineno)d - %(message)s",
                "datefmt": "%Y-%m-%d %H:%M:%S"
            },
            "json": {
                "()": "pythonjsonlogger.jsonlogger.JsonFormatter",
                "format": "%(asctime)s %(name)s %(levelname)s %(module)s %(funcName)s %(lineno)d %(message)s"
            }
        },
        "handlers": {
            "console": {
                "class": "logging.StreamHandler",
                "level": "DEBUG" if settings.debug else "INFO",
                "formatter": "default",
                "stream": sys.stdout
            },
            "file": {
                "class": "logging.handlers.RotatingFileHandler",
                "level": "INFO",
                "formatter": "detailed",
                "filename": "logs/app.log",
                "maxBytes": 10485760,  # 10MB
                "backupCount": 5
            },
            "error_file": {
                "class": "logging.handlers.RotatingFileHandler",
                "level": "ERROR",
                "formatter": "detailed",
                "filename": "logs/errors.log",
                "maxBytes": 10485760,  # 10MB
                "backupCount": 5
            },
            "scan_file": {
                "class": "logging.handlers.RotatingFileHandler",
                "level": "INFO",
                "formatter": "detailed",
                "filename": "logs/scans.log",
                "maxBytes": 10485760,  # 10MB
                "backupCount": 10
            },
            "security_file": {
                "class": "logging.handlers.RotatingFileHandler",
                "level": "INFO",
                "formatter": "detailed",
                "filename": "logs/security.log",
                "maxBytes": 10485760,  # 10MB
                "backupCount": 10
            }
        },
        "loggers": {
            "": {  # Root logger
                "level": "DEBUG" if settings.debug else "INFO",
                "handlers": ["console", "file", "error_file"]
            },
            "app.scanners": {
                "level": "INFO",
                "handlers": ["scan_file"],
                "propagate": False
            },
            "app.security": {
                "level": "INFO",
                "handlers": ["security_file"],
                "propagate": False
            },
            "uvicorn": {
                "level": "INFO",
                "handlers": ["console", "file"],
                "propagate": False
            },
            "uvicorn.access": {
                "level": "INFO",
                "handlers": ["file"],
                "propagate": False
            },
            "sqlalchemy.engine": {
                "level": "WARNING",
                "handlers": ["file"],
                "propagate": False
            }
        }
    }
    
    logging.config.dictConfig(config)
    
    # Log startup message
    logger = logging.getLogger(__name__)
    logger.info(f"Logging configured - Debug mode: {settings.debug}")


def get_logger(name: str) -> logging.Logger:
    """Get a logger with the specified name"""
    return logging.getLogger(name)


def log_scan_event(scan_id: str, event: str, details: dict = None):
    """Log scan-related events"""
    logger = logging.getLogger("app.scanners")
    log_data = {"scan_id": scan_id, "event": event}
    if details:
        log_data.update(details)
    logger.info(f"Scan Event: {log_data}")


def log_security_event(event_type: str, details: dict):
    """Log security-related events"""
    logger = logging.getLogger("app.security")
    log_data = {"event_type": event_type}
    log_data.update(details)
    logger.info(f"Security Event: {log_data}")


def log_vulnerability_found(scan_id: str, vulnerability_data: dict):
    """Log when a vulnerability is found"""
    logger = logging.getLogger("app.scanners")
    logger.warning(f"Vulnerability found in scan {scan_id}: {vulnerability_data.get('title', 'Unknown')}")