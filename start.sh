#!/bin/bash

# AI Bug Hunter Platform Startup Script
# This script sets up and starts the complete AI Bug Hunter platform

set -e

echo "🚀 Starting AI Bug Hunter - Advanced Vulnerability Scanning Platform"
echo "================================================================="

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Function to print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check if required commands exist
check_dependencies() {
    print_status "Checking dependencies..."
    
    if ! command -v docker &> /dev/null; then
        print_error "Docker is not installed. Please install Docker first."
        exit 1
    fi
    
    if ! command -v docker-compose &> /dev/null; then
        print_error "Docker Compose is not installed. Please install Docker Compose first."
        exit 1
    fi
    
    print_success "All dependencies are installed"
}

# Check environment configuration
check_environment() {
    print_status "Checking environment configuration..."
    
    if [ ! -f .env ]; then
        print_warning ".env file not found. Creating from template..."
        cp .env.example .env
        print_warning "Please edit .env file with your configuration before continuing"
        print_warning "Required: OPENAI_API_KEY, SECRET_KEY, DB_PASSWORD"
        exit 1
    fi
    
    # Source environment variables
    source .env
    
    # Check critical environment variables
    if [ -z "$OPENAI_API_KEY" ]; then
        print_error "OPENAI_API_KEY is not set in .env file"
        exit 1
    fi
    
    if [ -z "$SECRET_KEY" ]; then
        print_error "SECRET_KEY is not set in .env file"
        exit 1
    fi
    
    if [ -z "$DB_PASSWORD" ]; then
        print_error "DB_PASSWORD is not set in .env file"
        exit 1
    fi
    
    print_success "Environment configuration is valid"
}

# Generate secret key if needed
generate_secret_key() {
    if [ "$SECRET_KEY" = "your_super_secret_key_here_at_least_32_characters_long" ]; then
        print_status "Generating secure secret key..."
        SECRET_KEY=$(openssl rand -base64 32)
        sed -i "s/SECRET_KEY=.*/SECRET_KEY=$SECRET_KEY/" .env
        print_success "Secret key generated and saved to .env"
    fi
}

# Start the platform
start_platform() {
    print_status "Starting AI Bug Hunter platform..."
    
    # Pull latest images
    print_status "Pulling Docker images..."
    docker-compose pull
    
    # Start services
    print_status "Starting services..."
    docker-compose up -d
    
    print_status "Waiting for services to be ready..."
    sleep 10
    
    # Check if services are running
    if docker-compose ps | grep -q "Up"; then
        print_success "Platform started successfully!"
    else
        print_error "Some services failed to start. Check logs with: docker-compose logs"
        exit 1
    fi
}

# Initialize database
initialize_database() {
    print_status "Initializing database..."
    
    # Wait for database to be ready
    print_status "Waiting for database to be ready..."
    while ! docker-compose exec -T postgres pg_isready -U ai_bug_hunter_user -d ai_bug_hunter &> /dev/null; do
        sleep 2
    done
    
    # Run database migrations
    print_status "Running database migrations..."
    docker-compose exec -T backend python -c "
import asyncio
from app.services.database import create_tables

async def init_db():
    await create_tables()
    print('Database initialized successfully')

asyncio.run(init_db())
"
    
    print_success "Database initialized"
}

# Create default admin user
create_admin_user() {
    print_status "Creating default admin user..."
    
    docker-compose exec -T backend python -c "
import asyncio
from app.services.database import AsyncSessionLocal
from app.models.user import User
from passlib.context import CryptContext
import uuid

pwd_context = CryptContext(schemes=['bcrypt'], deprecated='auto')

async def create_admin():
    async with AsyncSessionLocal() as session:
        # Check if admin user exists
        from sqlalchemy import select
        result = await session.execute(select(User).where(User.username == 'admin'))
        existing_user = result.scalar_one_or_none()
        
        if not existing_user:
            admin_user = User(
                id=str(uuid.uuid4()),
                username='admin',
                email='admin@aibughunter.com',
                hashed_password=pwd_context.hash('admin123'),
                full_name='System Administrator',
                is_admin=True,
                is_active=True
            )
            session.add(admin_user)
            await session.commit()
            print('Admin user created: admin/admin123')
        else:
            print('Admin user already exists')

asyncio.run(create_admin())
"
    
    print_success "Admin user ready"
}

# Display status and URLs
show_status() {
    echo ""
    echo "🎉 AI Bug Hunter Platform is now running!"
    echo "========================================="
    echo ""
    echo "🌐 Web Dashboard:    http://localhost:3000"
    echo "🔧 Backend API:      http://localhost:8000"
    echo "📚 API Documentation: http://localhost:8000/docs"
    echo "📊 Monitoring:       http://localhost:3001 (Grafana)"
    echo "🔍 Metrics:          http://localhost:9090 (Prometheus)"
    echo ""
    echo "👤 Default Admin User:"
    echo "   Username: admin"
    echo "   Password: admin123"
    echo ""
    echo "⚠️  IMPORTANT SECURITY NOTES:"
    echo "   - Change the default admin password immediately"
    echo "   - Only scan authorized targets"
    echo "   - Follow responsible disclosure practices"
    echo ""
    echo "📋 Useful Commands:"
    echo "   View logs:       docker-compose logs -f [service]"
    echo "   Stop platform:   docker-compose down"
    echo "   Restart:         docker-compose restart"
    echo "   Update:          git pull && docker-compose pull && docker-compose up -d"
    echo ""
    print_success "Setup complete! Happy bug hunting! 🐛🔫"
}

# Main execution
main() {
    check_dependencies
    check_environment
    generate_secret_key
    start_platform
    initialize_database
    create_admin_user
    show_status
}

# Handle interruption
trap 'print_error "Setup interrupted"; exit 1' INT

# Parse command line arguments
case "${1:-start}" in
    "start")
        main
        ;;
    "stop")
        print_status "Stopping AI Bug Hunter platform..."
        docker-compose down
        print_success "Platform stopped"
        ;;
    "restart")
        print_status "Restarting AI Bug Hunter platform..."
        docker-compose restart
        print_success "Platform restarted"
        ;;
    "update")
        print_status "Updating AI Bug Hunter platform..."
        git pull
        docker-compose pull
        docker-compose up -d
        print_success "Platform updated"
        ;;
    "logs")
        docker-compose logs -f ${2:-}
        ;;
    "status")
        docker-compose ps
        ;;
    "help"|"-h"|"--help")
        echo "AI Bug Hunter Platform Management Script"
        echo ""
        echo "Usage: $0 [command]"
        echo ""
        echo "Commands:"
        echo "  start     Start the platform (default)"
        echo "  stop      Stop the platform"
        echo "  restart   Restart the platform"
        echo "  update    Update and restart the platform"
        echo "  logs      View logs (optionally specify service)"
        echo "  status    Show service status"
        echo "  help      Show this help message"
        echo ""
        echo "Examples:"
        echo "  $0 start"
        echo "  $0 logs backend"
        echo "  $0 stop"
        ;;
    *)
        print_error "Unknown command: $1"
        echo "Use '$0 help' for usage information"
        exit 1
        ;;
esac