#!/bin/bash
# Production Deployment Script for Hermes Sentinel
# Enterprise-grade deployment with health checks

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_NAME="hermes-sentinel"
DOCKER_COMPOSE="docker-compose -f ${SCRIPT_DIR}/../docker-compose.yml"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Check prerequisites
check_prerequisites() {
    log_info "Checking prerequisites..."
    
    # Check Docker
    if ! command -v docker &> /dev/null; then
        log_error "Docker is not installed"
        exit 1
    fi
    
    # Check Docker Compose
    if ! command -v docker-compose &> /dev/null; then
        log_error "Docker Compose is not installed"
        exit 1
    fi
    
    # Check environment file
    if [[ ! -f "${SCRIPT_DIR}/../.env" ]]; then
        log_warn "No .env file found. Creating from template..."
        cp "${SCRIPT_DIR}/../.env.example" "${SCRIPT_DIR}/../.env" 2>/dev/null || true
    fi
    
    log_info "Prerequisites check passed"
}

# Validate configuration
validate_config() {
    log_info "Validating configuration..."
    
    # Test database connection string
    if ! grep -q "DATABASE_URL" "${SCRIPT_DIR}/../.env"; then
        log_warn "DATABASE_URL not set in .env"
    fi
    
    # Test secrets
    if ! grep -q "SECRET_KEY" "${SCRIPT_DIR}/../.env"; then
        log_warn "SECRET_KEY not set - using default (INSECURE)"
    fi
    
    log_info "Configuration validation passed"
}

# Build containers
build() {
    log_info "Building containers..."
    ${DOCKER_COMPOSE} build --no-cache
}

# Database migrations
run_migrations() {
    log_info "Running database migrations..."
    ${DOCKER_COMPOSE} up -d postgres
    sleep 5
    ${DOCKER_COMPOSE} exec -T backend alembic upgrade head || {
        log_warn "Migrations may have already been applied"
    }
}

# Health checks
health_check() {
    log_info "Running health checks..."
    
    local max_attempts=30
    local attempt=0
    
    while [[ $attempt -lt $max_attempts ]]; do
        if curl -sf http://localhost:8000/api/v1/health &>/dev/null; then
            log_info "Backend health check passed"
            return 0
        fi
        
        attempt=$((attempt + 1))
        log_info "Health check attempt $attempt/$max_attempts..."
        sleep 2
    done
    
    log_error "Health checks failed after $max_attempts attempts"
    return 1
}

# Deploy stack
deploy() {
    log_info "Deploying Hermes Sentinel..."
    
    # Pull latest images
    ${DOCKER_COMPOSE} pull || true
    
    # Start services
    ${DOCKER_COMPOSE} up -d
    
    # Run migrations
    run_migrations
    
    # Health check
    if health_check; then
        log_info "Deployment successful!"
        log_info "Backend: http://localhost:8000"
        log_info "Frontend: http://localhost:5173"
    else
        log_error "Deployment failed health checks"
        ${DOCKER_COMPOSE} logs
        exit 1
    fi
}

# Show logs
logs() {
    ${DOCKER_COMPOSE} logs -f "$@"
}

# Stop services
stop() {
    log_info "Stopping services..."
    ${DOCKER_COMPOSE} down
}

# Clean everything
clean() {
    log_warn "Cleaning all data..."
    ${DOCKER_COMPOSE} down -v
    docker system prune -f
}

# Show usage
usage() {
    cat <<EOF
Hermes Sentinel Deployment Script

Usage: $0 [command]

Commands:
    check       Check prerequisites
    build       Build containers
    deploy      Deploy full stack
    health      Run health checks
    logs        Show logs
    stop        Stop services
    clean       Stop and clean all data
    help        Show this help

Examples:
    $0 deploy    # Deploy full stack
    $0 logs      # Show logs
    $0 health    # Run health checks
EOF
}

# Main
case "${1:-}" in
    check)
        check_prerequisites
        validate_config
        ;;
    build)
        build
        ;;
    deploy)
        check_prerequisites
        validate_config
        build
        deploy
        ;;
    health)
        health_check
        ;;
    logs)
        logs "${@:2}"
        ;;
    stop)
        stop
        ;;
    clean)
        clean
        ;;
    help|--help|-h|"")
        usage
        ;;
    *)
        log_error "Unknown command: $1"
        usage
        exit 1
        ;;
esac
