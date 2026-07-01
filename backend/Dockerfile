FROM python:3.11-slim as base

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1
ENV PYTHONFAULTHANDLER=1

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Development stage
FROM base as development

WORKDIR /app

# Install Poetry
RUN pip install poetry

# Copy poetry files
COPY pyproject.toml poetry.lock* ./

# Configure poetry to not create virtualenv
RUN poetry config virtualenvs.create false

# Install dependencies
RUN poetry install --no-interaction --no-ansi

# Copy application code
COPY . .

# Production stage
FROM base as production

WORKDIR /app

# Install security tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    wget \
    nmap \
    dnsutils \
    openssl \
    && rm -rf /var/lib/apt/lists/*

# Install Poetry
RUN pip install poetry

# Copy poetry files
COPY pyproject.toml poetry.lock* ./

# Configure poetry
RUN poetry config virtualenvs.create false

# Install production dependencies
RUN poetry install --no-interaction --no-ansi --without dev

# Copy application code
COPY . .

# Create non-root user
RUN useradd -m -u 1000 hermes && chown -R hermes:hermes /app
USER hermes

# Expose port
EXPOSE 8000

# Run the application
CMD ["uvicorn", "hermes_sentinel.main:app", "--host", "0.0.0.0", "--port", "8000"]
