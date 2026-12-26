FROM python:3.12-slim

# Install system dependencies required for build and runtime tools
# hadolint ignore=DL3008
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    libmagic1 \
    libmagic-dev \
    && rm -rf /var/lib/apt/lists/*

# Install poetry and configure to avoid virtualenv creation inside container
RUN pip install --no-cache-dir poetry==2.4.1 && poetry config virtualenvs.create false

WORKDIR /code

# Set Python environment variables
ENV PYTHONPATH=/code
ENV PYTHONUNBUFFERED=1

# Copy dependency definition files first for optimal Docker layer caching
COPY ./pyproject.toml ./README.md ./poetry.lock* ./

# Install Python dependencies using poetry
RUN poetry install --no-interaction --no-ansi --no-root --only main

# Copy application source code and assets
COPY ./src ./src
COPY ./alembic.ini ./alembic.ini
COPY ./migrations ./migrations

# Expose FastAPI backend port
EXPOSE 8000

# Run FastAPI app via uvicorn
CMD ["uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8000"]
