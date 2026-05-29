FROM python:3.11.9-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy the agent application code
COPY agent/ /app/agent/

# Expose any ports if required (none for CLI agent normally, but here for completeness)
ENV PYTHONUNBUFFERED=1

CMD ["python", "-m", "agent"]
