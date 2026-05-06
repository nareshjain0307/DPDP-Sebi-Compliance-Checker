FROM python:3.9-slim

WORKDIR /app

# Install system dependencies (minimal needed for the app)
RUN apt-get update && apt-get install -y \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Create necessary directories
RUN mkdir -p uploads

EXPOSE 5000

# Environment variables
ENV FLASK_APP=app.py
ENV FLASK_ENV=development
ENV FLASK_DEBUG=1

# Run the application with Flask dev server (to see print statements)
CMD ["python", "-m", "flask", "run", "--host", "0.0.0.0"]
