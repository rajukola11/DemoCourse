FROM python:3.12-slim

# Set workdir inside container
WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the whole backend project into the container
COPY . .

# Make sure Python sees /app
ENV PYTHONPATH=/app

# Run FastAPI app
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
