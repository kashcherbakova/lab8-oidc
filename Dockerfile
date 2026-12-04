FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
# Client session lifetime, minutes
ENV SESSION_EXPIRES_IN_MINUTES=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY crypto_lib ./crypto_lib
COPY server ./server
EXPOSE 8000
CMD ["uvicorn", "server.main:app", "--host", "0.0.0.0", "--port", "8000"]
