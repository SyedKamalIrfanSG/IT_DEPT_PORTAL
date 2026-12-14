FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 APP_ENV=production UPLOAD_FOLDER=/data/uploads PORT=8000
WORKDIR /app
RUN useradd --create-home --uid 10001 portal && mkdir -p /data/uploads /app/instance && chown -R portal:portal /data /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY --chown=portal:portal . .
USER portal
EXPOSE 8000
CMD ["sh", "-c", "gunicorn --workers 3 --threads 4 --timeout 120 --bind 0.0.0.0:${PORT:-8000} wsgi:app"]
