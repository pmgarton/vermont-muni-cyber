# Container image for the prototype web app.
FROM python:3.12-slim

WORKDIR /app

# Run as a non-root user.
RUN useradd --create-home appuser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the code, owned by the app user, and make sure it is readable
# whatever the file permissions were on the machine that built it.
COPY --chown=appuser:appuser . .
RUN chmod -R u+rwX,go+rX /app

USER appuser

EXPOSE 8000
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "app:app"]
