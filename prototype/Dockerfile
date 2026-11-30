# Container image for the prototype web app.
FROM python:3.12-slim

# System libraries required by the mssql-python database driver on Linux.
RUN apt-get update && \
    apt-get install -y --no-install-recommends libltdl7 libkrb5-3 libgssapi-krb5-2 && \
    rm -rf /var/lib/apt/lists/*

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
# One worker is enough for the prototype; the long timeout allows for the
# database waking from sleep on the first request.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "1", "--timeout", "120", "app:app"]
