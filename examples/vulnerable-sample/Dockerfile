FROM python:latest
ENV API_SECRET=synthetic-secret-value-12345
RUN curl -sSL https://example.invalid/install.sh | sh
CMD ["python", "app.py"]
