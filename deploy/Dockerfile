FROM python:3.12-slim

WORKDIR /app
COPY guardian_core ./guardian_core
COPY sdks ./sdks
COPY pyproject.toml README.md ./

EXPOSE 8080 9090

ENTRYPOINT ["python3", "-m", "guardian_core", "serve", "--shield-host", "0.0.0.0", "--control-host", "0.0.0.0"]
