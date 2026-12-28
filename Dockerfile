FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY gwifi ./gwifi

RUN pip install --no-cache-dir ".[web]"

VOLUME ["/root/.config/gwifi"]
EXPOSE 8787

CMD ["gwifi", "ui", "--host", "0.0.0.0", "--port", "8787", "--no-browser"]
