FROM python:3.12-slim

WORKDIR /app
RUN useradd --create-home --uid 10001 reapay
COPY pyproject.toml README.md LICENSE ./
COPY reapay/ ./reapay/
COPY tests/ ./tests/

RUN pip install --no-cache-dir -e .
USER reapay

ENTRYPOINT ["reapay"]
CMD ["doctor"]
