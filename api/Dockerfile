FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app

COPY requirements.txt requirements-dev.txt ./
ARG DEV=false
RUN pip install -r requirements.txt && if [ "$DEV" = "true" ]; then pip install -r requirements-dev.txt; fi

COPY . .
RUN useradd --create-home --uid 10001 app
USER app

EXPOSE 8000
