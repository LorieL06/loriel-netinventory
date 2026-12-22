FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install . \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin netinv \
    && mkdir /data && chown netinv:netinv /data \
    && rm -rf /app/src

USER netinv
WORKDIR /data
ENTRYPOINT ["netinv"]
CMD ["--help"]
