FROM python:3.12.12-slim AS build
WORKDIR /build
COPY backend/requirements.txt backend/requirements.lock ./
RUN pip install --no-cache-dir pip==26.3 && pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt -c requirements.lock pip==26.3

FROM python:3.12.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN groupadd --gid 10001 app && useradd --uid 10001 --gid app --create-home app
WORKDIR /app/backend
COPY --from=build /wheels /wheels
COPY backend/requirements.txt .
RUN pip install --no-cache-dir --no-index --find-links=/wheels pip==26.3 && pip install --no-cache-dir --no-index --find-links=/wheels -r requirements.txt && rm -rf /wheels
COPY --chown=app:app backend /app/backend
COPY --chown=app:app ml/artifacts /app/ml/artifacts
RUN mkdir -p /app/reputation && chown app:app /app/reputation
USER app
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health',timeout=3)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log", "--no-proxy-headers"]
