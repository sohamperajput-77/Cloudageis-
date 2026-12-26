FROM node:24-bookworm-slim AS client
WORKDIR /build
COPY package*.json ./
RUN npm ci
COPY .env.production index.html vite.config.ts tsconfig.json ./
COPY public public
COPY src src
RUN npm run build
FROM python:3.12-slim
WORKDIR /service
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -m aegis
COPY app.py clouds.py ./
COPY migrations migrations
COPY --from=client /build/dist dist
USER aegis
ENV ENVIRONMENT=production
CMD ["sh","-c","python -m flask db upgrade && exec gunicorn --threads 4 --bind 0.0.0.0:${PORT:-8000} app:app"]
