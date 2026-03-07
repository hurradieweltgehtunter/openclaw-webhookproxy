# Build stage
FROM node:22-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

COPY tsconfig.json tsconfig.build.json ./
COPY src/ ./src/

RUN npx tsc -p tsconfig.build.json

# Production stage
FROM node:22-alpine AS production

# Security: run as non-root user
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

COPY --from=builder /app/dist ./dist

# Create data directory and entrypoint script
RUN mkdir -p /app/data && chown -R appuser:appgroup /app/data

# Entrypoint: fix volume permissions then drop to non-root
# Railway mounts volumes as root, so we chown at runtime before switching user
RUN printf '#!/bin/sh\nchown -R appuser:appgroup /app/data 2>/dev/null || true\nexec su-exec appuser node dist/index.js\n' > /app/entrypoint.sh \
    && chmod +x /app/entrypoint.sh

RUN apk add --no-cache su-exec

# Railway sets PORT automatically
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "require('http').get('http://localhost:' + (process.env.PORT || 3000) + '/health', (r) => process.exit(r.statusCode === 200 ? 0 : 1)).on('error', () => process.exit(1))"

CMD ["/app/entrypoint.sh"]
