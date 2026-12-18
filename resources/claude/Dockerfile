FROM oven/bun:1.3.14-alpine

RUN apk add --no-cache git curl bash python3

WORKDIR /app

COPY package.json bun.lock* ./
RUN bun install --frozen-lockfile 2>/dev/null || bun install

COPY . .

ENV NODE_TLS_REJECT_UNAUTHORIZED=0
ENV CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
ENV DISABLE_TELEMETRY=1
ENV CLAUDE_CODE_DISABLE_AUTOUPDATES=1
ENV JIANGHU_REWRITE_LOCALHOST=1
ENV JIANGHU_HOST_GATEWAY=host.docker.internal

EXPOSE 3456

HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 \
  CMD curl -sf http://127.0.0.1:3456/health || exit 1

ENV SERVER_PORT=3456
ENV SERVER_HOST=0.0.0.0

CMD ["bun", "--no-env-file", "docker-entry.ts"]
