# syntax=docker/dockerfile:1

# ---- deps: install all deps (incl. dev) for the build stage ----
FROM node:26-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci

# ---- build: compile TypeScript to dist/ ----
FROM node:26-alpine AS build
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

# ---- prod-deps: install only production deps for the final image ----
FROM node:26-alpine AS prod-deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

# ---- runtime: minimal final image ----
FROM node:26-alpine AS runtime
ENV NODE_ENV=production
ENV DATA_DIR=/data
ENV PORT=8080
# Inside a container the API must listen on all interfaces to be reachable through
# a published port; outside Docker, toolsentry start defaults to 127.0.0.1.
ENV HOST=0.0.0.0
WORKDIR /app

RUN addgroup -S toolsentry && adduser -S toolsentry -G toolsentry \
  && mkdir -p /data && chown -R toolsentry:toolsentry /data /app

COPY --from=prod-deps --chown=toolsentry:toolsentry /app/node_modules ./node_modules
COPY --from=build --chown=toolsentry:toolsentry /app/dist ./dist
COPY --chown=toolsentry:toolsentry package.json ./

USER toolsentry
EXPOSE 8080
VOLUME ["/data"]

ENTRYPOINT ["node", "dist/cli/index.js"]
CMD ["start"]
