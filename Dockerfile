FROM node:24-alpine
RUN apk add --no-cache openssl && mkdir -p /app/state && chown node:node /app/state
WORKDIR /app
COPY --chown=node:node dist/ dist/
COPY --chown=node:node receiver/server.mjs receiver/
USER node
EXPOSE 8088 8443
CMD ["node","receiver/server.mjs"]
