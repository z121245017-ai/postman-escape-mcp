FROM node:22-alpine

WORKDIR /app

ENV NODE_ENV=production

COPY --chown=node:node package.json LICENSE README.md glama.json action.yml ./
COPY --chown=node:node bin ./bin
COPY --chown=node:node src ./src

USER node

ENTRYPOINT ["node", "/app/bin/postman-escape-mcp.mjs"]
