FROM apify/actor-node:22

COPY --chown=myuser:myuser package*.json ./
RUN npm --quiet set progress=false \
    && npm install --include=dev --audit=false --fund=false

COPY --chown=myuser:myuser tsconfig.json ./
COPY --chown=myuser:myuser src ./src

RUN npm run build \
    && npm prune --omit=dev \
    && rm -rf ~/.npm

CMD ["node", "dist/src/main.js"]
