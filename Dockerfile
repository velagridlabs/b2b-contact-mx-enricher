FROM apify/actor-node:22

# Copy package manifests first to leverage Docker layer caching
COPY package*.json ./

# Install production dependencies only for fast, clean builds
RUN npm --quiet set progress=false \
    && npm ci --omit=dev --no-audit --no-fund \
    && echo "Node.js version: $(node --version)" \
    && echo "NPM version: $(npm --version)" \
    && rm -rf ~/.npm

# Copy application source and Actor configuration
COPY . ./

# Start the Actor
CMD ["npm", "start", "--silent"]
