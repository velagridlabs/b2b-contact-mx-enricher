FROM apify/actor-node:22

# Copy package manifests first to leverage Docker layer caching
COPY --chown=myuser:myuser package*.json ./

# Install production dependencies only (replacing the base image's preinstalled modules),
# then hand the whole app directory to the unprivileged user
RUN npm --quiet set progress=false \
    && npm ci --omit=dev --no-audit --no-fund \
    && echo "Node.js version: $(node --version)" \
    && echo "NPM version: $(npm --version)" \
    && rm -rf ~/.npm \
    && chown -R myuser:myuser /usr/src/app

# Copy application source and Actor configuration
COPY --chown=myuser:myuser . ./

# Never run the Actor as root
USER myuser

# Start the Actor
CMD ["npm", "start", "--silent"]
