# Provide the approved Node Linux image by immutable digest, including npm.
ARG NODE_IMAGE
FROM ${NODE_IMAGE}
WORKDIR /opt/eigos
ARG ARCHIVE_SHA256
RUN --mount=type=bind,source=eigos-vm-linux-x64.tar.gz,target=/tmp/package.tar.gz \
    echo "$ARCHIVE_SHA256  /tmp/package.tar.gz" | sha256sum --check --status && \
    mkdir /tmp/bundle && tar -xzf /tmp/package.tar.gz -C /tmp/bundle && \
    node /tmp/bundle/install.mjs /opt/eigos/app && rm -rf /tmp/bundle && \
    cd app && npm ci --omit=dev --ignore-scripts && \
    chmod -R a+rX /opt/eigos/app && echo "$ARCHIVE_SHA256" >/opt/eigos/archive-sha256
WORKDIR /opt/eigos/app
USER 1000:1000
