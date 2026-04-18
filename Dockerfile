# syntax=docker/dockerfile:1.7

# ---- Stage 1: builder ----
FROM rust:1-bookworm AS builder

WORKDIR /src

# Pre-copy manifests so dependency resolution can be cached separately from
# source edits. Copying the whole workspace is acceptable because this is a
# single-image build; we rely on BuildKit layer caching for incremental speed.
# The workspace lists both `crates/*` and `tools/promote-rules` as members, so
# both directories must be copied before `cargo build`.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY tools ./tools
COPY prompts ./prompts

# Build only the CLI binary in release mode; strip debug info to keep the
# runtime image small.
RUN cargo build --release --locked --bin powderfinger \
    && strip target/release/powderfinger

# ---- Stage 2: runtime ----
FROM debian:bookworm-slim AS runtime

ARG TERRAFORM_VERSION=1.9.8

ENV DEBIAN_FRONTEND=noninteractive \
    PATH=/usr/local/bin:/usr/bin:/bin

# Install runtime deps: CA certs, curl/unzip for terraform, python for az-cli,
# git (scenario packs read from repos), then azure-cli via the Microsoft repo.
# We clean apt caches in the same layer to minimise image size.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        unzip \
        gnupg \
        lsb-release \
        git \
        passwd \
        python3-minimal \
        python3-pip \
    ; \
    # Terraform
    curl -fsSL "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" -o /tmp/tf.zip; \
    unzip -q /tmp/tf.zip -d /usr/local/bin/; \
    rm /tmp/tf.zip; \
    chmod +x /usr/local/bin/terraform; \
    # Azure CLI (official Microsoft repo)
    mkdir -p /etc/apt/keyrings; \
    curl -sLS https://packages.microsoft.com/keys/microsoft.asc \
        | gpg --dearmor -o /etc/apt/keyrings/microsoft.gpg; \
    chmod go+r /etc/apt/keyrings/microsoft.gpg; \
    AZ_REPO="$(lsb_release -cs)"; \
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/microsoft.gpg] https://packages.microsoft.com/repos/azure-cli/ ${AZ_REPO} main" \
        > /etc/apt/sources.list.d/azure-cli.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends azure-cli; \
    # Create non-root user (useradd lives in /usr/sbin which is not in sh PATH).
    /usr/sbin/useradd --create-home --shell /bin/bash pf; \
    # Purge build-only packages and caches to shrink the final layer
    apt-get purge -y --auto-remove gnupg; \
    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /root/.cache; \
    terraform version; \
    az version

# Copy the release binary from the builder stage.
COPY --from=builder /src/target/release/powderfinger /usr/local/bin/powderfinger

# Switch to the non-root user created above.
USER pf
WORKDIR /home/pf

ENTRYPOINT ["/usr/local/bin/powderfinger"]
CMD ["--help"]
