# Overlay image: upstream Flowsint API + the custom enrichers in ./custom/.
# The install is editable (.pth -> /app/flowsint-enrichers/src), so copying
# files into the package is enough — no pip install needed.
# Auto-discovery (os.walk in registry.load_all_enrichers) picks up custom/.
#
# Build/push to your own registry, e.g.:
#   docker build -t <your-registry>/flowsint-api:1.2.14-custom.1 .
#   docker push <your-registry>/flowsint-api:1.2.14-custom.1
#
# Deploy to BOTH the api and the worker (celery) deployments — they must run
# identical enricher code. Never use :latest; pin the tag.
# FLOWSINT_VERSION must match the version of your upstream deployment.

ARG FLOWSINT_VERSION=1.2.14
FROM ghcr.io/flowsint/flowsint-api:${FLOWSINT_VERSION}

COPY --chown=1001:1001 custom/ /app/flowsint-enrichers/src/flowsint_enrichers/custom/
