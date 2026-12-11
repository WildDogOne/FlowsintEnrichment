FLOWSINT_VERSION ?= 1.2.14
OVERLAY_VERSION  ?= 1
# Prefix with your registry, e.g. IMAGE=registry.example.org/flowsint-api:1.2.14-custom.1 make image
IMAGE          ?= flowsint-api:$(FLOWSINT_VERSION)-custom.$(OVERLAY_VERSION)
UPSTREAM_DIR   := .upstream

.PHONY: dev-setup test image

# Clone upstream at the pinned tag and install its packages editable, so tests
# can import flowsint_core / flowsint_types / flowsint_enrichers. Upstream
# depends on packages only available via git (reconcrawl, reconspread); unit
# tests don't need them, so install --no-deps plus the import-time deps.
dev-setup:
	python3 -m venv .venv
	./.venv/bin/pip install -U pip pytest pytest-asyncio
	@test -d $(UPSTREAM_DIR) || git clone --depth 1 --branch v$(FLOWSINT_VERSION) https://github.com/flowsint/flowsint.git $(UPSTREAM_DIR)
	./.venv/bin/pip install --no-deps -e $(UPSTREAM_DIR)/flowsint-types -e $(UPSTREAM_DIR)/flowsint-core -e $(UPSTREAM_DIR)/flowsint-enrichers
	./.venv/bin/pip install pydantic requests python-dotenv pyyaml "python-jose[cryptography]" passlib celery redis fastapi neo4j phonenumbers sqlalchemy "psycopg[binary]" psycopg2-binary email-validator
	@echo "run: make test"

test:
	./.venv/bin/pytest

image:
	docker build --build-arg FLOWSINT_VERSION=$(FLOWSINT_VERSION) -t $(IMAGE) .
	docker push $(IMAGE)
