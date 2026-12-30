SHELL := /bin/bash
RD_BIN := $(HOME)/.rd/bin
export PATH := $(RD_BIN):$(PATH)

DOCKER := $(shell command -v docker 2>/dev/null || echo $(RD_BIN)/docker)
KUBECTL := $(shell command -v kubectl 2>/dev/null || echo $(RD_BIN)/kubectl)
HELM := $(shell command -v helm 2>/dev/null || echo $(RD_BIN)/helm)

NAMESPACE := cryptkeeper
SERVER_IMAGE := cryptkeeper-server:local
UI_IMAGE := cryptkeeper-ui:local

.PHONY: test vet ui-build docker-server docker-ui docker-build k8s-restart k8s-status k8s-deploy port-forward-kmip helm-lint

vet:
	go vet ./...

test: vet
	go test -race ./...

ui-build:
	cd cryptkeeper-ui && npm run build

docker-server:
	$(DOCKER) build -t $(SERVER_IMAGE) .

docker-ui:
	cd cryptkeeper-ui && $(DOCKER) build -t $(UI_IMAGE) .

docker-build: docker-server docker-ui

k8s-restart:
	$(KUBECTL) rollout restart deployment/cryptkeeper deployment/cryptkeeper-ui -n $(NAMESPACE)
	$(KUBECTL) rollout status deployment/cryptkeeper -n $(NAMESPACE) --timeout=120s
	$(KUBECTL) rollout status deployment/cryptkeeper-ui -n $(NAMESPACE) --timeout=120s

k8s-deploy: docker-build k8s-restart

k8s-status:
	@echo "=== Pods & Endpoints ($(NAMESPACE)) ==="
	$(KUBECTL) get pods,endpoints,ingress -n $(NAMESPACE)
	@echo "=== Checking for stray duplicate releases ==="
	$(HELM) list -A

port-forward-kmip:
	$(KUBECTL) port-forward -n $(NAMESPACE) svc/cryptkeeper 5696:5696

helm-lint:
	$(HELM) lint ./charts/cryptkeeper
	$(HELM) template cryptkeeper ./charts/cryptkeeper -n $(NAMESPACE) \
		--set env=development \
		--set existingMasterKeySecret=cryptkeeper-master-key > /dev/null
	@echo "Verifying production guard rejects default secrets..."
	@if $(HELM) template cryptkeeper ./charts/cryptkeeper -n $(NAMESPACE) > /dev/null 2>&1; then \
		echo "ERROR: Helm production guard failed to reject default secrets!"; exit 1; \
	else \
		echo "OK: Helm production guard rejected default secrets."; \
	fi
