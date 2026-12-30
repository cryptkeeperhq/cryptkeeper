# CryptKeeper on Rancher Desktop (local Kubernetes)
#
# Typical loop after a code change:
#   make deploy        build images, helm upgrade, wait for rollout
#   make pf            port-forward KMIP :5696 and API :8000 to localhost
#   make verify-kmip   show the issuer of the cert the KMIP listener presents
#
# Overrides (examples):
#   make deploy NS=cryptkeeper RELEASE=ck TAG=dev
#   make deploy ENV=production JWT_KEY=<32+ chars> DB_PASSWORD=<strong>
#
# Rancher Desktop notes:
# - With the dockerd (moby) runtime, `docker build` images are directly
#   visible to the cluster, which is what the chart expects
#   (cryptkeeper-server:local / cryptkeeper-ui:local, pullPolicy IfNotPresent).
# - With the containerd runtime, build with nerdctl into the k8s.io
#   namespace instead:  make deploy BUILD_CMD="nerdctl --namespace k8s.io build"

RELEASE   ?= cryptkeeper
NS        ?= cryptkeeper
ENV       ?= development
TAG       ?= local
CHART     := charts/cryptkeeper
SERVER_IMG := cryptkeeper-server:$(TAG)
UI_IMG     := cryptkeeper-ui:$(TAG)

BUILD_CMD ?= docker build
KUBECTL   ?= kubectl
HELM      ?= helm

# Extra helm values for production installs; empty (and unused) for dev.
ifeq ($(ENV),production)
HELM_SETS := --set env=production --set jwtKey=$(JWT_KEY) --set postgres.password=$(DB_PASSWORD)
else
HELM_SETS := --set env=development
endif

.PHONY: help build build-server build-ui deploy upgrade restart status logs pf verify-kmip lint template uninstall repair-postgres

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-14s %s\n", $$1, $$2}'

build: build-server build-ui ## Build both images

build-server: ## Build the server image
	$(BUILD_CMD) -t $(SERVER_IMG) .

build-ui: ## Build the console UI image
	$(BUILD_CMD) -t $(UI_IMG) ./cryptkeeper-ui

deploy: build ## Build images and deploy/upgrade the Helm release
	$(HELM) upgrade --install $(RELEASE) $(CHART) -n $(NS) --create-namespace $(HELM_SETS) --set image.tag=$(TAG) --set ui.image.tag=$(TAG)
	$(KUBECTL) rollout restart deployment -n $(NS) -l app.kubernetes.io/instance=$(RELEASE)
	$(KUBECTL) rollout status deployment -n $(NS) -l app.kubernetes.io/instance=$(RELEASE) --timeout=180s
	@echo "Deployed. Console: http://cryptkeeper.local  |  KMIP: run 'make pf' then connect to 127.0.0.1:5696"

upgrade: ## Helm upgrade only (no image rebuild)
	$(HELM) upgrade --install $(RELEASE) $(CHART) -n $(NS) --create-namespace $(HELM_SETS) --set image.tag=$(TAG) --set ui.image.tag=$(TAG)

restart: ## Restart all CryptKeeper deployments (picks up rebuilt :local images)
	$(KUBECTL) rollout restart deployment -n $(NS) -l app.kubernetes.io/instance=$(RELEASE)
	$(KUBECTL) rollout status deployment -n $(NS) -l app.kubernetes.io/instance=$(RELEASE) --timeout=180s

status: ## Show pods, services and ingress for the release
	$(KUBECTL) get pods,svc,ingress -n $(NS) -l app.kubernetes.io/instance=$(RELEASE)

logs: ## Tail server logs (Ctrl-C to stop)
	$(KUBECTL) logs -n $(NS) -l app.kubernetes.io/name=cryptkeeper,app.kubernetes.io/instance=$(RELEASE),app.kubernetes.io/component=server --tail=200 -f --max-log-requests=10

pf: ## Port-forward KMIP 5696 and API 8000 to localhost (Ctrl-C to stop)
	$(KUBECTL) port-forward -n $(NS) svc/$(RELEASE) 5696:5696 8000:8000

verify-kmip: ## Print the issuer/subject of the KMIP server certificate (needs 'make pf' running)
	@echo | openssl s_client -connect 127.0.0.1:5696 -showcerts 2>/dev/null | openssl x509 -noout -issuer -subject
	@echo "PKI-issued server cert should read: issuer ... CryptKeeper Issuing Intermediate CA"

lint: ## Helm lint the chart
	$(HELM) lint $(CHART) $(HELM_SETS)

template: ## Render the chart locally (no cluster changes)
	$(HELM) template $(RELEASE) $(CHART) -n $(NS) $(HELM_SETS) | head -100

uninstall: ## Remove the Helm release (Postgres data in emptyDir/PVC handling unchanged)
	$(HELM) uninstall $(RELEASE) -n $(NS)

repair-postgres: ## One-time fix when the chart's StatefulSet selector/claim template drifted (immutable fields): delete the StatefulSet orphaning its pod, keeping the PVC and data; then run 'make deploy'
	$(KUBECTL) delete statefulset $(RELEASE)-postgres -n $(NS) --cascade=orphan
	@echo "StatefulSet deleted, pod and PVC kept. Now run: make deploy"
