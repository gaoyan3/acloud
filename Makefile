REGISTRY ?= registry.cn-beijing.aliyuncs.com/gaoyan-public
TAG ?= latest
DOCKER ?= docker
CARGO_TARGET_DIR ?= target
export CARGO_TARGET_DIR
SERVICES := api policy server web home-web kubernetes-web account-web dns-server dns-web
IMAGE_api := acloud-iam-api
IMAGE_policy := acloud-iam-policy
IMAGE_server := acloud-iam-server
IMAGE_web := acloud-iam-web
IMAGE_home-web := acloud-home-web
IMAGE_kubernetes-web := acloud-kubernetes-web
IMAGE_account-web := acloud-account-web
IMAGE_dns-server := acloud-dns-server
IMAGE_dns-web := acloud-dns-web
DOCKERFILE_api := server/acloud-iam/api/Dockerfile
DOCKERFILE_policy := server/acloud-iam/policy/Dockerfile
DOCKERFILE_server := server/acloud-iam/server/Dockerfile
DOCKERFILE_web := web/acloud-iam/Dockerfile
DOCKERFILE_home-web := web/acloud-home/Dockerfile
DOCKERFILE_kubernetes-web := web/acloud-kubernetes/Dockerfile
DOCKERFILE_account-web := web/acloud-account/Dockerfile
DOCKERFILE_dns-server := server/acloud-dns/Dockerfile
DOCKERFILE_dns-web := web/acloud-dns/Dockerfile
.PHONY: build test test-four-databases e2e web images push $(addprefix image-,$(SERVICES))
build:
	cargo build --locked --release --workspace
web:
	cd web/acloud-home && npm ci && npm run build
	cd web/acloud-iam && npm ci && npm run build -- --base=/iam/
	cd web/acloud-kubernetes && npm ci && npm run build -- --base=/kubernetes/
	cd web/acloud-account && npm ci && npm run build -- --base=/account/
	cd web/acloud-dns && npm ci && npm run build -- --base=/dns/
test: web
	cargo build --locked --workspace
	cargo test --locked --workspace
	node --test web/acloud-home/test/*.test.mjs web/acloud-iam/test/*.test.mjs web/acloud-dns/test/*.test.mjs
	python3 tests/smoke.py "$(CARGO_TARGET_DIR)/debug"
	python3 tests/policy-request-logs.py "$(CARGO_TARGET_DIR)/debug/acloud-iam-policy"
	python3 tests/account-switch-e2e.py "$(CARGO_TARGET_DIR)/debug/acloud-iam-server"
	python3 tests/account-switch-e2e.py "$(CARGO_TARGET_DIR)/debug/acloud-iam-server" --password
test-four-databases:
	cargo build --locked --workspace
	python3 tests/four-service-console-local.py --bin-dir "$(CARGO_TARGET_DIR)/debug" --out "$$(mktemp -d)"
e2e:
	@test "$$ACLOUD_TEST_DISPOSABLE_MYSQL" = YES || { echo 'Set ACLOUD_TEST_DISPOSABLE_MYSQL=YES only for an empty disposable test database'; exit 2; }
	cargo build --locked --workspace
	python3 tests/control-e2e.py --bin-dir "$(CARGO_TARGET_DIR)/debug" --out "$$(mktemp -d)"
images: $(addprefix image-,$(SERVICES))
$(addprefix image-,$(SERVICES)): image-%:
	$(DOCKER) build -f $(DOCKERFILE_$*) -t "$(REGISTRY)/$(IMAGE_$*):$(TAG)" .
push: images
	@set -e; for image in $(foreach svc,$(SERVICES),$(IMAGE_$(svc))); do $(DOCKER) push "$(REGISTRY)/$$image:$(TAG)"; done
