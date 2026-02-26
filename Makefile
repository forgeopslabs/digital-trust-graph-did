SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c

ROOT_DIR := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

export GITHUB_WORKSPACE ?= $(ROOT_DIR)
export GITHUB_REPOSITORY ?= keaz/digital-trust-graph-did
export GITHUB_API_URL ?= https://api.github.com
export TEST_REDIS_URL ?= redis://127.0.0.1:6379/

AUDIT_PERIOD_START ?= 2026-01-01
AUDIT_PERIOD_END ?= 2026-03-31
TARGET_ENV ?= all
IMAGE_TAG ?=
GO_LIVE_SIGNOFF_PATH ?=
WEEK_ID ?= $(shell date -u +%G-W%V)
NEXT_KID ?= dtg-signing-key-2
ACTIVATION_UTC ?=
PRIMARY_DEACTIVATION_UTC ?=
RELIABILITY_REQUIRED_BRANCH ?= main
MAX_RELIABILITY_RUN_AGE_HOURS ?= 24
RELIABILITY_REVIEW_OWNER ?= @keaz
REL_REPORT_RESOLVER_P95_MS ?= 210
REL_REPORT_AUTH_SUCCESS_RATIO ?= 0.997
REL_REPORT_GATEWAY_AVAILABILITY_RATIO ?= 0.9994
KUBE_CONFIG_DATA ?=
STAGING_PROMETHEUS_URL ?=
STAGING_PROMETHEUS_TOKEN ?=
PREPROD_PROMETHEUS_URL ?=
PREPROD_PROMETHEUS_TOKEN ?=

.DEFAULT_GOAL := help

.PHONY: \
	help precommit demo-oidc4-ui-start demo-oidc4-ui-stop demo-oidc4-ui-status demo-oidc4-ui-restart demo-oidc4-ui-logs \
	gha-all gha-all-heavy \
	gha-ci gha-ci-rust-quality gha-ci-rust-package-check gha-ci-ha-state-backend-redis \
	gha-ci-k8s-prod-backend-policy gha-ci-k8s-security-hardening gha-ci-secret-hygiene \
	gha-ci-observability-alerting gha-ci-issue-test-matrix-policy gha-ci-pentest-remediation-policy gha-ci-data-governance-policy \
	gha-ci-reliability-governance-policy gha-ci-compliance-evidence-policy gha-ci-security-regression \
	gha-ci-did-method-contract gha-ci-external-interop-matrix-policy gha-ci-oidc4-contract-drift gha-ci-typescript-sdk-check \
	gha-ci-m9-oidc4-conformance-gate gha-ci-m8-oidc4-interop-gate \
	gha-ci-release-gate-tooling gha-ci-polkadot-chain-e2e \
	gha-compliance-evidence-pack gha-compliance-evidence-pack-generate-evidence-pack \
	gha-dr-restore-drill gha-dr-restore-drill-restore \
	gha-release-promotion gha-release-promotion-validate-go-live-signoff \
	gha-release-promotion-validate-reliability-gates gha-release-promotion-validate-manifests \
	gha-release-promotion-deploy-staging gha-release-promotion-deploy-preprod gha-release-promotion-deploy-prod \
	gha-reliability-gates gha-reliability-gates-soak-test gha-reliability-gates-chaos-test \
	gha-reliability-gates-regression-gate gha-reliability-gates-canary-policy-check \
	gha-reliability-gates-open-remediation-item-on-failure \
	gha-reliability-weekly-report gha-reliability-weekly-report-generate \
	gha-secret-rotation-drill gha-secret-rotation-drill-rotate-and-drill \
	gha-security-supply-chain gha-security-supply-chain-vulnerability-management \
	gha-security-supply-chain-sbom-and-attestation \
	gha-w3c-interop gha-w3c-interop-compatibility-pipeline

help: ## Show all available local mirrors for GitHub Actions jobs.
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z0-9_.-]+:.*##/ {printf "  %-56s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

demo-oidc4-ui-start: ## Start complete local OIDC4 UI demo stack (resolver + oidc + gateway + sample app).
	chmod +x scripts/interop/run_oidc4_ui_demo.sh
	./scripts/interop/run_oidc4_ui_demo.sh start

demo-oidc4-ui-stop: ## Stop local OIDC4 UI demo stack.
	chmod +x scripts/interop/run_oidc4_ui_demo.sh
	./scripts/interop/run_oidc4_ui_demo.sh stop

demo-oidc4-ui-status: ## Show local OIDC4 UI demo stack status.
	chmod +x scripts/interop/run_oidc4_ui_demo.sh
	./scripts/interop/run_oidc4_ui_demo.sh status

demo-oidc4-ui-restart: ## Restart local OIDC4 UI demo stack.
	chmod +x scripts/interop/run_oidc4_ui_demo.sh
	./scripts/interop/run_oidc4_ui_demo.sh restart

demo-oidc4-ui-logs: ## Show log file locations for local OIDC4 UI demo stack.
	chmod +x scripts/interop/run_oidc4_ui_demo.sh
	./scripts/interop/run_oidc4_ui_demo.sh logs

precommit: ## Run the practical pre-commit suite (fast/high-value local checks).
	@$(MAKE) gha-ci-rust-quality
	@$(MAKE) gha-ci-rust-package-check
	@$(MAKE) gha-ci-typescript-sdk-check
	@$(MAKE) gha-ci-security-regression
	@$(MAKE) gha-ci-did-method-contract
	@$(MAKE) gha-ci-external-interop-matrix-policy
	@$(MAKE) gha-ci-oidc4-contract-drift
	@$(MAKE) gha-ci-k8s-security-hardening
	@$(MAKE) gha-ci-secret-hygiene
	@$(MAKE) gha-ci-observability-alerting
	@$(MAKE) gha-ci-issue-test-matrix-policy
	@$(MAKE) gha-ci-pentest-remediation-policy
	@$(MAKE) gha-ci-data-governance-policy
	@$(MAKE) gha-ci-release-gate-tooling

gha-all: ## Run local mirrors for all non-deploy workflows/jobs.
	@$(MAKE) gha-ci
	@$(MAKE) gha-compliance-evidence-pack
	@$(MAKE) gha-dr-restore-drill
	@$(MAKE) gha-release-promotion
	@$(MAKE) gha-reliability-gates
	@$(MAKE) gha-reliability-weekly-report
	@$(MAKE) gha-secret-rotation-drill
	@$(MAKE) gha-security-supply-chain
	@$(MAKE) gha-w3c-interop

gha-all-heavy: ## Run heavyweight local mirrors as well (devnet/e2e/deploy targets need extra setup).
	@$(MAKE) gha-all
	@$(MAKE) gha-ci-polkadot-chain-e2e

gha-ci: ## Mirror .github/workflows/ci.yml (all jobs).
	@$(MAKE) gha-ci-rust-quality
	@$(MAKE) gha-ci-rust-package-check
	@$(MAKE) gha-ci-ha-state-backend-redis
	@$(MAKE) gha-ci-k8s-prod-backend-policy
	@$(MAKE) gha-ci-k8s-security-hardening
	@$(MAKE) gha-ci-secret-hygiene
	@$(MAKE) gha-ci-observability-alerting
	@$(MAKE) gha-ci-pentest-remediation-policy
	@$(MAKE) gha-ci-data-governance-policy
	@$(MAKE) gha-ci-reliability-governance-policy
	@$(MAKE) gha-ci-compliance-evidence-policy
	@$(MAKE) gha-ci-security-regression
	@$(MAKE) gha-ci-did-method-contract
	@$(MAKE) gha-ci-external-interop-matrix-policy
	@$(MAKE) gha-ci-oidc4-contract-drift
	@$(MAKE) gha-ci-typescript-sdk-check
	@$(MAKE) gha-ci-m9-oidc4-conformance-gate
	@$(MAKE) gha-ci-release-gate-tooling
	@$(MAKE) gha-ci-polkadot-chain-e2e

gha-ci-rust-quality: ## ci.yml::rust-quality
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	chmod +x scripts/interop/assert_no_server_signer.sh
	./scripts/interop/assert_no_server_signer.sh
	cargo test --workspace --locked

gha-ci-rust-package-check: ## ci.yml::rust-package-check
	cargo check -p resolver-service --locked
	cargo check -p oidc-bridge-service --locked
	cargo check -p api-gateway --locked
	cargo check -p vc-service --locked
	cargo check -p did-sdk-rust --locked

gha-ci-ha-state-backend-redis: ## ci.yml::ha-state-backend-redis (requires Redis at TEST_REDIS_URL).
	@if command -v redis-cli >/dev/null 2>&1; then \
		redis-cli -u "$(TEST_REDIS_URL)" ping >/dev/null 2>&1 || { \
			echo "Redis is required at $(TEST_REDIS_URL). Start Redis and retry."; \
			exit 1; \
		}; \
	else \
		echo "redis-cli not found; install it or run tests with an already running Redis instance."; \
		exit 1; \
	fi
	TEST_REDIS_URL="$(TEST_REDIS_URL)" cargo test -p oidc-bridge-service redis_auth_state_enforces_one_time_use_across_replicas --locked
	TEST_REDIS_URL="$(TEST_REDIS_URL)" cargo test -p oidc-bridge-service redis_auth_state_store_outage_fails_closed --locked
	TEST_REDIS_URL="$(TEST_REDIS_URL)" cargo test -p api-gateway redis_abuse_limits_are_consistent_across_replicas --locked
	TEST_REDIS_URL="$(TEST_REDIS_URL)" cargo test -p api-gateway redis_abuse_store_outage_fails_closed --locked

gha-ci-k8s-prod-backend-policy: ## ci.yml::k8s-prod-backend-policy (requires kustomize).
	@command -v kustomize >/dev/null 2>&1 || { echo "kustomize is required"; exit 1; }
	kustomize build ops/k8s/overlays/prod > /tmp/prod.yaml
	awk '\
	  /name: OIDC_AUTH_STATE_BACKEND/ {getline; if ($$0 ~ /value: "redis"/) ok_oidc=1} \
	  /name: ABUSE_LIMIT_BACKEND/ {getline; if ($$0 ~ /value: "redis"/) ok_abuse=1} \
	  END { \
	    if (!ok_oidc) { print "OIDC_AUTH_STATE_BACKEND is not redis in prod manifest"; exit 1 } \
	    if (!ok_abuse) { print "ABUSE_LIMIT_BACKEND is not redis in prod manifest"; exit 1 } \
	  } \
	' /tmp/prod.yaml
	@if grep -q 'name: OIDC_AUTH_STATE_SQLITE_PATH' /tmp/prod.yaml; then \
		echo "OIDC_AUTH_STATE_SQLITE_PATH must not be present in prod manifest" >&2; \
		exit 1; \
	fi
	@if grep -q 'name: ABUSE_LIMIT_SQLITE_PATH' /tmp/prod.yaml; then \
		echo "ABUSE_LIMIT_SQLITE_PATH must not be present in prod manifest" >&2; \
		exit 1; \
	fi

gha-ci-k8s-security-hardening: ## ci.yml::k8s-security-hardening
	chmod +x scripts/ops/validate_k8s_hardening.sh
	chmod +x scripts/ops/tests/validate_k8s_hardening_test.sh
	./scripts/ops/tests/validate_k8s_hardening_test.sh

gha-ci-secret-hygiene: ## ci.yml::secret-hygiene
	chmod +x scripts/security/prepare_oidc_signing_key_rotation.sh
	chmod +x scripts/security/plan_service_credential_rotation.sh
	chmod +x scripts/security/run_emergency_key_compromise_drill.sh
	chmod +x scripts/security/verify_secret_audit_log_coverage.sh
	chmod +x scripts/security/scan_plaintext_secrets.sh
	chmod +x scripts/security/tests/security_automation_test.sh
	./scripts/security/tests/security_automation_test.sh
	./scripts/security/scan_plaintext_secrets.sh .

gha-ci-observability-alerting: ## ci.yml::observability-alerting
	chmod +x scripts/ops/validate_alerting_stack.sh
	chmod +x scripts/ops/tests/validate_alerting_stack_test.sh
	./scripts/ops/tests/validate_alerting_stack_test.sh

gha-ci-issue-test-matrix-policy: ## ci.yml::issue-test-matrix-policy
	chmod +x scripts/ops/validate_issue_test_matrix.sh
	chmod +x scripts/ops/run_issue_test_matrix.sh
	chmod +x scripts/ops/validate_wallet_mobile_controls.sh
	chmod +x scripts/ops/tests/validate_issue_test_matrix_test.sh
	chmod +x scripts/ops/tests/run_issue_test_matrix_smoke_test.sh
	chmod +x scripts/ops/tests/validate_wallet_mobile_controls_test.sh
	./scripts/ops/tests/validate_issue_test_matrix_test.sh
	./scripts/ops/tests/run_issue_test_matrix_smoke_test.sh
	./scripts/ops/tests/validate_wallet_mobile_controls_test.sh

gha-ci-pentest-remediation-policy: ## ci.yml::pentest-remediation-policy
	chmod +x scripts/security/validate_pentest_tracker.sh
	chmod +x scripts/security/tests/validate_pentest_tracker_test.sh
	./scripts/security/tests/validate_pentest_tracker_test.sh

gha-ci-data-governance-policy: ## ci.yml::data-governance-policy
	chmod +x scripts/security/check_log_redaction.sh
	chmod +x scripts/security/tests/check_log_redaction_test.sh
	chmod +x scripts/governance/simulate_retention_cleanup.sh
	chmod +x scripts/governance/tests/simulate_retention_cleanup_test.sh
	./scripts/security/check_log_redaction.sh services
	./scripts/security/tests/check_log_redaction_test.sh
	./scripts/governance/tests/simulate_retention_cleanup_test.sh

gha-ci-reliability-governance-policy: ## ci.yml::reliability-governance-policy
	chmod +x scripts/reliability/evaluate_canary_live.sh
	chmod +x scripts/reliability/generate_weekly_report.sh
	chmod +x scripts/reliability/validate_release_reliability_gate.sh
	chmod +x scripts/reliability/validate_reliability_governance.sh
	chmod +x scripts/reliability/tests/evaluate_canary_live_test.sh
	chmod +x scripts/reliability/tests/generate_weekly_report_test.sh
	chmod +x scripts/reliability/tests/validate_release_reliability_gate_test.sh
	chmod +x scripts/reliability/tests/validate_reliability_governance_test.sh
	./scripts/reliability/tests/evaluate_canary_live_test.sh
	./scripts/reliability/tests/generate_weekly_report_test.sh
	./scripts/reliability/tests/validate_release_reliability_gate_test.sh
	./scripts/reliability/tests/validate_reliability_governance_test.sh

gha-ci-compliance-evidence-policy: ## ci.yml::compliance-evidence-policy
	chmod +x scripts/compliance/generate_evidence_index.sh
	chmod +x scripts/compliance/validate_evidence_package.sh
	chmod +x scripts/compliance/tests/generate_evidence_index_test.sh
	chmod +x scripts/compliance/tests/validate_evidence_package_test.sh
	./scripts/compliance/tests/generate_evidence_index_test.sh
	./scripts/compliance/tests/validate_evidence_package_test.sh
	./scripts/compliance/validate_evidence_package.sh \
		docs/compliance/evidence-index.latest.json \
		docs/compliance/control-gaps-tracker.2026Q1.json \
		docs/compliance/reviews/2026Q1-access-change-review.md

gha-ci-security-regression: ## ci.yml::security-regression
	cargo test -p oidc-bridge-service security_ --locked
	cargo test -p resolver-service security_ --locked

gha-ci-did-method-contract: ## ci.yml::did-method-contract
	cargo test -p resolver-service contract_ --locked

gha-ci-external-interop-matrix-policy: ## ci.yml::external-interop-matrix-policy
	chmod +x scripts/interop/run_compatibility_pipeline.sh
	chmod +x scripts/interop/run_m9_oidc4_conformance_gate.sh
	chmod +x scripts/interop/validate_external_interop_matrix.sh
	chmod +x scripts/interop/tests/validate_external_interop_matrix_test.sh
	chmod +x scripts/interop/tests/run_compatibility_pipeline_external_matrix_test.sh
	chmod +x scripts/interop/tests/run_m9_oidc4_conformance_gate_test.sh
	./scripts/interop/tests/validate_external_interop_matrix_test.sh
	./scripts/interop/tests/run_compatibility_pipeline_external_matrix_test.sh
	./scripts/interop/tests/run_m9_oidc4_conformance_gate_test.sh

gha-ci-oidc4-contract-drift: ## ci.yml::oidc4-contract-drift
	chmod +x scripts/interop/validate_oidc4_contract_drift.sh
	chmod +x scripts/interop/tests/validate_oidc4_contract_drift_test.sh
	./scripts/interop/tests/validate_oidc4_contract_drift_test.sh
	./scripts/interop/validate_oidc4_contract_drift.sh

gha-ci-typescript-sdk-check: ## ci.yml::typescript-sdk-check
	@command -v pnpm >/dev/null 2>&1 || { echo "pnpm is required"; exit 1; }
	pnpm --dir sdk/typescript install --frozen-lockfile
	pnpm --dir sdk/typescript run build

gha-ci-m9-oidc4-conformance-gate: ## ci.yml::m9-oidc4-conformance-gate
	@command -v pnpm >/dev/null 2>&1 || { echo "pnpm is required"; exit 1; }
	pnpm --dir sdk/typescript install --frozen-lockfile
	chmod +x scripts/interop/run_m9_oidc4_conformance_gate.sh
	ARTIFACT_DIR="$(GITHUB_WORKSPACE)/artifacts/m9-oidc4-conformance" ./scripts/interop/run_m9_oidc4_conformance_gate.sh

gha-ci-m8-oidc4-interop-gate: ## deprecated alias to ci.yml::m9-oidc4-conformance-gate
	@$(MAKE) gha-ci-m9-oidc4-conformance-gate

gha-ci-release-gate-tooling: ## ci.yml::release-gate-tooling
	chmod +x scripts/release/validate_go_live_signoff.sh
	chmod +x scripts/release/tests/validate_go_live_signoff_test.sh
	./scripts/release/tests/validate_go_live_signoff_test.sh

gha-ci-polkadot-chain-e2e: ## ci.yml::polkadot-chain-e2e (heavy; needs rustup/protoc/jq and devnet tooling).
	@command -v rustup >/dev/null 2>&1 || { echo "rustup is required"; exit 1; }
	@command -v protoc >/dev/null 2>&1 || { echo "protoc is required"; exit 1; }
	@command -v jq >/dev/null 2>&1 || { echo "jq is required"; exit 1; }
	rustup target add wasm32-unknown-unknown
	chmod +x scripts/run_local_devnet.sh scripts/interop/run_polkadot_chain_e2e.sh
	cargo install --force polkadot-omni-node --version 0.13.0
	cargo install --force staging-chain-spec-builder --version 16.0.0
	./scripts/bootstrap_parachain_template.sh
	ARTIFACT_DIR="$(GITHUB_WORKSPACE)/artifacts/polkadot-e2e" E2E_DEVNET_BACKEND=omni-dev PROFILE=dev ./scripts/interop/run_polkadot_chain_e2e.sh
	REPORT="artifacts/polkadot-e2e/report.json"; \
	jq -e '.failed == false and .lifecycleComplete == true and .authComplete == true and .failureInjectionComplete == true and (.txReceipts | length) >= 5' "$$REPORT" >/dev/null

gha-compliance-evidence-pack: ## Mirror .github/workflows/compliance-evidence-pack.yml.
	@$(MAKE) gha-compliance-evidence-pack-generate-evidence-pack

gha-compliance-evidence-pack-generate-evidence-pack: ## compliance-evidence-pack.yml::generate-evidence-pack
	chmod +x scripts/compliance/generate_evidence_index.sh
	chmod +x scripts/compliance/validate_evidence_package.sh
	mkdir -p artifacts/compliance
	./scripts/compliance/generate_evidence_index.sh \
		docs/compliance/soc2-evidence-map.v1.json \
		artifacts/compliance/evidence-index-$(AUDIT_PERIOD_START)_$(AUDIT_PERIOD_END).json \
		artifacts/compliance/evidence-index-$(AUDIT_PERIOD_START)_$(AUDIT_PERIOD_END).md
	./scripts/compliance/validate_evidence_package.sh \
		artifacts/compliance/evidence-index-$(AUDIT_PERIOD_START)_$(AUDIT_PERIOD_END).json \
		docs/compliance/control-gaps-tracker.2026Q1.json \
		docs/compliance/reviews/2026Q1-access-change-review.md

gha-dr-restore-drill: ## Mirror .github/workflows/dr-restore-drill.yml.
	@$(MAKE) gha-dr-restore-drill-restore

gha-dr-restore-drill-restore: ## dr-restore-drill.yml::restore-drill
	./scripts/dr/verify_restore.sh

gha-release-promotion: ## Mirror release-promotion.yml validation jobs (non-deploy).
	@$(MAKE) gha-release-promotion-validate-go-live-signoff
	@$(MAKE) gha-release-promotion-validate-reliability-gates
	@$(MAKE) gha-release-promotion-validate-manifests

gha-release-promotion-validate-go-live-signoff: ## release-promotion.yml::validate-go-live-signoff (set GO_LIVE_SIGNOFF_PATH).
	@if [[ -z "$(GO_LIVE_SIGNOFF_PATH)" ]]; then \
		echo "Set GO_LIVE_SIGNOFF_PATH=/path/to/go-live-signoff.json"; \
		exit 1; \
	fi
	chmod +x scripts/release/validate_go_live_signoff.sh
	./scripts/release/validate_go_live_signoff.sh "$(GO_LIVE_SIGNOFF_PATH)"

gha-release-promotion-validate-reliability-gates: ## release-promotion.yml::validate-reliability-gates (requires GITHUB_TOKEN).
	@if [[ -z "$${GITHUB_TOKEN:-}" ]]; then \
		echo "GITHUB_TOKEN is required for reliability gate validation."; \
		exit 1; \
	fi
	chmod +x scripts/reliability/validate_release_reliability_gate.sh
	RELIABILITY_REQUIRED_BRANCH="$(RELIABILITY_REQUIRED_BRANCH)" MAX_RELIABILITY_RUN_AGE_HOURS="$(MAX_RELIABILITY_RUN_AGE_HOURS)" ./scripts/reliability/validate_release_reliability_gate.sh

gha-release-promotion-validate-manifests: ## release-promotion.yml::validate-manifests (requires kustomize).
	@command -v kustomize >/dev/null 2>&1 || { echo "kustomize is required"; exit 1; }
	kustomize build ops/k8s/overlays/staging > /tmp/staging.yaml
	kustomize build ops/k8s/overlays/preprod > /tmp/preprod.yaml
	kustomize build ops/k8s/overlays/prod > /tmp/prod.yaml

gha-release-promotion-deploy-staging: ## release-promotion.yml::deploy-staging (requires IMAGE_TAG, KUBE_CONFIG_DATA, kubectl, kustomize).
	@command -v kubectl >/dev/null 2>&1 || { echo "kubectl is required"; exit 1; }
	@command -v kustomize >/dev/null 2>&1 || { echo "kustomize is required"; exit 1; }
	@if [[ -z "$(IMAGE_TAG)" ]]; then echo "Set IMAGE_TAG=<container-tag>"; exit 1; fi
	@if [[ -z "$(KUBE_CONFIG_DATA)" ]]; then echo "Set KUBE_CONFIG_DATA=<base64-kubeconfig>"; exit 1; fi
	mkdir -p "$$HOME/.kube"
	@if base64 --help 2>/dev/null | grep -q -- '--decode'; then \
		printf '%s' "$(KUBE_CONFIG_DATA)" | base64 --decode > "$$HOME/.kube/config"; \
	else \
		printf '%s' "$(KUBE_CONFIG_DATA)" | base64 -D > "$$HOME/.kube/config"; \
	fi
	kustomize build ops/k8s/overlays/staging | sed "s/:staging/:$(IMAGE_TAG)/g" | kubectl apply -f -

gha-release-promotion-deploy-preprod: ## release-promotion.yml::deploy-preprod (requires IMAGE_TAG, KUBE_CONFIG_DATA, kubectl, kustomize).
	@command -v kubectl >/dev/null 2>&1 || { echo "kubectl is required"; exit 1; }
	@command -v kustomize >/dev/null 2>&1 || { echo "kustomize is required"; exit 1; }
	@if [[ -z "$(IMAGE_TAG)" ]]; then echo "Set IMAGE_TAG=<container-tag>"; exit 1; fi
	@if [[ -z "$(KUBE_CONFIG_DATA)" ]]; then echo "Set KUBE_CONFIG_DATA=<base64-kubeconfig>"; exit 1; fi
	mkdir -p "$$HOME/.kube"
	@if base64 --help 2>/dev/null | grep -q -- '--decode'; then \
		printf '%s' "$(KUBE_CONFIG_DATA)" | base64 --decode > "$$HOME/.kube/config"; \
	else \
		printf '%s' "$(KUBE_CONFIG_DATA)" | base64 -D > "$$HOME/.kube/config"; \
	fi
	kustomize build ops/k8s/overlays/preprod | sed "s/:preprod/:$(IMAGE_TAG)/g" | kubectl apply -f -

gha-release-promotion-deploy-prod: ## release-promotion.yml::deploy-prod (requires IMAGE_TAG, KUBE_CONFIG_DATA, kubectl, kustomize).
	@command -v kubectl >/dev/null 2>&1 || { echo "kubectl is required"; exit 1; }
	@command -v kustomize >/dev/null 2>&1 || { echo "kustomize is required"; exit 1; }
	@if [[ -z "$(IMAGE_TAG)" ]]; then echo "Set IMAGE_TAG=<container-tag>"; exit 1; fi
	@if [[ -z "$(KUBE_CONFIG_DATA)" ]]; then echo "Set KUBE_CONFIG_DATA=<base64-kubeconfig>"; exit 1; fi
	mkdir -p "$$HOME/.kube"
	@if base64 --help 2>/dev/null | grep -q -- '--decode'; then \
		printf '%s' "$(KUBE_CONFIG_DATA)" | base64 --decode > "$$HOME/.kube/config"; \
	else \
		printf '%s' "$(KUBE_CONFIG_DATA)" | base64 -D > "$$HOME/.kube/config"; \
	fi
	kustomize build ops/k8s/overlays/prod | sed "s/:prod/:$(IMAGE_TAG)/g" | kubectl apply -f -

gha-reliability-gates: ## Mirror reliability-gates.yml matrix jobs.
	@$(MAKE) gha-reliability-gates-soak-test TARGET_ENV=$(TARGET_ENV)
	@$(MAKE) gha-reliability-gates-chaos-test TARGET_ENV=$(TARGET_ENV)
	@$(MAKE) gha-reliability-gates-regression-gate TARGET_ENV=$(TARGET_ENV)
	@$(MAKE) gha-reliability-gates-canary-policy-check TARGET_ENV=$(TARGET_ENV)

gha-reliability-gates-soak-test: ## reliability-gates.yml::soak-test (TARGET_ENV=all|staging|preprod)
	@envs="$(TARGET_ENV)"; \
	if [[ "$$envs" == "all" ]]; then envs="staging preprod"; fi; \
	for target_env in $$envs; do \
		if [[ "$$target_env" != "staging" && "$$target_env" != "preprod" ]]; then \
			echo "Invalid TARGET_ENV=$$target_env (expected all|staging|preprod)"; \
			exit 1; \
		fi; \
		mkdir -p artifacts/reliability/$$target_env; \
		if [[ "$$target_env" == "preprod" ]]; then \
			SOAK_CONCURRENCY=75 SOAK_ITERATIONS=7500 RELIABILITY_TARGET_ENV="$$target_env" ./scripts/reliability/run_soak_test.sh | tee "artifacts/reliability/$$target_env/soak-output.txt"; \
		else \
			SOAK_CONCURRENCY=50 SOAK_ITERATIONS=5000 RELIABILITY_TARGET_ENV="$$target_env" ./scripts/reliability/run_soak_test.sh | tee "artifacts/reliability/$$target_env/soak-output.txt"; \
		fi; \
	done

gha-reliability-gates-chaos-test: ## reliability-gates.yml::chaos-test (TARGET_ENV=all|staging|preprod)
	@envs="$(TARGET_ENV)"; \
	if [[ "$$envs" == "all" ]]; then envs="staging preprod"; fi; \
	for target_env in $$envs; do \
		if [[ "$$target_env" != "staging" && "$$target_env" != "preprod" ]]; then \
			echo "Invalid TARGET_ENV=$$target_env (expected all|staging|preprod)"; \
			exit 1; \
		fi; \
		mkdir -p artifacts/reliability/$$target_env; \
		RELIABILITY_TARGET_ENV="$$target_env" ./scripts/reliability/run_chaos_test.sh | tee "artifacts/reliability/$$target_env/chaos-output.txt"; \
	done

gha-reliability-gates-regression-gate: ## reliability-gates.yml::regression-gate (TARGET_ENV=all|staging|preprod)
	@envs="$(TARGET_ENV)"; \
	if [[ "$$envs" == "all" ]]; then envs="staging preprod"; fi; \
	for target_env in $$envs; do \
		if [[ "$$target_env" != "staging" && "$$target_env" != "preprod" ]]; then \
			echo "Invalid TARGET_ENV=$$target_env (expected all|staging|preprod)"; \
			exit 1; \
		fi; \
		mkdir -p artifacts/reliability/$$target_env; \
		if [[ "$$target_env" == "preprod" ]]; then \
			CONCURRENCY=40 ITERATIONS=1000 RELIABILITY_TARGET_ENV="$$target_env" LOAD_TEST_TIMESTAMP="ci-candidate-$$target_env" ./scripts/run_load_tests.sh | tee "artifacts/reliability/$$target_env/regression-output.txt"; \
		else \
			CONCURRENCY=25 ITERATIONS=500 RELIABILITY_TARGET_ENV="$$target_env" LOAD_TEST_TIMESTAMP="ci-candidate-$$target_env" ./scripts/run_load_tests.sh | tee "artifacts/reliability/$$target_env/regression-output.txt"; \
		fi; \
		./scripts/reliability/compare_baseline.sh docs/runbooks/load-test-baseline.latest.json "docs/runbooks/load-test-artifacts/load-baseline-ci-candidate-$$target_env.json"; \
	done

gha-reliability-gates-canary-policy-check: ## reliability-gates.yml::canary-policy-check (TARGET_ENV=all|staging|preprod)
	@envs="$(TARGET_ENV)"; \
	if [[ "$$envs" == "all" ]]; then envs="staging preprod"; fi; \
	for target_env in $$envs; do \
		if [[ "$$target_env" != "staging" && "$$target_env" != "preprod" ]]; then \
			echo "Invalid TARGET_ENV=$$target_env (expected all|staging|preprod)"; \
			exit 1; \
		fi; \
		mkdir -p artifacts/reliability/$$target_env; \
		if [[ "$$target_env" == "staging" ]]; then \
			prom_url="$(STAGING_PROMETHEUS_URL)"; prom_token="$(STAGING_PROMETHEUS_TOKEN)"; \
		else \
			prom_url="$(PREPROD_PROMETHEUS_URL)"; prom_token="$(PREPROD_PROMETHEUS_TOKEN)"; \
		fi; \
		if [[ -n "$$prom_url" ]]; then \
			PROMETHEUS_URL="$$prom_url" PROMETHEUS_AUTH_TOKEN="$$prom_token" CANARY_METRICS_WINDOW=10m ./scripts/reliability/evaluate_canary_live.sh | tee "artifacts/reliability/$$target_env/canary-live-output.txt"; \
		else \
			printf '%s\n' '{"error_rate":0.002,"latency_p95_ms":120,"rate_limit_ratio":0.01}' > "artifacts/reliability/$$target_env/canary-live-fallback.json"; \
			PROMETHEUS_QUERY_STUB_FILE="artifacts/reliability/$$target_env/canary-live-fallback.json" CANARY_METRICS_WINDOW=10m ./scripts/reliability/evaluate_canary_live.sh | tee "artifacts/reliability/$$target_env/canary-live-output.txt"; \
		fi; \
	done

gha-reliability-gates-open-remediation-item-on-failure: ## reliability-gates.yml::open-remediation-item-on-failure (manual local equivalent; requires gh auth).
	@command -v gh >/dev/null 2>&1 || { echo "gh CLI is required"; exit 1; }
	@run_id="$${RUN_ID:-local-$$(date +%s)}"; \
	sha="$${COMMIT_SHA:-$$(git rev-parse --verify HEAD)}"; \
	title="Reliability regression remediation: run $$run_id"; \
	body="$$(printf '%s\n' \
		'Automated reliability remediation item opened from local run.' \
		'' \
		"- Workflow run: local://$$run_id" \
		"- Commit: $$sha" \
		'- Required reviewer owner: $(RELIABILITY_REVIEW_OWNER)' \
		'' \
		'## Triage checklist' \
		'1. Collect soak/chaos/regression/canary artifacts for staging and preprod.' \
		'2. Identify regression root cause and impacted service(s).' \
		'3. Link remediation PR(s) and target release.' \
		'4. Close after gate passes on a subsequent run.' \
	)"; \
	gh issue create --repo "$(GITHUB_REPOSITORY)" --title "$$title" --body "$$body"

gha-reliability-weekly-report: ## Mirror reliability-weekly-report.yml.
	@$(MAKE) gha-reliability-weekly-report-generate

gha-reliability-weekly-report-generate: ## reliability-weekly-report.yml::generate-weekly-report
	@week_id="$(WEEK_ID)"; \
	if [[ -z "$$week_id" ]]; then week_id="$$(date -u +%G-W%V)"; fi; \
	open_regressions=0; \
	if [[ -n "$${GITHUB_TOKEN:-}" ]]; then \
		open_regressions="$$(curl -fsSL -H "Authorization: Bearer $${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" "$${GITHUB_API_URL:-https://api.github.com}/search/issues?q=repo:$${GITHUB_REPOSITORY}+is:issue+is:open+in:title+\"Reliability+regression+remediation\"" | jq -r '.total_count // 0')"; \
	else \
		echo "GITHUB_TOKEN is not set; OPEN_REGRESSIONS will default to 0"; \
	fi; \
	mkdir -p artifacts/reliability/weekly; \
	OPEN_REGRESSIONS="$$open_regressions" \
	RESOLVER_P95_MS="$(REL_REPORT_RESOLVER_P95_MS)" \
	AUTH_SUCCESS_RATIO="$(REL_REPORT_AUTH_SUCCESS_RATIO)" \
	GATEWAY_AVAILABILITY_RATIO="$(REL_REPORT_GATEWAY_AVAILABILITY_RATIO)" \
	RELIABILITY_REVIEW_OWNER="$(RELIABILITY_REVIEW_OWNER)" \
	REPORT_SOURCE="scheduled reliability gates for staging/preprod" \
	./scripts/reliability/generate_weekly_report.sh "$$week_id" "artifacts/reliability/weekly/$$week_id.md"

gha-secret-rotation-drill: ## Mirror secret-rotation-drill.yml.
	@$(MAKE) gha-secret-rotation-drill-rotate-and-drill

gha-secret-rotation-drill-rotate-and-drill: ## secret-rotation-drill.yml::rotate-and-drill
	chmod +x scripts/security/prepare_oidc_signing_key_rotation.sh
	chmod +x scripts/security/plan_service_credential_rotation.sh
	chmod +x scripts/security/run_emergency_key_compromise_drill.sh
	chmod +x scripts/security/verify_secret_audit_log_coverage.sh
	@run_id="$${GITHUB_RUN_ID:-local-$$(date +%s)}"; \
	next_kid="$(NEXT_KID)"; \
	if [[ -z "$$next_kid" ]]; then next_kid="dtg-signing-key-2"; fi; \
	activation_utc="$(ACTIVATION_UTC)"; \
	if [[ -z "$$activation_utc" ]]; then activation_utc="$$(date -u +%Y-%m-%dT%H:%M:%SZ)"; fi; \
	primary_deactivation_utc="$(PRIMARY_DEACTIVATION_UTC)"; \
	if [[ -z "$$primary_deactivation_utc" ]]; then primary_deactivation_utc="$$(date -u +%Y-%m-%dT%H:%M:%SZ)"; fi; \
	ROTATION_ID="oidc-rotation-$$run_id" \
	OUTPUT_DIR="artifacts/security/rotation/oidc-rotation-$$run_id" \
	NEXT_KID="$$next_kid" \
	ACTIVATION_UTC="$$activation_utc" \
	PRIMARY_DEACTIVATION_UTC="$$primary_deactivation_utc" \
	scripts/security/prepare_oidc_signing_key_rotation.sh; \
	INCIDENT_ID="incident-$$run_id" \
	COMPROMISED_KID="dtg-signing-key-1" \
	REPLACEMENT_KID="dtg-signing-key-2" \
	OUTPUT_DIR="artifacts/security/emergency-drills/incident-$$run_id" \
	scripts/security/run_emergency_key_compromise_drill.sh; \
	ROTATION_ID="service-credentials-$$run_id" \
	OUTPUT_DIR="artifacts/security/rotation/service-credentials-$$run_id" \
	scripts/security/plan_service_credential_rotation.sh; \
	scripts/security/verify_secret_audit_log_coverage.sh docs/security/audit-log-samples/secret-audit-log.sample.json

gha-security-supply-chain: ## Mirror security-supply-chain.yml.
	@$(MAKE) gha-security-supply-chain-vulnerability-management
	@$(MAKE) gha-security-supply-chain-sbom-and-attestation

gha-security-supply-chain-vulnerability-management: ## security-supply-chain.yml::vulnerability-management
	cargo install cargo-audit --locked
	mkdir -p artifacts/security
	cargo audit --json > artifacts/security/cargo-audit.json

gha-security-supply-chain-sbom-and-attestation: ## security-supply-chain.yml::sbom-and-attestation (local attestation is informational).
	mkdir -p artifacts/security
	@if command -v syft >/dev/null 2>&1; then \
		syft dir:. -o spdx-json=artifacts/security/sbom.spdx.json; \
	elif command -v docker >/dev/null 2>&1; then \
		docker run --rm -v "$(ROOT_DIR):/workspace" anchore/syft:latest dir:/workspace -o spdx-json=/workspace/artifacts/security/sbom.spdx.json; \
	else \
		echo "Install syft (recommended) or docker to generate SBOM locally."; \
		exit 1; \
	fi
	@echo "SBOM generated at artifacts/security/sbom.spdx.json"
	@echo "GitHub provenance attestation (actions/attest-build-provenance) is GitHub-hosted and not mirrored locally."

gha-w3c-interop: ## Mirror w3c-interop-compatibility.yml.
	@$(MAKE) gha-w3c-interop-compatibility-pipeline

gha-w3c-interop-compatibility-pipeline: ## w3c-interop-compatibility.yml::compatibility-pipeline
	@command -v pnpm >/dev/null 2>&1 || { echo "pnpm is required"; exit 1; }
	pnpm --dir sdk/typescript install --frozen-lockfile
	./scripts/interop/run_compatibility_pipeline.sh
