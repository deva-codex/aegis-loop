.PHONY: install lint typecheck drift test test-contracts test-opa test-vector schemas check-phase3 test-all

install:
	python3 -m pip install -e ".[dev]"

lint:
	ruff check contracts tests blue-mesh purple-judge red-plane ebpf-policies mcp-servers cyber-range infra/scripts

typecheck:
	mypy contracts tests

drift:
	python3 infra/scripts/check_policy_drift.py

test:
	pytest tests/

test-contracts:
	pytest tests/test_contracts.py

test-opa:
	opa test purple-judge/policies -v

test-vector:
	vector validate --config-yaml infra/telemetry/vector-ocsf.yaml --no-environment
	vector test infra/telemetry/vector-ocsf.yaml

schemas:
	python3 -m contracts.export_schemas

check-phase3: lint typecheck drift test-contracts test-opa schemas

test-all: lint typecheck drift test test-opa test-vector schemas
