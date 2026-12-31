.PHONY: install lint typecheck test test-opa schemas check-phase3

install:
	python3 -m pip install -e ".[dev]"

lint:
	ruff check contracts tests

typecheck:
	mypy contracts tests

test:
	pytest tests/test_contracts.py

test-opa:
	opa test purple-judge/policies -v

schemas:
	python3 -m contracts.export_schemas

check-phase3: lint typecheck test test-opa schemas
