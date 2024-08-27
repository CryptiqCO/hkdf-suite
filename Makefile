.PHONY: test lint

test:
	pytest -q

lint:
	ruff check .

docs-preview:
	@echo "Docs live under docs/ — render externally if needed."

