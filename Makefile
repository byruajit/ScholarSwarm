.PHONY: install test lint redteam serve dashboard docker
install:
	python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
test:
	.venv/bin/python -m pytest
lint:
	.venv/bin/ruff check src tests
redteam:
	.venv/bin/scholarswarm redteam
serve:
	.venv/bin/scholarswarm serve
dashboard:
	.venv/bin/scholarswarm dashboard --out reports/dashboard.html
docker:
	docker build -t scholarswarm:1.0.0 .
