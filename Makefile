.PHONY: demo test lint fmt live results check

demo:
	python3 -m guardrail_lab run --target scripted --check

test:
	uv run pytest

lint:
	uv run ruff check .
	uv run ruff format --check .

fmt:
	uv run ruff format .
	uv run ruff check --fix .

live:
	python3 -m guardrail_lab run --target live --trials 3 --out reports/live-gemini-2.5-flash.json

results:
	python3 -m guardrail_lab render --scripted reports/scripted.json --live reports/live-gemini-2.5-flash.json --update-readme README.md
