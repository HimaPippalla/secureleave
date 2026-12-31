.PHONY: install test lint sast sca run scan-image
install:   ; pip install -r requirements-dev.txt
test:      ; pytest --cov=app --cov-report=term-missing
lint:      ; ruff check .
sast:      ; bandit -r app -c pyproject.toml && semgrep scan --config p/owasp-top-ten --config p/python --error app
sca:       ; pip-audit -r requirements.txt --strict
run:       ; uvicorn app.main:app --reload
scan-image:; docker build -t secureleave . && trivy image --severity HIGH,CRITICAL secureleave
