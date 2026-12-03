IMAGE_NAME := yubi-voice-auditor

.PHONY: lock build run test audit pre-dial validate-policy

lock:
	pip install --upgrade pip && pip freeze | grep -v "^-e " | grep -v "@ file://" > requirements.lock

build:
	docker build -t $(IMAGE_NAME) .

run: build
	mkdir -p output
	docker run --rm -v "$(CURDIR)/output:/app/output" $(IMAGE_NAME)

test: build
	docker run --rm $(IMAGE_NAME) pytest -q

audit: build
	mkdir -p output
	docker run --rm -v "$(CURDIR)/output:/app/output" -v "$(CURDIR)/$(FILE):/app/input.jsonl:ro" $(IMAGE_NAME) python -m auditor.cli audit /app/input.jsonl

pre-dial: build
	docker run --rm -v "$(CURDIR)/$(FILE):/app/input.jsonl:ro" $(IMAGE_NAME) python -m auditor.cli pre-dial /app/input.jsonl

validate-policy: build
	docker run --rm $(IMAGE_NAME) python -m auditor.cli validate-policy policies/rbi_recovery_v1.json