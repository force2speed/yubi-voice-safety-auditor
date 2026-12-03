IMAGE_NAME := yubi-voice-auditor

.PHONY: lock build run test

lock:
	pip install --upgrade pip && pip freeze | grep -v "^-e " | grep -v "@ file://" > requirements.lock

build:
	docker build -t $(IMAGE_NAME) .

run: build
	mkdir -p output
	docker run --rm -v "$(CURDIR)/output:/app/output" $(IMAGE_NAME)

test: build
	docker run --rm $(IMAGE_NAME) pytest -q