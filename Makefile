IMAGE_NAME := yubi-voice-auditor

.PHONY: lock build run test

lock:
	pip install --upgrade pip && pip freeze > requirements.lock

build:
	docker build -t $(IMAGE_NAME) .

run: build
	docker run --rm $(IMAGE_NAME)

test: build
	docker run --rm $(IMAGE_NAME) pytest -q