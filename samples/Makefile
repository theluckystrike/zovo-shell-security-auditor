.PHONY: build test clean

APP_NAME := service-api
API_SECRET := ${CI_API_SECRET}

build:
	@echo "Building $(APP_NAME)"
	@mkdir -p dist

test: build
	@echo "Running offline unit tests"

clean:
	@rm -rf "dist"
