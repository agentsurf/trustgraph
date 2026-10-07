# Everything a change must pass. `make check` is what CI runs.
.PHONY: build gen lint vectors test test-go test-python test-typescript lab-selftest check clean

build:
	go build -o bin/ ./cmd/...

gen: build
	./bin/audit-gen

lint: build
	./bin/audit-lint registry/
	./bin/audit-gen --check

vectors: build
	./bin/audit-lint --vectors

test-go:
	gofmt -l . | (! grep .) || (echo "gofmt needed on the files above" && exit 1)
	go vet ./...
	go test ./...

test-python:
	cd sdk/python && python3 -m mypy && python3 -m unittest discover -s . -t .

sdk/typescript/node_modules: sdk/typescript/package-lock.json
	cd sdk/typescript && npm ci --no-audit --no-fund

test-typescript: sdk/typescript/node_modules
	cd sdk/typescript && npx tsc --noEmit && node --test "test/**/*.test.ts"

lab-selftest:
	./deploy/lab/selftest.sh

test: test-go test-python test-typescript

check: lint vectors test lab-selftest
	@echo "check: passed"

clean:
	rm -rf bin
