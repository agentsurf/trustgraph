# Everything a change must pass. `make check` is what CI runs.
.PHONY: build collector gen lint vectors test test-go test-python test-typescript lab-selftest check bundle clean

# The database tests always run on SQLite. They also run on PostgreSQL when
# one is reachable, and the store tests on S3 when an endpoint is given:
#   TRUSTGRAPH_TEST_POSTGRES=postgres://localhost/postgres
#   TRUSTGRAPH_TEST_S3_ENDPOINT=127.0.0.1:9000  (with AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY)
ifndef TRUSTGRAPH_TEST_POSTGRES
ifeq ($(shell pg_isready -q 2>/dev/null && echo up),up)
export TRUSTGRAPH_TEST_POSTGRES := postgres://localhost/postgres
endif
endif

VERSION ?= $(shell sed -n 's/^LAB_VERSION=//p' deploy/lab/.env.example)
PLATFORM := $(shell go env GOOS)-$(shell go env GOARCH)
BUNDLE := audit-lab-$(VERSION)-$(PLATFORM)

build:
	go build -o bin/ ./cmd/...

# The audit collector is an OpenTelemetry Collector distribution, assembled by
# the collector builder from collector/builder.yaml. The builder's version
# must match the component versions in that file.
OCB_VERSION := v0.162.0
COLLECTOR_SOURCES := collector/builder.yaml go.mod $(shell find collector internal registry -name '*.go' -not -path 'collector/build/*' -not -name '*_test.go') $(shell find registry -name '*.yaml')

bin/auditcol: $(COLLECTOR_SOURCES)
	go run go.opentelemetry.io/collector/cmd/builder@$(OCB_VERSION) --config collector/builder.yaml
	@# Copied to a new file and moved into place: overwriting a binary that
	@# has been run makes macOS refuse to start it again.
	mkdir -p bin && cp collector/build/auditcol bin/auditcol.new && mv -f bin/auditcol.new bin/auditcol

collector: bin/auditcol

gen: build
	./bin/audit-gen

lint: build
	./bin/audit-lint registry/
	./bin/audit-gen --check

vectors: build
	./bin/audit-lint --vectors

test-go: collector
	gofmt -l $$(git ls-files '*.go') | (! grep .) || (echo "gofmt needed on the files above" && exit 1)
	go vet ./...
	go test -timeout 900s ./...

test-python:
	cd sdk/python && python3 -m mypy && python3 -m unittest discover -s . -t .

sdk/typescript/node_modules: sdk/typescript/package-lock.json
	cd sdk/typescript && npm ci --no-audit --no-fund

test-typescript: sdk/typescript/node_modules
	cd sdk/typescript && npx tsc --noEmit && node --test "test/**/*.test.ts"

lab-selftest: build collector
	./deploy/lab/selftest.sh

test: test-go test-python test-typescript

check: lint vectors test lab-selftest
	@echo "check: passed (SQLite$(if $(TRUSTGRAPH_TEST_POSTGRES),$(comma) PostgreSQL,; PostgreSQL not tested)$(if $(TRUSTGRAPH_TEST_S3_ENDPOINT),$(comma) S3,; S3 not tested))"

comma := ,

# The lab bundle for outside testers: binaries, scripts, checklists, checksums.
bundle: collector
	rm -rf dist/$(BUNDLE)
	mkdir -p dist/$(BUNDLE)/deploy/lab/bin dist/$(BUNDLE)/test dist/$(BUNDLE)/docs
	CGO_ENABLED=0 go build -trimpath -o dist/$(BUNDLE)/deploy/lab/bin/ ./cmd/auditd ./cmd/audit-verify ./cmd/audit-sample
	cp bin/auditcol dist/$(BUNDLE)/deploy/lab/bin/
	cp collector/config/node-agent.yaml dist/$(BUNDLE)/deploy/lab/collector.yaml
	cp deploy/lab/*.sh deploy/lab/.env.example dist/$(BUNDLE)/deploy/lab/
	rm dist/$(BUNDLE)/deploy/lab/selftest.sh
	cp -R test/acceptance dist/$(BUNDLE)/test/
	cp docs/audit-service-staged-delivery-v1.md dist/$(BUNDLE)/docs/
	cp LICENSE dist/$(BUNDLE)/
	cd dist/$(BUNDLE) && find . -type f ! -name SHA256SUMS | sort | xargs shasum -a 256 > SHA256SUMS
	tar -czf dist/$(BUNDLE).tar.gz -C dist $(BUNDLE)
	cd dist && shasum -a 256 $(BUNDLE).tar.gz > $(BUNDLE).tar.gz.sha256
	@echo "wrote dist/$(BUNDLE).tar.gz"

clean:
	rm -rf bin dist collector/build
