BINARY := bin/agent
CMD := ./cmd/agent

BINARY_KUBENPUCTL := bin/kubenpuctl
CMD_KUBENPUCTL := ./cmd/kubenpuctl


VERSION := $(shell tr -d '[:space:]' < VERSION)

GOOS := linux
GOARCH := amd64

GO_BUILD := CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath \
	-ldflags "-X github.com/jrzayev/kubenpu/pkg/config.Version=$(VERSION)"

DIST := dist
DIST_AGENT := kubenpu-agent-$(GOOS)-$(GOARCH)
DIST_KUBENPUCTL := kubenpuctl-$(GOOS)-$(GOARCH)

.PHONY: build build-agent build-kubenpuctl release-files generate test clean vet fmt verify check-manifests set-version check-version

build: build-agent build-kubenpuctl

build-agent:
	mkdir -p bin
	$(GO_BUILD) -o $(BINARY) $(CMD)

build-kubenpuctl:
	mkdir -p bin
	$(GO_BUILD) -o $(BINARY_KUBENPUCTL) $(CMD_KUBENPUCTL)

release-files: build
	mkdir -p $(DIST)
	cp $(BINARY) $(DIST)/$(DIST_AGENT)
	cp $(BINARY_KUBENPUCTL) $(DIST)/$(DIST_KUBENPUCTL)
	cd $(DIST) && sha256sum $(DIST_AGENT) $(DIST_KUBENPUCTL) > SHA256SUMS

generate:
	go generate ./...

test:
	GOOS=$(GOOS) GOARCH=$(GOARCH) go test ./... -v

vet:
	GOOS=$(GOOS) GOARCH=$(GOARCH) go vet ./...

fmt:
	GOOS=$(GOOS) GOARCH=$(GOARCH) go fmt ./...

clean:
	rm -rf bin $(DIST)

verify:
	bpftool prog load pkg/loader/bpf_x86_bpfel.o /sys/fs/bpf/agent_test
	rm /sys/fs/bpf/agent_test

check-manifests:
	hack/manifests/check.sh


CHART := deploy/helm/Chart.yaml
KUSTOMIZATION := deploy/kustomize/base/kustomization.yaml

set-version:
	V=$(VERSION) yq -i '.version = strenv(V) | .appVersion = strenv(V) | .appVersion style="double"' $(CHART)
	V=$(VERSION) yq -i '.labels[0].pairs["app.kubernetes.io/version"] = strenv(V) | .labels[0].pairs["app.kubernetes.io/version"] style="double" | .images[0].newTag = strenv(V) | .images[0].newTag style="double"' $(KUSTOMIZATION)

check-version:
	@test "$$(yq '.version' $(CHART))" = "$(VERSION)" || { echo "Chart.yaml version != $(VERSION)"; exit 1; }
	@test "$$(yq '.appVersion' $(CHART))" = "$(VERSION)" || { echo "Chart.yaml appVersion != $(VERSION)"; exit 1; }
	@test "$$(yq '.labels[0].pairs["app.kubernetes.io/version"]' $(KUSTOMIZATION))" = "$(VERSION)" || { echo "kustomization.yaml label != $(VERSION)"; exit 1; }
	@test "$$(yq '.images[0].newTag' $(KUSTOMIZATION))" = "$(VERSION)" || { echo "kustomization.yaml newTag != $(VERSION)"; exit 1; }
	@echo "version $(VERSION) ok"
