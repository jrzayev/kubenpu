ARG QUALCOMM_IMAGE=ghcr.io/quic/cloud_ai_inference_ubuntu24:1.20.2.0

FROM golang:1.27 AS build

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags "-X github.com/jrzayev/kubenpu/pkg/config.Version=$(tr -d '[:space:]' < VERSION)" \
    -o /out/ ./cmd/agent ./cmd/kubenpuctl ./hack/nvidiatest

FROM scratch AS binaries

COPY --from=build /out/ /out/

FROM python:3.12-slim AS l4

FROM python:3.12-slim AS tpu

RUN pip install --no-cache-dir 'jax[tpu]==0.12.2'

FROM $QUALCOMM_IMAGE AS compiler

COPY hack/hwtest/compile.py /compile.py

RUN /opt/qeff-env/bin/python3 /compile.py /model

FROM scratch AS model

COPY --from=compiler /model/ /model/
