FROM golang:1.27 AS build

ARG VERSION=dev
ARG TARGETARCH=amd64

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
    go build -trimpath -o /out/agent ./cmd/agent

FROM gcr.io/distroless/static-debian13:latest@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a

ARG VERSION=dev

LABEL org.opencontainers.image.source="https://github.com/jrzayev/kubenpu" \
      org.opencontainers.image.description="Per-pod visibility into GPU and NPU usage on Kubernetes, built with eBPF" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"

ENV KUBENPU_APP_VERSION=${VERSION}

COPY --from=build /out/agent /agent

ENTRYPOINT ["/agent"]
