FROM golang:1.27 AS build

ARG TARGETARCH=amd64

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
    go build -trimpath -o /out/ioctlstorm ./hack/ioctlstorm

FROM gcr.io/distroless/static-debian12:latest

COPY --from=build /out/ioctlstorm /ioctlstorm

ENTRYPOINT ["/ioctlstorm"]
