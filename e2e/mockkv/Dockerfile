FROM golang:1.27@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /mockkv . && mkdir /shared

FROM gcr.io/distroless/static:nonroot@sha256:d62067879de890a1def9da0e7766b7d20810a5e5555cef8506b752437d7a3e88

COPY --from=builder /mockkv /mockkv
# The compose volume mounted here starts as a copy of this directory, so it
# must already be writable by nonroot for the CA file mockkv writes into it.
COPY --from=builder --chown=nonroot:nonroot /shared /shared

ENTRYPOINT ["/mockkv"]
