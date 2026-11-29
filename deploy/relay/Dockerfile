# Runs keywire-relay as a static binary under a non-root user.
# Build from the repository root:
#   docker build -f deploy/relay/Dockerfile -t keywire-relay go
FROM golang:1.27 AS build
ARG VERSION=""
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=${VERSION}" -o /keywire-relay ./cmd/keywire-relay \
	&& mkdir /data

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /keywire-relay /usr/local/bin/keywire-relay
COPY --from=build --chown=nonroot:nonroot /data /data
EXPOSE 8443 3478/udp
ENTRYPOINT ["keywire-relay"]
CMD ["--listen", ":8443", "--key-file", "/data/relay-key.json"]
