FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN go mod tidy && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /server ./cmd/server
FROM alpine:3.20
RUN apk add --no-cache ca-certificates su-exec && addgroup -S -g 65532 trust && adduser -S -D -H -u 65532 -G trust trust
COPY --from=build /server /usr/local/bin/trusthandshake
COPY deploy-entrypoint.sh /usr/local/bin/deploy-entrypoint.sh
RUN chmod 0755 /usr/local/bin/deploy-entrypoint.sh
EXPOSE 8089
ENTRYPOINT ["/usr/local/bin/deploy-entrypoint.sh"]
