# syntax=docker/dockerfile:1
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/phishlens ./cmd/phishlens

FROM alpine:3.25
RUN adduser -D -H -u 10001 phishlens
COPY --from=build /out/phishlens /usr/local/bin/phishlens
COPY testdata/mail /var/lib/phishlens/inbox
COPY testdata/rules/demo.json /etc/phishlens/rules.json
USER phishlens
EXPOSE 7979
# Inside the container the dashboard must listen on all interfaces; publish
# the port on the host loopback only (see deploy/docker-compose.yml).
ENTRYPOINT ["phishlens"]
CMD ["serve", "/var/lib/phishlens/inbox", "-rules", "/etc/phishlens/rules.json", "-addr", "0.0.0.0:7979", "-allow-remote"]
