FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/portscope ./cmd/portscope

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/portscope /usr/local/bin/portscope
USER nonroot:nonroot
EXPOSE 8743
ENTRYPOINT ["/usr/local/bin/portscope"]
CMD ["serve", "-demo", "-addr", "0.0.0.0:8743", "-listen-any"]
