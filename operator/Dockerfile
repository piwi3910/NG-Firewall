# Build from the top of the repository: docker build -f operator/Dockerfile .
FROM --platform=$BUILDPLATFORM golang:1.27.5-trixie AS build
WORKDIR /src
COPY . .
ARG TARGETARCH VERSION=development
RUN cd operator && CGO_ENABLED=0 GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags "-s -w -X main.version=$VERSION" -o /kvguard-operator .

FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /kvguard-operator /kvguard-operator
ENTRYPOINT ["/kvguard-operator"]
