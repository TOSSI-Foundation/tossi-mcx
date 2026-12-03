# SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
# SPDX-FileCopyrightText: 2026 TOSSI Foundation
# SPDX-License-Identifier: Apache-2.0

# TossiCore MCX: the server (tossi-mcx) and its admin tools (mcx-certs, mcx-users, mcx-groups, mcx-passwd), built with
# TossiCore's Tossi-libs (build context "tossilibs", as for every TossiCore NF: go.mod replaces it with ../tossi-libs, so /go/src/tossi-libs).
FROM golang:1.27.1-bookworm@sha256:648f440f42a0958804efb24df176f806f9d353b41f1c0627f666428e40310f6b AS builder

WORKDIR /go/src/mcx
COPY --from=tossilibs . /go/src/tossi-libs
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG VCS_REF=unknown
# the version in the TossiCore start line (Tossi-libs util/logger) and in the SIP User-Agent (main.version)
ARG L=github.com/TOSSI-Foundation/Tossi-libs/util/logger
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION} -X ${L}.version=${VERSION} -X ${L}.build=${VCS_REF}" -o /out/ \
      ./cmd/tossi-mcx ./cmd/mcx-certs ./cmd/mcx-users ./cmd/mcx-groups ./cmd/mcx-passwd

FROM alpine:3.24@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b AS mcx

ARG VERSION=dev
ARG VCS_REF=unknown
LABEL org.opencontainers.image.version="${VERSION}" \
    org.opencontainers.image.revision="${VCS_REF}" \
    org.opencontainers.image.title="tossi-mcx" \
    org.opencontainers.image.description="TossiCore MCX: MCPTT, MCData and MCVideo server with its IdMS" \
    org.opencontainers.image.vendor="TOSSI" \
    org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/ /usr/local/bin/

# its data (certificates, users, groups, files) lives on a volume at /var/lib/tossi-mcx, owned by this user
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/tossi-mcx"]
CMD ["-cfg", "/etc/mcx/mcxcfg.yaml"]
