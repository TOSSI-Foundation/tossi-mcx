<!-- SPDX-FileCopyrightText: 2026 TOSSI Foundation -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

<p align="center">
  <img src="docs/images/tossi_logo.webp" width="96" alt="TOSSI logo">
</p>

<h1 align="center">TOSSI Core MCX</h1>

<p align="center">
  The mission critical services server of TOSSI Core: MCPTT, MCData and MCVideo, with its own identity management server.
</p>

<p align="center">
  <a href="https://github.com/TOSSI-Foundation/TOSSI-MCX-ANDROID"><b>Android app</b></a>
  &nbsp;·&nbsp;
  <a href="https://tossi.org/docs/">Documentation</a>
  &nbsp;·&nbsp;
  <a href="#build-from-source">Build from source</a>
</p>

## Overview

TOSSI Core MCX lets a group of users talk to each other over a 5G network in the same way as with two-way radios.
It is the server side of the mission critical services of TOSSI Core. An administrator starts it in TOSSI NMS, and the
phones connect to it with the [TOSSI Core MCX Android app](https://github.com/TOSSI-Foundation/TOSSI-MCX-ANDROID).

The code was written for TOSSI Core and imported into this repository from the TossiCore tree. It is not based on
another MCX project. It uses the TOSSI Core shared libraries ([tossi-libs](https://github.com/TOSSI-Foundation/tossi-libs))
for logging, in the same way as the other TOSSI Core network functions.

| Item | Value |
|---|---|
| Version | 0.1.0 (file `VERSION`) |
| Language | Go |
| Services | MCPTT (3GPP TS 24.379, TS 24.380), MCData (TS 24.282), MCVideo (TS 24.281, TS 24.581) |
| Licence | Apache-2.0 |

## Features

| Feature | Description |
|---|---|
| Group calls | Chat group calls, pre-arranged group calls and broadcast group calls. |
| Private calls | Calls between two users. |
| Floor control | A floor control server per call (TS 24.380): one person talks at a time, other requests wait in a queue. |
| Affiliation | Each client tells the server which groups it listens to (TS 24.379); group calls invite only those users. |
| MCData | Short data messages and file distribution over HTTPS, to users and to groups, with delivery, read and download notifications (TS 24.282). |
| MCVideo | Group video calls (TS 24.281, TS 24.581). |
| Identity management | An IdMS after TS 33.180: OpenID Connect authorization code flow with PKCE (S256), ES256 JWT access tokens. |
| Group management | Signed-in users get their groups and members as JSON over HTTPS (the role of the TS 24.481 group management server). Groups can be changed while the server runs. |
| Mission critical QoS | As an application function towards the PCF (Npcf_PolicyAuthorization, TS 29.514), the server requests 5QI 65 for voice and floor control and 5QI 69 for SIP signalling. |
| Media relay | Each member of a call gets its own UDP ports for RTP, RTCP and floor control. Media from the app is protected with SRTP. |

## How it works

The server has two SIP edges. Both share one user directory, one call manager and one set of groups.

- **IMS edge.** SIP from the S-CSCF of the IMS. Users are known from the third-party REGISTER requests of the IMS
  (TS 24.229, TS 24.379). Requests are taken only from the addresses in `sip.trusted`.
- **Client access.** The server's own SIP access for the MCX app: SIP over TLS 1.3, with an IdMS access token in
  `Authorization: Bearer` on every REGISTER and INVITE (RFC 8898). The app keeps one outbound flow (RFC 5626).

Requests are routed to a service by its public service identity (PSI): `sip:mcptt@<domain>`, `sip:mcdata@<domain>`
and `sip:mcvideo@<domain>`.

The HTTPS listener of the IdMS also serves the group management endpoint (`/gms/groups`) and the MCData file
server. The IdMS routes are under the issuer path, for example `/idms/authorize`, `/idms/token`,
`/idms/.well-known/openid-configuration` and `/idms/jwks`.

The ports used in the example configuration `config/mcxcfg.yaml`:

| Connection | Port |
|---|---|
| SIP from the IMS (UDP) | 5070 |
| SIP over TLS for the app | 5071 |
| IdMS, group management and files (HTTPS) | 8443 |
| Media (RTP, RTCP, floor control) | 40000 to 40999, 4 ports for each member of a call |
| N5 notifications from the PCF | 7778 |

## Getting started

### Configuration

The server reads one YAML file, given with `-cfg` (default `/etc/mcx/mcxcfg.yaml`). The example `config/mcxcfg.yaml`
has these sections under `configuration`:

| Key | Description |
|---|---|
| `domain`, `address` | The IMS domain and the address where the IMS and the phones reach the server. |
| `sip` | The IMS edge: transport, bind address, port and trusted addresses. |
| `psi` | The user parts of the PSIs for MCPTT, MCData and MCVideo. |
| `media` | Bind address and port range for media. |
| `n5` | The PCF address and the notification listener for mission critical QoS. |
| `groupsFile`, `groups` | The live groups file, created from `groups` at the first start. |
| `clientAccess` | The SIP over TLS access for the app: port, certificate, key and flow timer. |
| `idms` | The IdMS: listener, issuer, audience, signing key, users file, token lifetime and OAuth clients. |
| `mcdata` | Size limits, message queues and file storage. |

### Admin tools

| Command | Description |
|---|---|
| `mcx-certs` | Makes the CA, the server certificate for the client access and the IdMS, and the IdMS signing key. |
| `mcx-users` | Lists, adds and changes IdMS accounts. The running server reads the change within seconds. |
| `mcx-groups` | Lists, creates and changes groups. The running server reads the groups file again within seconds. |
| `mcx-passwd` | Makes the password hash of a users-file entry, from a password read on stdin. |
| `mcx-client` | A headless MCPTT client for tests against the IMS edge, without the IMS. Not included in the image. |

## Build from source

The Go module replaces `github.com/TOSSI-Foundation/Tossi-libs` with `../tossi-libs`, so clone
[tossi-libs](https://github.com/TOSSI-Foundation/tossi-libs) next to this repository.

```sh
go build ./cmd/...
go test ./...
```

The Dockerfile builds the server and the admin tools (`tossi-mcx`, `mcx-certs`, `mcx-users`, `mcx-groups`,
`mcx-passwd`) into an Alpine image that runs as user 65532. It takes tossi-libs from a named build context
`tossilibs`:

```sh
docker build --build-context tossilibs=../tossi-libs \
  --build-arg VERSION=$(cat VERSION) --build-arg VCS_REF=$(git rev-parse --short HEAD) \
  -t tossi-mcx .
```

The image starts `tossi-mcx -cfg /etc/mcx/mcxcfg.yaml`. Its data (certificates, users, groups, files) is kept on a
volume at `/var/lib/tossi-mcx`.

## Project layout

```text
cmd/                 tossi-mcx server and the tools mcx-certs, mcx-users, mcx-groups, mcx-passwd, mcx-client
config/              example configuration files
factory/             configuration loading and checks
logger/              loggers of the server
internal/arbiter/    floor control server (TS 24.380)
internal/directory/  registrations, groups and affiliations
internal/edge/       SIP edges: sipedge (IMS) and clientedge (app over TLS)
internal/gms/        group management endpoint
internal/idms/       identity management server
internal/mcdata/     MCData messages and file distribution
internal/n5/         application function towards the PCF
internal/relay/      media relay
internal/routing/    PSI routing
internal/session/    call manager, SDP and SRTP
```

## License

Licensed under the Apache License, Version 2.0 (see [LICENSE](LICENSE)). Copyright 2026 TOSSI Foundation. The
notices are in [NOTICE.txt](NOTICE.txt).

## References

| Project | Use in this repository | Licence |
|---|---|---|
| [tossi-libs](https://github.com/TOSSI-Foundation/tossi-libs) | TOSSI Core shared libraries (logger), as `../tossi-libs` | Apache-2.0 |
| [TOSSI Core MCX for Android](https://github.com/TOSSI-Foundation/TOSSI-MCX-ANDROID) | The client app for the client access | Apache-2.0 |
| [sipgo](https://github.com/emiago/sipgo) | SIP stack of both edges | BSD-2-Clause |
| [pion/srtp](https://github.com/pion/srtp) | SRTP for media | MIT |
| [zap](https://github.com/uber-go/zap) | Logging | MIT |
| [yaml.v3](https://github.com/go-yaml/yaml) | Configuration and groups files | MIT and Apache-2.0 |
| 3GPP TS 24.379 | MCPTT call control | Specification |
| 3GPP TS 24.380 | MCPTT media plane control (floor control) | Specification |
| 3GPP TS 24.282 | MCData signalling control | Specification |
| 3GPP TS 24.281 | MCVideo signalling control | Specification |
| 3GPP TS 24.581 | MCVideo media plane control | Specification |
| 3GPP TS 24.481 | MC services group management (role of the group management endpoint) | Specification |
| 3GPP TS 33.180 | Security of the mission critical service (IdMS) | Specification |
| 3GPP TS 24.229 | IP multimedia call control based on SIP and SDP (third-party registration) | Specification |
| 3GPP TS 29.514 | Npcf_PolicyAuthorization (N5 towards the PCF) | Specification |
| IETF RFC 6749, RFC 7636, RFC 7519 | OAuth 2.0, PKCE and JWT for the IdMS | Specification |
| IETF RFC 5626, RFC 8898 | SIP outbound and Bearer tokens in SIP | Specification |
