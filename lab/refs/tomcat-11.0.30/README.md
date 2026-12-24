# Lab reference tomcat-11.0.30

Apache Tomcat from the official image, set up the way an administrator leaves a small
installation: the default web applications, the manager open to remote clients, accounts, an
HTTPS connector, and one deployed application (the *portal*).

## Versions

Read from the running containers (`catalina.sh version`, `/etc/os-release`), 2026-12-24 UTC.

| Part | Value |
|---|---|
| Image | `tomcat:11.0.30-jre21-temurin-noble@sha256:43015c01cf2689d32821d53287b88838212d7f0c15f6c504a8090a6e77247fd6` |
| Tomcat | Apache Tomcat/11.0.30, built Dec 3 2026 00:07:58 UTC |
| JVM | 21.0.13.1+2-LTS, Eclipse Adoptium |
| OS | Ubuntu 24.04.5 LTS, amd64 |
| Native | APR 1.7.2 and Tomcat Native loaded (OpenSSL 3.0.13); **not** used for TLS, the connector names JSSE |
| Architecture | x86_64 |

11.0.30 was the newest 11.0 tag of the image on Docker Hub when the reference was made.

## Instances

| Variant | Persona | Container | Host name | Loopback ports |
|---|---|---|---|---|
| a | northwind | `tc-a` 10.231.30.10 | `www.northwind-trading.example` | 18300 http, 18301 https |
| b | kestrel | `tc-b` 10.231.30.11 | `portal.kestrel.test` | 18302 http, 18303 https |

Start with `lab/up.sh tomcat-11.0.30`, stop with `lab/down.sh tomcat-11.0.30`. The network is
internal (10.231.30.0/24); the gateway (`lab/refs/_shared/gateway`) is the only container with
a published port and the server sees every client as 10.231.30.2.

## What `seed.sh` changes in the image (and nothing else)

1. `webapps.dist` is copied to `webapps` (the image ships `webapps` empty).
2. The `RemoteCIDRValve` of the **manager** application is removed, so that remote clients get
   the Basic challenge of the manager instead of a 403. The valves of `host-manager`, `docs`
   and `examples` are stock: they answer 403 to any client that is not on the loopback.
3. `conf/tomcat-users.xml`: the accounts of the persona (`personas/*.env`).
4. `conf/server.xml`: an HTTPS connector on 8443 (`conf/https-connector.xml`): NIO, JSSE
   implementation, a PEM certificate of the persona, **no HTTP/2 upgrade**.
5. `webapps/portal.war`: the portal application (`app/`, rendered by `build-app.py` for each
   persona, deterministic: two runs of `prepare.sh` give the same bytes).

Default error pages, the welcome page, access logging and the `LockOutRealm` are stock. No
connector timeout is set by the lab, so the two ports differ: **20 s on 8080**
(`connectionTimeout="20000"` in the image's `server.xml`) and **60 s on 8443** (the added
connector, like the commented sample in `server.xml`, sets none, so Tomcat's default applies).
Both a kept-alive answer (`Keep-Alive: timeout=`) and the moment the server closes show it.
There is no installer: Tomcat has none to finish.

## The portal application

`/portal/` (a neutral context path, so that routes do not carry a persona name): a welcome
page, a product list, two static pages with a stylesheet, script and logo, `GET
/portal/api/status` and `/portal/api/products` (JSON), and `/portal/account/` behind a FORM
login (`j_security_check`, role `staff`). The content is made up; dates of its files are the
persona's `content_mtime`.

## Accounts

Fictional, for this lab only: see `personas/northwind.env` and `personas/kestrel.env`. The
manager account (`nwt_admin`, `kestrel-admin`) has `manager-gui` and `manager-script`; four
users have the role `staff`.

## Health check and warm-up

`health.sh` asks `/portal/api/status`. After the first success it asks each JSP once from the
container's network address, so that compilation is over before the first capture.

## Not done, and assumptions

- That a common administrator removes the manager's remote-address valve, adds a JSSE
  connector without HTTP/2 and deploys one application under a neutral path is this lab's
  choice, not a measurement of real installations.
- The welcome page prints the current year (from the server's clock); it is the same for the
  whole capture and replica.
- Instance b was checked (health, portal page) and is the second installation of `rsh-lab measure`'s
  shared-values check; it was not captured.
