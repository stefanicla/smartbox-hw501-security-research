# SBX-2026-03 — Unauthenticated local management API with permissive CORS and no CSRF

> **Status:** Dynamically confirmed for the read surface. The CSRF and CORS components are confirmed from the server behavior and code, but an end-to-end browser-driven CSRF proof was not run. State-changing handlers were not invoked with valid parameters.

## 1. Header

| Field | Value |
|---|---|
| Public ID | `SBX-2026-03` |
| Title | Unauthenticated local management API with permissive CORS and no CSRF |
| Qualitative severity | **High** on the adapter |
| Practical risk | Configuration and logs are readable or writable by anyone on the AP; this is the staging surface for the command injection. |
| CVSS v4.0 vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N` |
| CVSS v4.0 score | **8.7 (High)** |
| Validation status | Dynamically confirmed |
| Validation detail | Dynamically confirmed for the read surface; static for CSRF |
| Confidence | High |
| Component | UpdateServer (SHTTPD 1.42) |
| Affected version | app OTA v126 / 20250630126 |
| First seen | 2026-11-28 |
| CWE | Primary: CWE-306 (Missing Authentication for Critical Functionality); Secondary: CWE-352 (Cross-Site Request Forgery), CWE-942 (Permissive Cross-domain Security Policy with Untrusted Domains) |
| EMB3D TIDs | `TID-310, TID-322` |
| EMB3D PIDs | `PID-331, PID-311, PID-33` |
| EMB3D MIDs | `MID-018, MID-038, MID-073, MID-074, MID-083` |
| ISTG tests | `ISTG-DES-AUTHZ-001, ISTG-DES-INFO-001, ISTG-DES-INFO-002, ISTG-UI-AUTHZ-001, ISTG-DES-INPV-001` |
| LINDDUN | Detecting, Data Disclosure |
| Legacy references | `F1, F4, F39` (evidence: `E1`, `E4`, `E31`) |
| Public report | `findings/SBX-2026-03-unauthenticated-api.md` |

The framework definitions and the metric rationale are in [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md), [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md), [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md), [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md), and [`../mappings/linddun.md`](../mappings/linddun.md).

## 2. Plain-English summary

The adapter exposes a small local management API on its own Wi-Fi network. The API has ten handlers: they read device information and settings, read update status, create a log archive, change settings, stage and apply firmware updates, reset the device, and switch the adapter into Wi-Fi Direct mode.

None of the handlers asks for a password, token, or session. The server also replies with `Access-Control-Allow-Origin: *`, which tells a browser that any web page may read the response. It has no CSRF token and does not check the `Origin` or `Referer` header.

In testing, the read handlers returned data without credentials, and the log archive could be downloaded. The state-changing handlers were not called with valid parameters, so their effects are inferred from the code, not observed. The CORS and CSRF components are confirmed; a full browser-based CSRF exploit was not run.

In plain terms: anyone who can reach the API over the adapter's Wi-Fi network has the same access as the legitimate UI. A web page loaded on a device that is connected to the adapter could also send requests to the API, and the permissive CORS policy would let that page read the responses. This is a local/adjacent issue, not an Internet-facing service.

## 3. Why this matters

This API is the front door for the other findings. The unauthenticated command injection in [SBX-2026-01](SBX-2026-01-getlogs-command-injection.md) and the unauthenticated firmware replacement in [SBX-2026-02](SBX-2026-02-unsigned-firmware-update.md) are reachable because the API does not establish who is calling. Even without those bugs, the read handlers expose device settings, firmware versions, update state, CarLife state, and a log archive; the state-changing handlers can rewrite settings, reset the device, or move it into a different network mode.

The CORS and CSRF issues matter because they change who can use the API. An attacker on the AP can call it directly. A malicious web page can also use a browser that is already on the AP as a relay: the browser sends the request, the server accepts it because there is no authentication or Origin check, and `Access-Control-Allow-Origin: *` lets the page read the result. The victim does not have to type a password into the malicious page; the network position is the only thing the server checks.

The demonstrated part is the read surface and the log archive. The state-changing effects, the browser CSRF path, and any phone or vehicle impact were not demonstrated.

## 4. Technical root cause

### No authentication or session layer

`UpdateServer` is an SHTTPD 1.42 server started by `CPAAProxyEx` with:

```text
/tmp/UpdateServer -root /tmp/boxupdate/ -index_files index_cptowlcp.html
```

The launch line has no `-protect` option and no `-ssl` option. SHTTPD's htpasswd/protect support is compiled in, but it is not enabled, and no `.htpasswd` file exists in either web copy. The binary has no login or auth URI. No captured response contains `Set-Cookie` or a session token. The API is stateless: every caller has the same access as every other caller.

### The ten handlers

The binary registers ten URI handlers. The table separates what was observed from what is inferred from the code.

| # | Handler | Method | Function | Authentication | Observation |
|---|---|---|---|---|---|
| 1 | `/uploadappdatas` | POST, JSON body | Decodes base64 update chunks and appends them to `/tmp/appupdate/appupdate.tar` | None | Static; not invoked |
| 2 | `/getboxsettings` | GET | Reads `/mnt/UDISK/boxsettings.ini`; the response includes settings and the last Android Auto device address field | None | Live: HTTP 200, `text/plain` |
| 3 | `/getboxinfos` | GET | Reads `/tmp/boxinfos.json`: hardware type, app/system versions, Bluetooth version, device name, LED flag | None | Live: HTTP 200, JSON |
| 4 | `/getcarlifeinfos` | GET | Reads `/tmp/carlifeinfos.json` | None | Live: HTTP 200, empty object when idle |
| 5 | `/updateboxsettings` | POST, form-urlencoded | Writes `/mnt/UDISK/boxsettings.ini` | None | Static; not invoked with valid parameters |
| 6 | `/getupdatestatus` | POST | Reads in-flight update state | None | Live: HTTP 200, empty object when idle |
| 7 | `/requestupdate` | POST | Extracts the staged tar, checks the self-supplied MD5, unmounts `/mnt/app`, writes `/dev/by-name/app` | None | Static; not invoked |
| 8 | `/getlogs` | POST, JSON body | Copies logs, builds a tar in the web root, returns `logsurl` | None | Live: HTTP 200; archive retrievable |
| 9 | `/factoryreset` | POST | `rm -rf /mnt/UDISK/*` | None | Static; not invoked |
| 10 | `/setupp2p` | POST | Stops hostapd/wpa_supplicant, starts Wi-Fi Direct and udhcpd, sets `wlan0` to a link-local address | None | Static; not invoked |

The handler table and the URI dispatch table are in the binary. The read handlers were exercised in the live probe. The state-changing handlers were not called with valid parameters because that would have changed the device state; their effects are from the code path.

### Permissive CORS

API responses include:

```text
Access-Control-Allow-Origin: *
```

The header is emitted by the API handlers and was also observed in live responses. The web UI contains a non-functional `<meta http-equiv="Access-Control-Allow-Origin">` tag; the effective policy is the HTTP header from the server.

CORS is a browser policy. It controls whether a page from one origin may read a response from another origin. `Access-Control-Allow-Origin: *` means any origin may read the response. It does not, by itself, make the server perform an action. It matters here because it lets a cross-origin page read the API's responses, including device information, settings, and the log archive URL.

### No CSRF defense

The server has no CSRF token, no double-submit cookie, and no `Origin` or `Referer` validation. The UI uses jQuery `$.post` with the default `application/x-www-form-urlencoded` content type. That is a CORS "simple request": the browser sends it without a preflight `OPTIONS` request.

Classic CSRF relies on a browser automatically attaching an ambient credential such as a session cookie. This API has no session cookie, so the mechanism is slightly different: the server treats network reachability from the AP as sufficient authority. A page loaded on a device that is on the AP can send a request to the API, and the server will process it because it accepts unauthenticated requests. The missing `Origin` check is what lets the cross-origin request through; the missing token is what makes the request indistinguishable from a legitimate UI call.

The end-to-end browser proof was not run. The components are confirmed from the server behavior and code; the exact browser path depends on the browser's mixed-content and CORS handling, which was not tested.

## 5. Preconditions and attack path

### Direct API use

1. The attacker joins the adapter's AP. The AP uses a shared default WPA2 passphrase (see [SBX-2026-04](SBX-2026-04-default-wifi-psk.md)).
2. The attacker sends requests to the API handlers. No password, token, session, or custom header is required.
3. Read handlers return device information, settings, and update state; `/getlogs` builds and exposes a log archive.
4. State-changing handlers would act on the device, but they were not invoked with valid parameters in this assessment.

### Browser-based cross-origin path

1. A victim device (phone or laptop) is connected to the adapter's AP.
2. The victim visits a page controlled by the attacker, or a page that contains an injected request.
3. The page sends a simple cross-origin request to the API. Because the request is form-encoded or `text/plain`, the browser does not require a preflight.
4. The server has no `Origin` check and no CSRF token, so it processes the request.
5. `Access-Control-Allow-Origin: *` lets the page read the response.

The victim does not need to authenticate to the API; the network position is the authority. The browser path was not executed end to end, so this is a confirmed set of components rather than a demonstrated exploit.

No Internet-facing path to the API was found. The service is on the local AP.

## 6. Practical consequences

| Consequence | Status |
|---|---|
| Read handlers return data without credentials | **Demonstrated** |
| Log archive is created and retrievable | **Demonstrated** (the live probe recorded the response and download; the archive itself is not reproduced here) |
| `Access-Control-Allow-Origin: *` on API responses | **Demonstrated** |
| No session cookie, token, or login handler | **Confirmed** from the server behavior and binary |
| No CSRF token or `Origin`/`Referer` check | **Confirmed** from the server behavior and code |
| Settings change, factory reset, P2P switch, firmware staging | Inferred from the code path; not observed |
| Cross-origin browser request and response read | Components confirmed; end-to-end proof not run |
| Compromise of a paired phone or the vehicle | Not demonstrated |
| Internet-wide exploitation | Not demonstrated; the service is on the local AP |

The read surface is the demonstrated part. The state-changing handlers are present and unauthenticated, but their effects were deliberately not exercised with valid parameters. The CORS and CSRF findings describe the access path, not an observed state change.

## 7. Validation method and status

Live probes were run on 2026-11-28 against the tested unit. The read handlers returned HTTP 200 without credentials, and the log archive was retrievable. API responses carried `Access-Control-Allow-Origin: *`. Only the local AP interface was reachable; no Internet exposure was found.

Static review covered the handler registration table, the launch arguments, the absence of an auth handler and `.htpasswd`, the CORS header strings, and the absence of CSRF/Origin checks. The state-changing handlers were reviewed but not invoked with valid parameters.

**2026-12-06 validation update:** the read handlers again returned HTTP 200 with `Access-Control-Allow-Origin: *`. `OPTIONS` on the read handlers and on `updateboxsettings`, `requestupdate`, `uploadappdatas`, and `setupp2p` returned HTTP 501 Method Not Implemented. A preflight `OPTIONS` with `Origin` and `Access-Control-Request-Method` did not return an ACAO header. No state-changing handler was called; `factoryreset` was not called. `CPAAProxyEx` listened on TCP 34509 in this run, versus 39801 in the earlier audit; the port is treated as dynamic. Public evidence: E-023, E-024.

The browser-driven CSRF path was not executed end to end. Status: **dynamically confirmed for the read surface; static for CSRF**. Confidence: **High** for the missing controls and the read surface; the state-changing effects and the browser exploit remain inferred.

## 8. Sanitized evidence

The private capture packages are not redistributed. Sanitized public excerpts, where included in this repository, belong under [`../evidence/sanitized/excerpts/`](../evidence/sanitized/excerpts/); hashes belong under [`../evidence/sanitized/hashes/`](../evidence/sanitized/hashes/).

| Evidence | What it shows | Legacy reference |
|---|---|---|
| `getlogs-test-20261128-191526/run.txt` | Unauthenticated `POST /getlogs` returned HTTP 200; the response carried `Access-Control-Allow-Origin: *`; the log archive URL was returned | `E1`, `E4`, `F1`, `F4` |
| Live probe records `info-20261128-115814/probe.txt`, `live-20261128-115730/probe.txt` | Read handlers returned HTTP 200 without credentials; `getboxinfos`, `getboxsettings`, `getupdatestatus`, and `getlogs` were exercised | `E1`, `F1` |
| `wifi-recon-20261128-202238/netstat.txt` | Listening services: port 80 (`UpdateServer`), 39801 (`CPAAProxyEx`), 5354 (`mdnsd`); no 5037 listener. The 2026-12-06 run saw `CPAAProxyEx` on 34509, so the port is dynamic. | `E31`, `F39`, `E-023` |
| 2026-12-06 API checks | Read handlers 200 with ACAO `*`; `OPTIONS` 501 on read and state-changing handlers; preflight had no ACAO header | `E-024` |
| `UpdateServer` handler table | Ten registered URI handlers and their dispatch | `E3` static evidence |
| `UpdateServer` CORS strings | `Access-Control-Allow-Origin: *` returned by API handlers | `E1`, `F1` |
| `CPAAProxyEx` launch arguments | No `-protect`, no `-ssl`, no access-control options | `F1` |

Some of the earlier live probe files are cited by the assessment notes but are not present in the retained public package; the table identifies them as records, not as redistributed files. The retained `run.txt` supports the unauthenticated `/getlogs` call and the CORS header. The log archive's contents and the privacy consequences of publishing them are covered separately in [SBX-2026-09](SBX-2026-09-log-bundle-exposure.md); this finding covers the unauthenticated API surface that creates and serves the archive. No secret, key, or personal identifier is reproduced here; the response containing the last Android Auto device address field is described by field name only.

## 9. Remediation

### Immediate

- Require authentication for every handler, including the read handlers. Use a session or a per-device token, and authorize each action separately.
- Add CSRF protection to state-changing requests: a per-session token, a double-submit cookie, or a strict `Origin`/`Referer` check. Do not rely on one mechanism alone.
- Remove `Access-Control-Allow-Origin: *`. If the UI needs cross-origin access, allow only the specific device UI origin. If it does not, send no CORS header.
- Restrict the API to the AP interface with a firewall, and consider binding it to localhost behind a local proxy. Do not expose it on every interface.
- Gate destructive actions (`factoryreset`, `setupp2p`) behind authentication and an explicit confirmation step.

### Short-term

- Enforce the expected HTTP method and content type for each handler. Reject unexpected methods and bodies.
- Validate and bound every parameter, including settings keys and values. The current settings handler writes an INI file; newline or section injection was not verified.
- Add rate limiting and audit logging for management actions.
- Use HTTPS with a device certificate, or a pairing-based access mechanism, so the AP passphrase is not the only boundary.

### Long-term

- Redesign the management API with authentication, authorization, sessions, CSRF protection, and a defined origin policy.
- Give each unit unique credentials and a unique management identity; do not rely on a product-wide network secret.
- Add browser-based CSRF and CORS tests to the release process, and include the API in an independent penetration test.

## 10. Disclosure status

No CVE identifier is assigned or claimed in this report. The material available for this publication contains no record of vendor notification, coordination, or a disclosure timeline, so none is asserted here. The finding is published from the owner's own device testing and static analysis. Full exploit payloads are withheld from this repository and are held in the private disclosure package. If a CVE is assigned or the vendor responds, this section should be updated with the identifier and dates; nothing in this report should be read as a CVE assignment.

No state-changing request was sent with valid parameters during the assessment. The read-handler probes and the log archive creation/retrieval were the only live actions described here.

## 11. References

- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md) — CWE mapping and rationale.
- [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md) — CVSS v4.0 vector and score rationale.
- [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md) — EMB3D TIDs, PIDs, and MIDs.
- [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md) — ISTG coverage and test status.
- [`../mappings/linddun.md`](../mappings/linddun.md) — LINDDUN privacy categories.
- [`../data/findings.csv`](../data/findings.csv) — machine-readable header fields.
- [`../data/references.csv`](../data/references.csv) — pinned framework versions and access dates.
- MITRE CWE 5.0 — <https://cwe.mitre.org/> (`REF-CWE`).
- FIRST CVSS v4.0 — <https://www.first.org/cvss/v4.0/> (`REF-CVSS4`).
- MITRE EMB3D 2.0.2 — <https://emb3d.mitre.org/> (`REF-EMB3D`).
- OWASP IoT Security Testing Guide — <https://owasp.org/www-project-iot-security-testing-guide/> (`REF-ISTG`).
- LINDDUN — <https://linddun.org/> (`REF-LINDDUN`).

No vendor advisory or CVE record is cited because none is recorded in the source material for this finding.

## 12. Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version. Header fields aligned with `data/findings.csv`; legacy IDs preserved. |
