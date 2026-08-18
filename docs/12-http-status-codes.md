# 12 — HTTP Status Codes

---

## 1xx — Informational

The server has received the request and the client should continue. 1xx responses are transient and not logged by most web servers in their final access logs. Rarely relevant to triage except in specific protocol upgrade contexts.

| Code | Name | Security Annotation |
|------|------|---------------------|
| 100 | Continue | Sent after a client issues an `Expect: 100-continue` header; generally benign. Rarely a direct triage signal. |
| 101 | Switching Protocols | Indicates a protocol upgrade (commonly HTTP to WebSocket). Unexpected 101 responses may indicate a C2 or exfiltration channel established over WebSocket on standard web ports. |

---

## 2xx — Success

The request was received, understood, and accepted. In an attack context, 2xx responses from unusual endpoints confirm that a request was processed — relevant when correlating attacker recon or exploitation attempts with server-side success.

| Code | Name | Security Annotation |
|------|------|---------------------|
| 200 | OK | Standard success; high 200 rates in response to automated tool patterns (e.g., uniform user agents, sequential parameters) may indicate successful enumeration or credential stuffing. |
| 201 | Created | Resource successfully created; unexpected 201 responses to unauthenticated or unauthorized requests may indicate a broken access control vulnerability. |
| 204 | No Content | Success with no response body; commonly used by C2 beacon check-ins and some REST APIs — a stream of 204 responses at regular intervals to an unusual endpoint warrants behavioral review. |
| 206 | Partial Content | Response to a Range header request; used in download resumption. Repeated 206 sequences for large files from a single internal host may indicate exfiltration via range-based chunking. |

---

## 3xx — Redirection

The client must take additional action to complete the request, typically following a Location header. 3xx responses where the Location header is user-controlled represent an open-redirect vulnerability: authenticated users can be redirected to attacker-controlled sites, facilitating credential harvesting or session token theft. Open redirects are particularly damaging when they appear on login or OAuth callback endpoints.

| Code | Name | Security Annotation |
|------|------|---------------------|
| 301 | Moved Permanently | Permanent redirect; browser caches the destination. If the cached destination is attacker-controlled, the redirect persists across sessions without further server interaction. |
| 302 | Found | Temporary redirect; the most commonly abused redirect type in open-redirect attacks. Location header value should never be derived from unvalidated user input. |
| 303 | See Other | Redirects to a different URI using GET after a POST; same open-redirect concerns as 302 if Location is user-influenced. |
| 307 | Temporary Redirect | Preserves the original HTTP method on redirect (unlike 302); relevant in CSRF and request-smuggling scenarios where method preservation changes the attack surface. |
| 308 | Permanent Redirect | Permanent equivalent of 307; method-preserving and cached by the browser — attacker-controlled destinations have long-lived impact. |

---

## 4xx — Client Error

The request contains bad syntax or cannot be fulfilled by the server. 4xx patterns from automated sources (consistent user agents, sequential IPs, scripted payloads) are the primary signal of reconnaissance, credential attacks, and exploitation probing.

| Code | Name | Security Annotation |
|------|------|---------------------|
| 400 | Bad Request | Malformed request syntax; a burst of 400s from one source with unusual payloads may indicate fuzzing or injection probing. |
| 401 | Unauthorized | No valid credentials presented (challenge issued). Distinct from 403: the client has not authenticated. Repeated 401s from one source indicate brute force or credential stuffing attempts. |
| 403 | Forbidden | Credentials are valid but permissions are insufficient. Distinct from 401: the identity is known but access is denied. 403s on sensitive paths may indicate an attacker probing with a compromised low-privilege account. |
| 404 | Not Found | Resource does not exist; a high volume of 404s from a single source across diverse paths is the canonical signature of directory and file enumeration (web reconnaissance). |
| 405 | Method Not Allowed | HTTP method not permitted on this endpoint; repeated 405s with non-standard methods (e.g., PUT, DELETE on read-only endpoints) may indicate API surface probing. |
| 408 | Request Timeout | Server timed out waiting for the request; may indicate slow-rate denial-of-service (Slowloris-style) or connection exhaustion attempts. |
| 410 | Gone | Resource permanently removed; semantically distinct from 404 — rarely a direct security signal but useful for confirming resource removal during incident cleanup. |
| 429 | Too Many Requests | Rate limit enforced by the server or upstream control. Presence of 429 responses indicates brute force, credential stuffing, or scraping has triggered a rate-limiting mechanism. The attack may have already succeeded against earlier requests before the limit was reached. |

> **401 vs 403 — triage distinction:** A 401 means no credential was presented or the credential was rejected at the authentication layer. A 403 means authentication succeeded but the granted permissions are insufficient for the requested resource. These have different access-control triage paths: 401 leads to authentication investigation; 403 leads to authorization and privilege review.

---

## 5xx — Server Error

The server failed to fulfill a valid request. 5xx spikes in access logs should be correlated with concurrent events (new connections, payload patterns, vulnerability scan activity). In attack contexts, server errors are frequently the first observable sign of exploitation attempts.

| Code | Name | Security Annotation |
|------|------|---------------------|
| 500 | Internal Server Error | Generic server-side failure. A 500 response correlated with a specific parameter value or input pattern is a potential injection point indicator (SQLi, command injection, deserialization). Capture and preserve the request payload. |
| 502 | Bad Gateway | The server acting as a gateway received an invalid response from an upstream server. During an attack window, 502s may indicate a backend service has been crashed or is under resource pressure. |
| 503 | Service Unavailable | Server temporarily unable to handle requests (overloaded or in maintenance). A 503 onset correlated with a high-volume connection spike from one or more sources is consistent with a DoS or resource exhaustion attack. |
| 504 | Gateway Timeout | The upstream server did not respond in time. Sustained 504s during an attack window may indicate backend infrastructure under load from exploitation attempts or a volumetric attack against internal services. |

> **5xx and exploitation:** A cluster of 500 responses to requests containing the same unusual parameter or payload pattern is a reliable indicator of an active exploitation probe. Correlate with WAF or IDS alerts and preserve the relevant log entries for forensic review. A transition from 500 to 200 on the same payload pattern may indicate a successful exploitation.
