# 12 - HTTP Status Codes

---

## Fundamentals
HTTP status codes are standard responses given by web servers to indicate the result of a client's request. They are divided into five classes (1xx to 5xx) representing informational, success, redirection, client error, and server error states. Analyzing these codes is essential for diagnosing web application behavior and identifying anomalous traffic patterns.

---

## 1xx — Informational

The server has received the request and the client should continue. 1xx responses are transient and not logged by most web servers in their final access logs. Rarely analyzed except in specific protocol upgrade contexts.

| Code | Name | Annotation |
|------|------|---------------------|
| 100 | Continue | Sent after a client issues an `Expect: 100-continue` header; generally benign. |
| 101 | Switching Protocols | Indicates a protocol upgrade (commonly HTTP to WebSocket). |

---

## 2xx — Success

The request was received, understood, and accepted. 2xx responses from unusual endpoints confirm that a request was processed.

| Code | Name | Annotation |
|------|------|---------------------|
| 200 | OK | Standard success; high 200 rates in response to automated tool patterns may indicate successful enumeration. |
| 201 | Created | Resource successfully created; unexpected 201 responses to unauthenticated requests may indicate a broken access control vulnerability. |
| 204 | No Content | Success with no response body; commonly used by C2 beacon check-ins and some REST APIs. |
| 206 | Partial Content | Response to a Range header request; used in download resumption. |

---

## 3xx — Redirection

The client must take additional action to complete the request, typically following a Location header. 

| Code | Name | Annotation |
|------|------|---------------------|
| 301 | Moved Permanently | Permanent redirect; browser caches the destination. |
| 302 | Found | Temporary redirect. Location header value should not be derived from unvalidated user input. |
| 303 | See Other | Redirects to a different URI using GET after a POST. |
| 307 | Temporary Redirect | Preserves the original HTTP method on redirect (unlike 302). |
| 308 | Permanent Redirect | Permanent equivalent of 307; method-preserving and cached by the browser. |

---

## 4xx — Client Error

The request contains bad syntax or cannot be fulfilled by the server. 4xx patterns from automated sources are a primary indicator of reconnaissance and exploitation probing.

| Code | Name | Annotation |
|------|------|---------------------|
| 400 | Bad Request | Malformed request syntax; a burst of 400s with unusual payloads may indicate fuzzing. |
| 401 | Unauthorized | No valid credentials presented (challenge issued). Distinct from 403: the client has not authenticated. |
| 403 | Forbidden | Credentials are valid but permissions are insufficient. Distinct from 401: the identity is known but access is denied. |
| 404 | Not Found | Resource does not exist; a high volume of 404s across diverse paths indicates directory and file enumeration. |
| 405 | Method Not Allowed | HTTP method not permitted on this endpoint. |
| 408 | Request Timeout | Server timed out waiting for the request. |
| 410 | Gone | Resource permanently removed; semantically distinct from 404. |
| 429 | Too Many Requests | Rate limit enforced by the server or upstream control. |

> **401 vs 403 distinction:** A 401 means no credential was presented or the credential was rejected at the authentication layer. A 403 means authentication succeeded but the granted permissions are insufficient for the requested resource. 401 involves authentication mechanisms; 403 involves authorization and privilege mechanisms.

---

## 5xx — Server Error

The server failed to fulfill a valid request. 5xx spikes in access logs indicate server-side failure.

| Code | Name | Annotation |
|------|------|---------------------|
| 500 | Internal Server Error | Generic server-side failure. A 500 response correlated with a specific parameter value or input pattern is a potential injection point indicator. |
| 502 | Bad Gateway | The server acting as a gateway received an invalid response from an upstream server. |
| 503 | Service Unavailable | Server temporarily unable to handle requests (overloaded or in maintenance). |
| 504 | Gateway Timeout | The upstream server did not respond in time. |

> **5xx events:** A cluster of 500 responses to requests containing the same unusual parameter or payload pattern is a reliable indicator of an active probe.

---

## Further Reading
- [HTTP Status Codes (MDN Web Docs)](https://developer.mozilla.org/en-US/docs/Web/HTTP/Status)
- [RFC 9110: HTTP Semantics - Status Codes (RFC Editor)](https://www.rfc-editor.org/rfc/rfc9110.html#name-status-codes)
