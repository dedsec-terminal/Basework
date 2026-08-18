# Email Headers and Phishing Indicators

## Fundamentals
Email protocols inherently lack built-in sender verification mechanisms. To mitigate spoofing and phishing, additional authentication layers and manual header analysis are employed to establish sender identity and message integrity.

## Sender Authentication Frameworks
Three primary DNS-based mechanisms validate email origins.

### Sender Policy Framework (SPF)
SPF allows domain owners to specify authorized mail servers.
* **Mechanism**: A DNS TXT record lists IP addresses or hostnames permitted to send email on behalf of the domain.
* **Results**:
  * `pass`: The sending IP matches the SPF record.
  * `fail` (hard fail): The IP does not match, and the record specifies rejection.
  * `softfail`: The IP does not match, but the record suggests accepting and marking as suspicious.
  * `none`: No SPF record is published.

### DomainKeys Identified Mail (DKIM)
DKIM ensures message integrity and non-repudiation.
* **Mechanism**: The sending server cryptographically signs the email (headers and body). The receiving server retrieves the public key from the sender's DNS TXT record to verify the signature.
* **Results**:
  * `pass`: The signature is valid, confirming the message was not altered in transit.
  * `fail`: The signature is invalid or missing when required.
  * `none`: No DKIM signature is present.

### Domain-based Message Authentication, Reporting, and Conformance (DMARC)
DMARC enforces policies based on SPF and DKIM results.
* **Mechanism**: Requires domain alignment (the "From" header domain must match the SPF/DKIM domains). It instructs the receiver on handling messages that fail authentication.
* **Policies**: `p=none` (monitor), `p=quarantine` (send to spam), `p=reject` (block).

## Email Header Analysis
Headers provide the routing history and origination details of an email.

* **Received Chain**: Read from bottom to top. Each server that processes the email prepends a "Received" header. Anomalies in timestamps or IP addresses in this chain indicate spoofing.
* **Return-Path vs. From Mismatch**: The "Return-Path" (Envelope Sender) specifies where bounces are sent. Attackers often use a valid domain in the Return-Path to pass SPF, while spoofing a trusted domain in the "From" header (Header Sender).
* **Reply-To Manipulation**: The "Reply-To" header directs responses to an address different from the "From" address, frequently used in Business Email Compromise (BEC) attacks.

## Common Phishing Indicators
* **Homograph and Lookalike Domains**: The use of visually similar characters (e.g., Cyrillic 'а' instead of Latin 'a') or minor typos (e.g., `microsft.com`) to deceive recipients. Punycode representations (`xn--...`) in URLs indicate Internationalized Domain Names (IDNs) often used in homograph attacks.
* **Urgency and Coercion**: Language designed to bypass analytical thinking by establishing artificial time constraints.
* **Unexpected Attachments**: Executables, scripts, or macro-enabled documents delivered without prior context.

## Further Reading
* https://datatracker.ietf.org/doc/html/rfc7489
* https://datatracker.ietf.org/doc/html/rfc7208
* https://datatracker.ietf.org/doc/html/rfc6376
