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

**SPF Syntax Example**:
```text
v=spf1 ip4:192.0.2.0/24 include:_spf.google.com -all
```
* `v=spf1`: Identifies the TXT record as an SPF record.
* `ip4`: Authorizes the specified IPv4 range.
* `include`: Authorizes servers listed in the included domain's SPF record.
* `-all`: Hard fail for any IP not matched by previous mechanisms.

### DomainKeys Identified Mail (DKIM)
DKIM ensures message integrity and non-repudiation.
* **Mechanism**: The sending server cryptographically signs the email (headers and body). The receiving server retrieves the public key from the sender's DNS TXT record to verify the signature.
* **Results**:
  * `pass`: The signature is valid, confirming the message was not altered in transit.
  * `fail`: The signature is invalid or missing when required.
  * `none`: No DKIM signature is present.

**DKIM Header Example**:
```text
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=selector1;
    h=from:to:subject:date:message-id;
    bh=Wg9...[Base64 Body Hash]...;
    b=Xx3...[Base64 Cryptographic Signature]...;
```
* `d=`: The signing domain.
* `s=`: The selector used to query the public key in DNS (`selector1._domainkey.example.com`).
* `h=`: The headers included in the signature.

### Domain-based Message Authentication, Reporting, and Conformance (DMARC)
DMARC enforces policies based on SPF and DKIM results.
* **Mechanism**: Requires domain alignment (the "From" header domain must match the SPF/DKIM domains). It instructs the receiver on handling messages that fail authentication.
* **Alignment Modes**:
  * **Strict (`adkim=s`, `aspf=s`)**: The "From" domain must exactly match the SPF/DKIM domains.
  * **Relaxed (`adkim=r`, `aspf=r`)**: The "From" domain and SPF/DKIM domains can share the same organizational domain (e.g., `mail.example.com` aligns with `example.com`).
* **Policies**: `p=none` (monitor), `p=quarantine` (send to spam), `p=reject` (block).

### Authenticated Received Chain (ARC)
ARC preserves authentication results across intermediate forwarding hops (e.g., mailing lists).
* **Mechanism**: Intermediaries cryptographically sign the original authentication results before forwarding. If SPF/DKIM break due to forwarding, the receiving server can trust the ARC chain if the intermediary is trusted.

## Email Header Analysis
Headers provide the routing history and origination details of an email.

* **Received Chain**: Read from bottom to top. Each server that processes the email prepends a "Received" header. Anomalies in timestamps or IP addresses in this chain indicate spoofing.
* **Return-Path vs. From Mismatch**: The "Return-Path" (Envelope Sender) specifies where bounces are sent. Attackers often use a valid domain in the Return-Path to pass SPF, while spoofing a trusted domain in the "From" header (Header Sender).
* **Reply-To Manipulation**: The "Reply-To" header directs responses to an address different from the "From" address, frequently used in Business Email Compromise (BEC) attacks.

### Worked Example: Header Analysis of a Spoofed Email
```text
Return-Path: <marketing@attacker-controlled.com>
Received: from mx1.attacker-controlled.com (mx1.attacker-controlled.com [198.51.100.10])
    by mx.target-org.com with ESMTP id 12345;
    Tue, 18 Aug 2026 10:00:00 -0400
Authentication-Results: mx.target-org.com;
    spf=pass (target-org.com: domain of marketing@attacker-controlled.com designates 198.51.100.10 as permitted sender);
    dkim=pass (signature was verified) header.d=attacker-controlled.com;
    dmarc=fail (p=none dis=none) header.from=ceo-trusted-org.com
From: "CEO" <ceo@ceo-trusted-org.com>
To: "Finance Team" <finance@target-org.com>
Reply-To: ceo-private-mail@gmail.com
Subject: URGENT: Wire Transfer Required
```

**Analysis**:
1. **SPF**: Passes because the `Return-Path` domain (`attacker-controlled.com`) authorizes the sending IP.
2. **DKIM**: Passes because the email is validly signed by `attacker-controlled.com`.
3. **DMARC**: Fails because the domain in the `From` header (`ceo-trusted-org.com`) does not align with the SPF or DKIM domains (`attacker-controlled.com`).
4. **Indicators**: The mismatch between `From` and `Return-Path`, combined with the external `Reply-To` address, strongly indicates spoofing/BEC.

## Common Phishing Indicators
* **Homograph and Lookalike Domains**: The use of visually similar characters (e.g., Cyrillic 'а' instead of Latin 'a') or minor typos (e.g., `microsft.com`) to deceive recipients. Punycode representations (`xn--...`) in URLs indicate Internationalized Domain Names (IDNs) often used in homograph attacks.
* **Urgency and Coercion**: Language designed to bypass analytical thinking by establishing artificial time constraints.
* **Unexpected Attachments**: Executables, scripts, or macro-enabled documents delivered without prior context.

## Further Reading
* https://datatracker.ietf.org/doc/html/rfc7489
* https://datatracker.ietf.org/doc/html/rfc7208
* https://datatracker.ietf.org/doc/html/rfc6376
* https://datatracker.ietf.org/doc/html/rfc8617
