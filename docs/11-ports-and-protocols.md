# 11 - Ports and Protocols

---

## Fundamentals
Network ports and protocols establish the foundation of data communication across computer networks. A protocol defines the rules and formats for data exchange, while a port is a logical construct that identifies a specific process or service on a system. Understanding standard port assignments is essential for analyzing network traffic and identifying deviations.

---

## Port Reference

| Port | Protocol | Service | Implications of unexpected internal traffic |
|------|----------|---------|----------------------------------------|
| 20 | TCP | FTP Data | Active FTP data channel; FTP in transit exposes credentials in cleartext. |
| 21 | TCP | FTP Control | FTP command channel; cleartext authentication. |
| 22 | TCP | SSH | Encrypted remote shell; unexpected SSH from workstations to unusual internal destinations indicates potential lateral movement or tunneling. |
| 23 | TCP | Telnet | Cleartext remote terminal; legacy protocol. |
| 25 | TCP | SMTP | Mail transfer. |
| 53 | TCP/UDP | DNS | Name resolution; high-volume DNS queries or unusually long labels suggests DNS tunneling or beaconing. |
| 67 | UDP | DHCP (Server) | DHCP offer/ack from servers. |
| 68 | UDP | DHCP (Client) | DHCP discovery/request from clients. |
| 80 | TCP | HTTP | Cleartext web; internal host-to-host HTTP traffic may indicate C2 communication or lateral movement over HTTP. |
| 88 | TCP/UDP | Kerberos | Authentication ticket exchange; abnormal volumes may indicate Kerberoasting. |
| 110 | TCP | POP3 | Cleartext mail retrieval. |
| 123 | UDP | NTP | Time synchronization; NTP to external hosts other than the authorized time source may indicate a covert channel. |
| 135 | TCP | RPC Endpoint Mapper | Windows RPC; unexpected host-to-host 135 traffic is an indicator of lateral movement. |
| 137 | UDP | NetBIOS Name Service | NetBIOS name resolution; NBNS queries outside a subnet may indicate reconnaissance or poisoning. |
| 138 | UDP | NetBIOS Datagram | NetBIOS datagram distribution. |
| 139 | TCP | NetBIOS Session | SMB over NetBIOS (legacy); traffic on 139 from modern hosts may indicate deliberate protocol downgrade. |
| 143 | TCP | IMAP | Cleartext mail retrieval. |
| 389 | TCP/UDP | LDAP | Directory queries; unexpected LDAP enumeration from non-admin hosts indicates Active Directory reconnaissance. |
| 443 | TCP | HTTPS | Encrypted web. |
| 445 | TCP | SMB | File sharing and RPC over TCP; unexpected SMB between workstations is an anomaly. |
| 465 | TCP | SMTPS | SMTP over TLS (legacy implicit TLS). |
| 514 | UDP | Syslog | Log forwarding; unexpected Syslog traffic to unfamiliar destinations may indicate diverted log data. |
| 587 | TCP | SMTP Submission | Authenticated mail submission (STARTTLS). |
| 636 | TCP | LDAPS | LDAP over TLS; encrypted directory queries. |
| 993 | TCP | IMAPS | IMAP over TLS. |
| 995 | TCP | POP3S | POP3 over TLS. |
| 1433 | TCP | MSSQL | Microsoft SQL Server; lateral SQL traffic between servers indicates possible SQL-based lateral movement. |
| 1521 | TCP | Oracle DB | Oracle database listener. |
| 3306 | TCP | MySQL/MariaDB | MySQL/MariaDB. |
| 3389 | TCP | RDP | Remote Desktop; workstation-to-workstation RDP or RDP from unusual source hosts is an anomaly. |
| 5432 | TCP | PostgreSQL | PostgreSQL. |
| 5985 | TCP | WinRM (HTTP) | Windows Remote Management over HTTP; unexpected WinRM between workstations indicates lateral movement or remote execution. |
| 5986 | TCP | WinRM (HTTPS) | Windows Remote Management over HTTPS. |
| 8080 | TCP | HTTP Alternate | Alternate HTTP; unexpected internal connections on 8080 may indicate C2 or tool staging. |
| 8443 | TCP | HTTPS Alternate | Alternate HTTPS. |

---

## C2 Blending on Common Web Ports

C2 frameworks routinely use ports 80, 443, 8080, and 8443 to blend with legitimate web traffic. Identification depends on:

- **Beacon interval analysis** — periodic connections at regular intervals, often with minor jitter, not consistent with organic user browsing patterns
- **Destination ASN anomalies** — connections to hosting providers, VPS ranges, or ASNs inconsistent with the organization's known SaaS or CDN profile
- **JA3/JA3S TLS fingerprints** — TLS client hello and server hello fingerprints may identify known tooling even when the payload is encrypted
- **Payload volume and direction asymmetry** — beacons typically show small, regular outbound requests with variable inbound response sizes
- **Domain age and registration data** — newly registered or recently expired domains often appear in intelligence feeds

---

## Further Reading
- [Service Name and Transport Protocol Port Number Registry (IANA)](https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml)
- [Service overview and network port requirements for Windows (Microsoft Learn)](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/service-overview-and-network-port-requirements)
