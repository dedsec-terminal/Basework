# 11 — Ports and Protocols

---

## Port Reference

| Port | Protocol | Service | Why unexpected internal traffic matters |
|------|----------|---------|----------------------------------------|
| 20 | TCP | FTP Data | Active FTP data channel; FTP in transit exposes credentials in cleartext — unexpected internal FTP data transfers may indicate exfiltration or lateral tool staging |
| 21 | TCP | FTP Control | FTP command channel; cleartext authentication — internal hosts initiating FTP sessions to non-approved servers suggest credential exposure or data staging |
| 22 | TCP | SSH | Encrypted remote shell; unexpected SSH from workstations (not servers) or to unusual internal destinations indicates lateral movement or tunneling |
| 23 | TCP | Telnet | Cleartext remote terminal — Telnet should be absent from modern environments; any internal Telnet traffic is anomalous and warrants immediate review |
| 25 | TCP | SMTP | Mail transfer; workstations initiating outbound SMTP (not through the designated mail relay) is a strong indicator of spam botnet activity or phishing infrastructure |
| 53 | TCP/UDP | DNS | Name resolution; high-volume DNS queries, unusually long labels, or DNS to non-authorized resolvers suggests DNS tunneling or C2 beaconing |
| 67 | UDP | DHCP (Server) | DHCP offer/ack from servers; rogue DHCP responses on this port indicate a rogue DHCP server attack (network configuration hijacking) |
| 68 | UDP | DHCP (Client) | DHCP discovery/request from clients; unexpected traffic from server-class hosts suggests misconfiguration or an attacker-controlled rogue server probing |
| 80 | TCP | HTTP | Cleartext web; internal host-to-host HTTP traffic (non-proxy) may indicate C2 communication, lateral movement over HTTP, or unencrypted tool download |
| 88 | TCP/UDP | Kerberos | Authentication ticket exchange; abnormal volumes or hosts requesting service tickets for unusual SPNs may indicate Kerberoasting |
| 110 | TCP | POP3 | Cleartext mail retrieval — POP3 should be replaced by secure variants; any internal POP3 traffic exposes mail credentials in transit |
| 123 | UDP | NTP | Time synchronization; NTP to external hosts other than the authorized time source may indicate C2 covert channel or an attempt to desync Kerberos authentication |
| 135 | TCP | RPC Endpoint Mapper | Windows RPC; widely used in lateral movement (WMI, DCOM, remote service control) — unexpected host-to-host 135 traffic is a lateral movement indicator |
| 137 | UDP | NetBIOS Name Service | NetBIOS name resolution; NBNS queries outside a subnet or to unfamiliar hosts may indicate reconnaissance or an LLMNR/NBT-NS poisoning attack in progress |
| 138 | UDP | NetBIOS Datagram | NetBIOS datagram distribution; unexpected use between non-legacy hosts suggests misconfiguration or adversary exploitation of legacy protocols |
| 139 | TCP | NetBIOS Session | SMB over NetBIOS (legacy); modern environments should use port 445 only — traffic on 139 from modern hosts may indicate deliberate protocol downgrade |
| 143 | TCP | IMAP | Cleartext mail retrieval; exposes credentials and message content — internal IMAP traffic should be replaced by IMAPS (993) |
| 389 | TCP/UDP | LDAP | Directory queries; unexpected LDAP enumeration (high query volume, queries for all users/groups) from non-admin hosts indicates Active Directory reconnaissance |
| 443 | TCP | HTTPS | Encrypted web; high-confidence C2 channel — behavioral detection (beacon intervals, JA3/JA3S fingerprints, unusual destination ASNs) required since port alone is insufficient |
| 445 | TCP | SMB | File sharing and RPC over TCP; the primary lateral movement protocol — unexpected SMB between workstations, or access to ADMIN$ or C$ shares, is a high-priority finding |
| 465 | TCP | SMTPS | SMTP over TLS (legacy implicit TLS); workstations connecting to external SMTPS servers may indicate botnet mail exfiltration |
| 514 | UDP | Syslog | Log forwarding; unexpected Syslog traffic to unfamiliar destinations may indicate an attacker diverting or exfiltrating log data |
| 587 | TCP | SMTP Submission | Authenticated mail submission (STARTTLS); workstations connecting to unauthorized SMTP submission endpoints may indicate credential abuse or botnet activity |
| 636 | TCP | LDAPS | LDAP over TLS; encrypted directory queries — same enumeration concern as 389 but harder to inspect without TLS interception |
| 993 | TCP | IMAPS | IMAP over TLS; preferred over 143 — unexpected connections from non-mail client hosts or to external mail servers may indicate credential harvesting |
| 995 | TCP | POP3S | POP3 over TLS; preferred over 110 — unexpected external connections from non-mail hosts suggest credential harvesting or exfiltration |
| 1433 | TCP | MSSQL | Microsoft SQL Server; workstations directly querying database servers (not through application tier) or lateral SQL traffic between servers indicates possible SQL-based lateral movement or data exfiltration |
| 1521 | TCP | Oracle DB | Oracle database listener; direct client-to-database connections from non-application hosts may indicate unauthorized data access or lateral movement |
| 3306 | TCP | MySQL/MariaDB | MySQL/MariaDB; unexpected access from hosts outside the application tier warrants review for unauthorized data access or lateral movement |
| 3389 | TCP | RDP | Remote Desktop; a primary lateral movement vector — workstation-to-workstation RDP or RDP from unusual source hosts is a high-priority finding; also used for interactive attacker sessions |
| 5432 | TCP | PostgreSQL | PostgreSQL; direct connections from non-application hosts may indicate unauthorized database access or lateral data movement |
| 5985 | TCP | WinRM (HTTP) | Windows Remote Management over HTTP; used by PowerShell remoting and Ansible — unexpected WinRM between workstations or from unusual admin hosts indicates lateral movement or remote execution |
| 5986 | TCP | WinRM (HTTPS) | Windows Remote Management over HTTPS; same concern as 5985 — HTTPS variant is preferred but unexpected use from non-admin hosts is still anomalous |
| 8080 | TCP | HTTP Alternate | Alternate HTTP; commonly used by C2 frameworks and web proxies — unexpected internal connections on 8080, particularly to non-proxy hosts, may indicate C2 or tool staging |
| 8443 | TCP | HTTPS Alternate | Alternate HTTPS; commonly used by C2 frameworks — behavioral analysis required; same detection approach as 443 |

---

## C2 Blending on Common Web Ports

C2 frameworks (Cobalt Strike, Metasploit, Sliver, Havoc, and others) routinely use ports 80, 443, 8080, and 8443 to blend with legitimate web traffic. Detection cannot rely on port number alone. Effective identification depends on:

- **Beacon interval analysis** — periodic connections at regular intervals, often with minor jitter, not consistent with organic user browsing patterns
- **Destination ASN anomalies** — connections to hosting providers, VPS ranges, or ASNs inconsistent with the organization's known SaaS or CDN profile
- **JA3/JA3S TLS fingerprints** — TLS client hello and server hello fingerprints may identify known C2 tooling even when the payload is encrypted
- **Payload volume and direction asymmetry** — C2 beacons typically show small, regular outbound requests with variable inbound response sizes
- **Domain age and registration data** — newly registered or recently expired domains used as C2 frontends often appear in threat intel feeds
