# Windows Authentication Fundamentals

## Fundamentals

Authentication validates identity, whereas authorization determines the access rights granted to that identity. In Windows environments, authentication is managed by a subsystem consisting of several core components:

- **LSASS (Local Security Authority Subsystem Service)**: The primary process (`lsass.exe`) responsible for enforcing security policies, handling user logins, password changes, and generating access tokens.
- **LSA (Local Security Authority)**: The core component within LSASS managing the local security policy and authentication.
- **SAM (Security Account Manager)**: A database storing local user accounts and passwords (stored as LM/NTLM hashes). SAM authenticates local logon requests. Domain logons are authenticated against Active Directory domain controllers.

### NTLM Challenge-Response Flow
NTLM is a challenge-response authentication protocol.
1. The client requests authentication.
2. The server sends a 16-byte random challenge.
3. The client encrypts the challenge using the user's NTLM password hash and returns the response.
4. The server validates the response by comparing it to its own calculation or by forwarding the challenge and response to a domain controller (via Netlogon).

### Kerberos Ticket Flow
Kerberos is the default authentication protocol in Active Directory environments, relying on a Key Distribution Center (KDC) installed on domain controllers.

1. **AS-REQ / AS-REP**: The client sends an Authentication Service Request (AS-REQ) to the KDC, encrypted with a timestamp derived from the user's password hash. The KDC validates the request and replies (AS-REP) with a Ticket-Granting Ticket (TGT).
2. **TGS-REQ / TGS-REP**: To access a specific service, the client presents the TGT to the KDC in a Ticket-Granting Service Request (TGS-REQ). The KDC verifies the TGT and replies (TGS-REP) with a service ticket.
3. **Service Ticket Presentation**: The client presents the service ticket directly to the target service to gain access.

### Logon Types
Windows records authentication activity via Event ID 4624, classifying logons by type. Common logon types include:
- **Type 2 (Interactive)**: A user logged on locally via the physical console.
- **Type 3 (Network)**: A user or computer logged on from the network (e.g., accessing a shared folder).
- **Type 4 (Batch)**: A batch logon, typically used by scheduled tasks.
- **Type 5 (Service)**: A service logon, used by services configured to run under a specific account.
- **Type 10 (RemoteInteractive)**: A remote logon via Remote Desktop Protocol (RDP).

For event correlation regarding Kerberos and NTLM activity, refer to [07-windows-event-ids.md](file:///d:/Basework/docs/07-windows-event-ids.md).

## Further Reading

- [Windows Authentication Architecture (Microsoft Learn)](https://learn.microsoft.com/en-us/windows-server/security/windows-authentication/windows-authentication-architecture)
- [The Kerberos Network Authentication Service (V5) (RFC 4120)](https://datatracker.ietf.org/doc/html/rfc4120)
- [Event 4624: An account was successfully logged on (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
