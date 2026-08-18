# Security Fundamentals

## Fundamentals

### Core Principles

**CIA Triad**
The foundational model for information security, consisting of Confidentiality, Integrity, and Availability. Confidentiality ensures data is accessible only to authorized entities. Integrity ensures data remains accurate and unaltered. Availability ensures systems and data are accessible to authorized users when needed.

**AAA (Authentication, Authorization, Accounting)**
A framework for controlling and tracking access. Authentication verifies the identity of an entity. Authorization determines the actions the authenticated entity is permitted to perform. Accounting logs the actions taken by the entity for audit and billing purposes.

**Defense in Depth**
The practice of layering multiple security controls to protect assets. If one control fails, subsequent controls remain in place to prevent or mitigate compromise.

**Least Privilege**
The principle that users, processes, and systems must be granted only the minimum level of access required to perform their intended functions.

**Separation of Duties**
The division of a process or transaction into separate steps performed by different individuals. This prevents unilateral control and reduces the likelihood of fraud or error.

**Attack Surface**
The aggregate of all points (vectors) where an unauthorized user can try to enter data to or extract data from an environment.

**Trust Boundaries**
Logical or physical demarcations where the level of trust changes. Data or execution requests crossing a trust boundary must be validated and authorized.

### Terminology Distinction

The following terms describe the lifecycle of a security incident and its mitigation:

* **Vulnerability**: A weakness in an information system, system security procedures, internal controls, or implementation.
* **Threat**: Any circumstance or event with the potential to adversely impact operations, assets, or individuals.
* **Exploit**: A specific technique or code used to take advantage of a vulnerability.
* **Risk**: A measure of the extent to which an entity is threatened by a potential circumstance or event, typically a function of likelihood and impact.
* **Control**: A safeguard or countermeasure prescribed for an information system to protect the confidentiality, integrity, and availability of the system and its information.
* **Residual Risk**: The risk that remains after controls have been implemented and validated.

**Sequence Example:**
A system possesses a misconfigured database (**vulnerability**). Malicious actors scanning for open databases pose a clear danger (**threat**). An actor uses a SQL injection payload (**exploit**) against the database. The likelihood of this happening multiplied by the data loss impact yields the initial **risk**. A web application firewall is deployed as a **control** to block SQL injection payloads. The remaining possibility that a highly novel payload bypasses the firewall constitutes the **residual risk**.

## Further Reading

* NIST Cybersecurity Framework: https://www.nist.gov/cyberframework
* MITRE ATT&CK Framework: https://attack.mitre.org/
