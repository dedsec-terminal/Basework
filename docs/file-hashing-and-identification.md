# File Hashing and Identification

## Fundamentals
Cryptographic hashing applies mathematical algorithms to arbitrary data to produce a fixed-size bit string. In cybersecurity, hashes act as unique digital fingerprints for files, enabling integrity verification and malicious payload identification without relying on easily mutable characteristics like filenames.

## Cryptographic Hashing Algorithms
Standard algorithms evaluate the entire file contents. Even a single-bit alteration results in a completely different hash value (the avalanche effect).

* **MD5 (Message Digest 5)**: Produces a 128-bit hash value. Computationally fast but vulnerable to collision attacks. Deprecated for cryptographic security but still encountered in legacy systems and basic malware identification.
* **SHA-1 (Secure Hash Algorithm 1)**: Produces a 160-bit hash value. Also vulnerable to collisions and deprecated for secure applications, though frequently used in legacy threat intelligence feeds.
* **SHA-256 (Secure Hash Algorithm 256)**: Produces a 256-bit hash value. The current industry standard for cryptographic integrity and file identification, highly resistant to collisions.

## Advanced Hashing Techniques for Malware Identification
Cryptographic hashes fail if a file is minimally altered (e.g., padded with null bytes). Specialized hashing algorithms address this limitation.

### Imphash (Import Hash)
Imphash calculates a hash based on the Import Address Table (IAT) of a Portable Executable (PE) file.
* **Mechanism**: Extracts the specific library functions imported by the executable, converts them to lowercase, orders them alphabetically, and generates an MD5 hash of the resulting string.
* **Usage**: Compilers and linkers generate consistent IATs for a given source code configuration. Imphash allows analysts to cluster polymorphic malware variants from the same family or threat actor, even if the file hashes (SHA-256) differ.

### ssdeep (Fuzzy Hashing)
ssdeep utilizes Context-Triggered Piecewise Hashing (CTPH).
* **Mechanism**: Computes multiple hashes over segments of the file rather than the entire file as a single block.
* **Usage**: Identifies near-duplicates. It enables analysts to determine the percentage of similarity between two files, useful for identifying modified versions of malware or documents.

## Cross-References and Detection Methods
Hash verification is a primary detection mechanism for unauthorized modifications.
* Refer to document `04` (DLL analysis) regarding hash mismatches in critical system DLLs. A known-good system DLL hash replaced by an unknown hash indicates potential DLL hijacking or hooking.
* Refer to document `06` (process trees) regarding executable hash verification. Process execution events associated with anomalous hashes for standard system binaries (e.g., `svchost.exe`) strongly indicate process hollowing or masquerading.

## Further Reading
* https://learn.microsoft.com/en-us/dotnet/standard/security/cryptography-model
* https://ssdeep-project.github.io/ssdeep/
