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

### TLSH (Trend Micro Locality Sensitive Hash)
TLSH is another similarity-preserving hashing algorithm designed for machine learning and clustering.
* **Mechanism**: Focuses on the byte distributions and byte pair patterns within the file to construct a hash string representing those statistics.
* **Usage**: Particularly effective at clustering malware families where attackers have used obfuscators or polymorphic engines that change the binary structure, but not the underlying code statistics.

### vHash / PeHash / Rich Header Hashing
Additional techniques are used specifically for analyzing Microsoft PE files.
* **vHash**: A proprietary VirusTotal hashing algorithm used to detect structurally similar PE files.
* **Rich Header Hashing**: Computes a hash of the undocumented "Rich Header" found in PE files compiled with Microsoft Visual Studio. This header contains information about the build environment (compiler version, build number). A match in Rich Header hashes can link disparate malware families to the same developer environment.

## File Signatures and Authenticode
Beyond hashing, operating systems utilize digital signatures to verify file integrity and publisher authenticity.

### Microsoft Authenticode
Authenticode is Microsoft's code signing technology for PE files.
* **Mechanism**: The publisher computes a hash of the file and encrypts it with their private key, embedding the signature block within the PE file or in a separate Security Catalog (.cat) file.
* **Validation**: Windows verifies the signature using the embedded public key certificate, ensuring the file hasn't been modified since signing and trusting the publisher based on the certificate chain.

### Catalog Files (.cat)
Some system binaries are not individually signed. Instead, their hashes are included in a signed Security Catalog file.
* **Usage**: Windows checks the catalog file to verify the binary's integrity. Malware analysts must query catalog files (e.g., via `sigcheck`) to definitively verify whether a system binary is legitimately provided by Microsoft, as the file itself lacks an embedded signature.

## Cross-References and Detection Methods
Hash verification is a primary detection mechanism for unauthorized modifications.
* Refer to document `04` (DLL analysis) regarding hash mismatches in critical system DLLs. A known-good system DLL hash replaced by an unknown hash indicates potential DLL hijacking or hooking.
* Refer to document `06` (process trees) regarding executable hash verification. Process execution events associated with anomalous hashes for standard system binaries (e.g., `svchost.exe`) strongly indicate process hollowing or masquerading.

## Further Reading
* https://learn.microsoft.com/en-us/dotnet/standard/security/cryptography-model
* https://ssdeep-project.github.io/ssdeep/
* https://tlsh.org/
* https://learn.microsoft.com/en-us/windows-hardware/drivers/install/catalog-files
