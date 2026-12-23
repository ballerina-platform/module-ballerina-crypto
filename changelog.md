# Change Log
This file contains all the notable changes done to the Ballerina Crypto package through the releases.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.12.3] - 2026-12-23

### Added
- [Add static analysis rules for weak hash algorithms, hard-coded key material, weak PGP algorithms, PGP integrity checks, short authentication tags and unused verification results](https://github.com/ballerina-platform/module-ballerina-crypto/pull/641)
- [Add a message, a hint and metadata to each static code analysis rule, and name the code of each issue with scan tool 1.0.0 or later](https://github.com/ballerina-platform/module-ballerina-crypto/pull/662)

### Fixed
- [Accept ML-DSA-65 and ML-KEM-768 keys loaded by the JDK's own post-quantum providers, by converting them to Bouncy Castle keys, as on newer JDK 21 updates](https://github.com/ballerina-platform/module-ballerina-crypto/pull/644)
- [Reject AES-GCM tag sizes below 96 bits with the invalid tag size error, as the JCE implementation never supported them](https://github.com/ballerina-platform/module-ballerina-crypto/pull/641)

## [2.12.2] - 2026-10-06

### Fixed
- Update Bouncy Castle to 1.85 to address `CVE-2026-8763` and `CVE-2026-13506` vulnerabilities

## [2.12.1] - 2026-05-14

### Added
- [Support decrypting signed PGP data in `decryptPgp` and `decryptStreamFromPgp`, where the signature is silently skipped without verification](https://github.com/ballerina-platform/ballerina-library/issues/)

## [2.12.0] - 2026-04-28

### Added
- [Add `markForYourEyesOnly` option to `Options` record to control PGP literal data packet "For Your Eyes Only" marking in `encryptPgp` and `encryptStreamAsPgp`](https://github.com/ballerina-platform/ballerina-lang/issues/44575)

## [2.11.0] - 2026-04-07

### Added
- [Introduce `equalConstantTime` API for timing-safe comparison of byte arrays and strings](https://github.com/ballerina-platform/ballerina-library/issues/8733)

## [2.10.0] - 2025-12-10

### Added
- [Introduce support for RSASSA-PSS (PS256) signature algorithm](https://github.com/ballerina-platform/ballerina-library/issues/8292)
- [Introduce support for PBKDF2 password hashing and verification](https://github.com/ballerina-platform/ballerina-lang/issues/43926)
- [Add static analysis rule - Encryption algorithms should be used with secure mode and padding scheme](https://github.com/ballerina-platform/ballerina-library/issues/7940)
- [Add static analysis rule - Passwords should not be stored in plaintext or with a fast hashing algorithm](https://github.com/ballerina-platform/ballerina-library/issues/7950)
- [Add static analysis rule - Counter Mode initialization vectors should not be reused](https://github.com/ballerina-platform/ballerina-library/issues/8010)

## [2.9.1] - 2025-09-29

### Fixed
- [Implement optional close method check for BStream](https://github.com/ballerina-platform/ballerina-library/issues/8288)

## [2.9.0] - 2025-03-12

### Changed
- [Update OIDS of NIST approved post quantum algorithms](https://github.com/ballerina-platform/ballerina-library/issues/7678)


## [2.8.0] - 2025-02-11

### Added
- [Introduce new APIs to support PGP encryption and decryption with streams](https://github.com/ballerina-platform/ballerina-library/issues/7064)
- [Introduce new APIs to support Bcrypt and Argon2 hashing and verification](https://github.com/ballerina-platform/ballerina-library/issues/2744)
- [Introduce Keccak-256 hashing algorithm](https://github.com/ballerina-platform/ballerina-library/issues/7509)

## [2.7.2] - 2024-05-30

### Added
- [Implement the support for reading private/public keys from the content](https://github.com/ballerina-platform/ballerina-library/issues/6513)

## [2.7.1] - 2024-05-14

### Added
- [Introduce new APIs to support ML-DSA (Dilithium) and ML-KEM (Kyber) post-quantum crypto algorithms](https://github.com/ballerina-platform/ballerina-library/issues/6201)

## [2.6.2] - 2023-12-19

### Added
- [Introduce new APIs to sign and verify using SHA256withECDSA](https://github.com/ballerina-platform/ballerina-library/issues/5889)

## [2.6.1] - 2023-12-12

### Added
- [Introduce new APIs to decode private and public keys from files](https://github.com/ballerina-platform/ballerina-library/issues/5871)

## [2.6.0] - 2023-12-08

### Added
- [Introduce new APIs to interact with EC private keys and public keys](https://github.com/ballerina-platform/ballerina-library/issues/5821)

## [2.5.0] - 2023-09-15

### Changed
- [Remove support for AES/GCM/PKCS5ZPadding algorithm](https://github.com/ballerina-platform/ballerina-standard-library/issues/4775)

## [2.4.0] - 2023-06-30

- This version maintains the latest dependency versions.

## [2.3.1] - 2023-06-01

- This version maintains the latest dependency versions.

## [2.3.0] - 2022-11-29

### Changed
- [API docs updated](https://github.com/ballerina-platform/ballerina-standard-library/issues/3463)

## [2.0.0] - 2021-10-10

### Added
- [Improve hash APIs for cryptographic salt](https://github.com/ballerina-platform/ballerina-standard-library/issues/1517)

### Fixed
- [Fails to decode unencrypted RSA private key from PEM encoded key pair](https://github.com/ballerina-platform/ballerina-standard-library/issues/1658)

## [1.1.0-alpha6] - 2021-04-02

### Changed
- Remove usages of `checkpanic` for type narrowing

## [1.1.0-alpha5] - 2021-03-19

### Added
- [Improve private key decoding for PKCS8 format](https://github.com/ballerina-platform/ballerina-standard-library/issues/1208)

### Changed
- Update error types
- Update for Time API changes

## [1.1.0-alpha4] - 2021-02-20

### Changed
- [Add support to decode private/public keys from key/cert files](https://github.com/ballerina-platform/ballerina-standard-library/issues/67)
- [Update crypto HMAC APIs and refactor code](https://github.com/ballerina-platform/ballerina-standard-library/issues/908)
