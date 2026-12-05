# pqposture

**Measure, verify, and monitor the post-quantum security of live TLS endpoints.**

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![TLS](https://img.shields.io/badge/Protocol-TLS%201.3-black?style=flat-square)
![PQC](https://img.shields.io/badge/Cryptography-Post%20Quantum-blue?style=flat-square)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-success?style=flat-square)
![Status](https://img.shields.io/badge/Status-Experimental-orange?style=flat-square)

## Overview

As infrastructure moves towards post-quantum cryptography, supporting quantum-resistant algorithms is no longer enough. We also need to understand what a server actually negotiates when a client connects to it.

**pqposture** is a lightweight security research tool that examines live TLS 1.3 endpoints to determine their post-quantum cryptographic posture.

It performs multiple controlled handshake probes, analyses protocol-level responses, identifies negotiated cryptographic groups, and detects whether classical key exchange remains available.

The project also provides a baseline and regression detection system for continuously monitoring cryptographic posture across infrastructure.

## Why pqposture?

A server may advertise support for post-quantum cryptography while continuing to accept classical key exchange.

Traditional configuration checks do not necessarily reveal this behaviour.

pqposture addresses this problem by examining the responses of live endpoints under different cryptographic offers.

```mermaid
flowchart LR
    A[Client] --> B[TLS Endpoint]
    B --> C{Negotiated Group}
    C --> D[Classical]
    C --> E[Hybrid]
    C --> F[Pure Post Quantum]

    style A fill:#161b22,color:#fff,stroke:#30363d
    style B fill:#161b22,color:#fff,stroke:#30363d
    style C fill:#161b22,color:#fff,stroke:#30363d
    style D fill:#da3633,color:#fff,stroke:#da3633
    style E fill:#bf8700,color:#fff,stroke:#bf8700
    style F fill:#238636,color:#fff,stroke:#238636
```

## Features

| Feature | Description |
| :--- | :--- |
| Live endpoint probing | Examine TLS behaviour directly over the network |
| Offer matrix analysis | Compare responses to different cryptographic offers |
| Wire-level inspection | Identify negotiated groups using TLS protocol identifiers |
| Downgrade detection | Discover whether classical fallback remains available |
| Certificate classification | Examine certificate signature algorithms |
| Migration awareness | Annotate classical algorithms against NIST migration timelines |
| Baseline recording | Store cryptographic posture for future comparisons |
| CI integration | Detect security regressions during infrastructure updates |
| Zero external dependencies | Built using the Python standard library |

## Architecture

pqposture operates at the TLS protocol level rather than depending entirely on the capabilities exposed by a local TLS library.

```mermaid
flowchart TD
    A[Target Endpoint] --> B[Probe Engine]

    B --> C[Classical Offer]
    B --> D[Hybrid Offer]
    B --> E[Pure PQ Offer]
    B --> F[Default Offer]

    C --> G[Wire Response Parser]
    D --> G
    E --> G
    F --> G

    G --> H[Algorithm Classifier]
    H --> I[Posture Evaluation]

    I --> J[Security Report]
    I --> K[Baseline Storage]
    K --> L[Regression Guard]

    style B fill:#1f6feb,color:#fff,stroke:#1f6feb
    style G fill:#161b22,color:#fff,stroke:#30363d
    style H fill:#161b22,color:#fff,stroke:#30363d
    style I fill:#8957e5,color:#fff,stroke:#8957e5
    style L fill:#238636,color:#fff,stroke:#238636
```

## How it works

### 1. Controlled handshake probing

The probe engine sends TLS 1.3 ClientHello messages containing different supported cryptographic groups.

An empty key share is used to elicit a HelloRetryRequest, allowing the selected group to be identified directly from the server response.

### 2. Offer matrix comparison

Each endpoint is examined using four different offer profiles.

| Probe | Purpose |
| :--- | :--- |
| Classical only | Determine whether classical key exchange is accepted |
| Hybrid only | Determine whether hybrid post-quantum groups are supported |
| Pure PQ only | Determine whether pure post-quantum groups are supported |
| Default | Observe the server's selection from a broader offer |

Comparing these responses provides a more complete understanding of the endpoint's cryptographic policy than a single handshake.

### 3. Algorithm classification

Negotiated groups are classified using their protocol identifiers rather than algorithm names.

This reduces ambiguity caused by inconsistent naming conventions across cryptographic libraries and TLS implementations.

### 4. Posture evaluation

The collected responses are evaluated to determine the endpoint's security posture.

## Security verdicts

| Verdict | Interpretation |
| :--- | :--- |
| `ENFORCED-PQ` | Post-quantum negotiation is available and classical-only offers are rejected |
| `PREFERRED-PQ` | Post-quantum negotiation is available but classical fallback remains possible |
| `CLASSICAL-ONLY` | Only classical key exchange is detected |
| `PQ-UNAVAILABLE` | No supported group is successfully detected by the probes |

### Understanding the verdicts

```mermaid
flowchart TD
    A[Endpoint Probed] --> B{PQ Group Accepted?}
    B -->|Yes| C{Classical Accepted?}
    B -->|No| D{Classical Accepted?}

    C -->|No| E[ENFORCED-PQ]
    C -->|Yes| F[PREFERRED-PQ]

    D -->|Yes| G[CLASSICAL-ONLY]
    D -->|No| H[PQ-UNAVAILABLE]

    style E fill:#238636,color:#fff,stroke:#238636
    style F fill:#bf8700,color:#fff,stroke:#bf8700
    style G fill:#da3633,color:#fff,stroke:#da3633
    style H fill:#484f58,color:#fff,stroke:#484f58
```

These verdicts describe observed key exchange behaviour. They do not independently establish the security of every cryptographic component used by an endpoint.

## Cryptographic groups

The project distinguishes between classical, hybrid, and pure post-quantum key exchange groups.

| Algorithm | Classification |
| :--- | :--- |
| X25519 | Classical |
| secp256r1 | Classical |
| secp384r1 | Classical |
| X25519MLKEM768 | Hybrid |
| SecP256r1MLKEM768 | Hybrid |
| SecP384r1MLKEM1024 | Hybrid |
| MLKEM768 | Post Quantum |
| MLKEM1024 | Post Quantum |

Hybrid key exchange combines classical and post-quantum cryptographic mechanisms to provide protection during the transition towards quantum-resistant infrastructure.

## Installation

Clone the repository and install the package from the project directory.

```bash
pip install .
```

Verify the installation:

```bash
pqposture --help
```

The project uses the Python standard library and does not require additional third-party Python packages.

## Usage

### Probe an endpoint

Use the `probe` command to examine a live TLS endpoint.

```bash
pqposture probe --help
```

### List cryptographic groups

Inspect the cryptographic groups recognised by the classifier.

```bash
pqposture list-groups
```

### Monitor security regressions

Use the `guard` command to compare an endpoint's current posture against a previously recorded baseline.

```bash
pqposture guard --help
```

## Continuous security monitoring

Cryptographic posture can change when infrastructure is updated, TLS libraries are replaced, or server configurations are modified.

The baseline and guard workflow is designed to detect these changes automatically.

```mermaid
sequenceDiagram
    participant CI as CI Pipeline
    participant P as pqposture
    participant S as TLS Endpoint
    participant B as Baseline

    CI->>P: Start security check
    P->>S: Perform controlled probes
    S-->>P: TLS responses
    P->>B: Retrieve previous posture
    B-->>P: Stored baseline
    P->>P: Compare security posture

    alt No regression
        P-->>CI: Check passed
    else Security regression detected
        P-->>CI: Check failed
    end
```

This allows infrastructure teams to incorporate cryptographic posture checks into their existing deployment pipelines.

## Post-quantum migration

The transition towards post-quantum cryptography is a long-term infrastructure challenge.

pqposture includes migration annotations based on the NIST IR 8547 timelines referenced by the project.

```mermaid
timeline
    title Post Quantum Migration
    2026 : Infrastructure assessment
         : Hybrid cryptography adoption
    2030 : Deprecation milestone
         : Quantum vulnerable public key algorithms
    2035 : Disallowance milestone
         : Transition towards quantum resistant algorithms
```

The annotations provide migration context rather than a formal compliance certification.

## Research objectives

This project explores practical methods for evaluating post-quantum cryptographic adoption at the network protocol level.

The primary research objectives are:

- Measuring negotiated cryptographic behaviour through controlled experiments.
- Distinguishing post-quantum compatibility from enforced security policies.
- Identifying classical fallback surfaces in modern TLS infrastructure.
- Improving algorithm classification through protocol identifiers.
- Developing reproducible cryptographic posture assessments.
- Integrating continuous cryptographic verification into infrastructure workflows.

## Applications

pqposture is designed for researchers, infrastructure engineers, security teams, and organisations evaluating their transition towards post-quantum cryptography.

Potential applications include:

- Cloud infrastructure security assessments
- Post-quantum migration research
- TLS configuration auditing
- Continuous security verification
- Cryptographic regression testing
- Infrastructure readiness assessments
- Comparative analysis of TLS implementations

## Testing

The project includes tests covering:

- TLS wire encoding and response parsing
- Cryptographic group classification
- Security verdict evaluation
- Baseline comparison
- Command line behaviour
- Local TLS integration testing

The integration tests exercise the network probing workflow using a local TLS endpoint.

## Current limitations

pqposture is an experimental research project and should not be treated as a complete cryptographic security certification tool.

- Handshake probes identify group selection without necessarily completing every negotiated handshake.
- Certificate signature classification requires corrections to the ML-DSA identifier mappings.
- Private certificate authorities and self-signed certificates may limit authentication classification.
- Public endpoint evaluation remains an area of future work.
- The classical probe currently has limited group coverage.
- A post-quantum key exchange verdict does not guarantee post-quantum authentication or application-level security.

## Roadmap

- [x] TLS 1.3 wire-level probing
- [x] Controlled cryptographic offer matrix
- [x] Downgrade surface evaluation
- [x] Cryptographic group classification
- [x] Baseline recording
- [x] Automated regression detection
- [x] Local integration testing
- [ ] Authoritative certificate identifier validation
- [ ] Expanded classical group coverage
- [ ] Private certificate authority support
- [ ] Reproducible public endpoint dataset
- [ ] Extended TLS implementation compatibility
- [ ] Historical posture visualisation

## References

- [RFC 8446: The Transport Layer Security Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [NIST Post Quantum Cryptography Project](https://csrc.nist.gov/projects/post-quantum-cryptography)
- [NIST FIPS 203: Module Lattice Based Key Encapsulation Mechanism](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: Module Lattice Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [NIST IR 8547: Transition to Post Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/ipd)

## Contributing

Contributions from researchers, developers, and security engineers are welcome.

Areas of particular interest include TLS protocol analysis, post-quantum cryptography, algorithm classification, experimental evaluation, and reproducible security research.

Please include relevant test cases and technical references when proposing changes to cryptographic behaviour or protocol constants.

---

<p align="center">
    <b>Measure security. Verify assumptions. Prepare for the quantum era.</b>
</p>
