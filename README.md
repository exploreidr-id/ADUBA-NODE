<p align="center">
  <img src="image_7254ea4a.jpg" alt="ADUBA Chain Logo" width="180">
</p>

<h1 align="center">ADUBA-NODE</h1>

<p align="center">
  <strong>Node Infrastructure for ADUBA Chain</strong>
</p>

<p align="center">
  An Independent Layer-1 Blockchain Network
</p>

<p align="center">
  <a href="https://aduba.io">Official Website</a> •
  <a href="https://github.com/exploreidr-id/ADUBA-CHAIN">ADUBA-CHAIN</a> •
  <a href="https://github.com/exploreidr-id/ADUBA-WEB">ADUBA-WEB</a>
</p>

---

# 1. Overview

ADUBA-NODE is a node software development project within the ADUBA Chain ecosystem.

It is designed to support the development and operation of ADUBA network infrastructure, including node services, validator operations, peer-to-peer communication, and consensus-related functionality.

ADUBA-NODE is part of the broader initiative to develop an independent Layer-1 blockchain network with its own protocol architecture and infrastructure.

The repository currently contains an experimental node implementation for development and testnet purposes.

# 2. Project Information

| Property | Description |
|---|---|
| Project Name | ADUBA Chain |
| Repository | ADUBA-NODE |
| Software | ADUBA Node |
| Development Version | v1.3-testnet |
| Network Purpose | Development / Testnet |
| Consensus Direction | ADUBA Consensus Protocol (ACP) |
| Development Stage | Experimental |
| Production Status | Not Production Ready |
| Official Website | https://aduba.io |

# 3. Project Objectives

ADUBA-NODE aims to provide the infrastructure required for operating and participating in the ADUBA blockchain network.

Its development objectives include:

- Node initialization and operation.
- Validator participation and management.
- Peer-to-peer communication.
- Consensus-related message processing.
- Block proposal and voting workflows.
- Network health and readiness monitoring.
- Secure node operation and request handling.
- Development network and testnet support.
- Future integration with the ADUBA execution environment.

These objectives describe the intended development direction. Not all capabilities are currently implemented.

# 4. Node Architecture

ADUBA-NODE is intended to serve as part of the network infrastructure of ADUBA Chain.

The conceptual architecture is:

```text
                 ADUBA CHAIN
                      |
                      v
                 ADUBA-NODE
                      |
          +-----------+-----------+
          |           |           |
          v           v           v
       Validator    P2P Layer   Node API
          |           |           |
          +-----------+-----------+
                      |
                      v
              Consensus Services
                      |
                      v
          ADUBA Consensus Protocol
                     (ACP)
                      |
                      v
               Block Processing
```

This diagram represents the intended architectural direction and does not imply that all components are fully implemented.

# 5. Current Implementation

The v1.3-testnet development release includes several node hardening and operational improvements.

## 5.1 HTTP Server Hardening

Implemented improvements include:

- HTTP server read timeouts.
- HTTP server write timeouts.
- HTTP idle timeouts.
- Bounded request header handling.

These measures help improve the reliability of the node's HTTP server.

## 5.2 Graceful Shutdown

The node supports graceful shutdown handling for:

- SIGINT
- SIGTERM

This allows in-flight HTTP requests to finish during the shutdown process.

## 5.3 P2P Security Improvement

The current implementation uses constant-time comparison for the shared P2P secret.

This is an initial security improvement and does not represent a complete peer authentication or secure transport system.

## 5.4 Health and Readiness Monitoring

The current development release includes the following endpoints:

| Endpoint | Purpose |
|---|---|
| `/healthz` | Node liveness check |
| `/readyz` | Node readiness check |

Unit test coverage has been added for health and readiness responses.

## 5.5 Consensus Timeout Handling

The current development implementation includes:

`POST /consensus/timeout`

This endpoint creates a signed timeout vote for the current height and round.

When timeout votes reach the active-validator quorum of at least two-thirds of active stake, the node advances to the next round and records a timeout certificate.

This functionality is experimental and must not be interpreted as a complete or formally verified consensus protocol.

# 6. ADUBA Consensus Protocol (ACP)

ADUBA Consensus Protocol (ACP) is an independently designed consensus protocol developed specifically for ADUBA Chain.

Its initial design is based on the Tendermint Byzantine Fault Tolerant (BFT) consensus mechanism, with the objective of developing ADUBA's own consensus protocol specification and implementation.

## 6.1 Design Objectives

ACP aims to provide:

- Byzantine Fault Tolerant consensus.
- Deterministic transaction finality.
- Validator-based block proposal and voting.
- Structured consensus rounds and transitions.
- Validator accountability.
- Consensus safety under network delays and validator failures.

## 6.2 Proposed Consensus Components

The proposed ACP design includes:

| Component | Description |
|---|---|
| Proposal | Block proposal by an eligible validator. |
| Prevote | Validator voting on a proposed block or nil. |
| Precommit | Validator commitment voting following the prevote phase. |
| Locking | Mechanism intended to preserve consensus safety across rounds. |
| Valid Round | Reference to a previously established valid proposal round. |
| Round Change | Transition to a subsequent consensus round. |
| Timeout | Time-based handling of delayed consensus phases. |
| Quorum Certificate (QC) | Evidence of sufficient validator voting power for a consensus decision. |
| Deterministic Finality | Intended final confirmation of committed blocks. |

## 6.3 Development Status

ACP is currently under research and development.

Its consensus specification, protocol rules, implementation, security analysis, and formal verification remain ongoing.

The current ADUBA-NODE timeout functionality is an experimental development component and does not establish that the complete ACP protocol has been implemented.

ACP is not yet production-ready.

# 7. Validator Infrastructure

Validators are intended to participate in the consensus process and contribute to the security and operation of the ADUBA network.

The planned validator infrastructure includes:

- Validator identity and registration.
- Validator key management.
- Stake and voting power management.
- Block proposal participation.
- Consensus voting.
- Validator availability monitoring.
- Validator performance and accountability.

These capabilities are part of the intended architecture. Their implementation and final operational rules remain under development.

# 8. Peer-to-Peer Networking

Peer-to-peer networking is an important component of the planned ADUBA network infrastructure.

The development direction includes:

- Node-to-node communication.
- Peer discovery and management.
- Peer authentication.
- Secure message exchange.
- Network connectivity monitoring.
- Resilience against unreliable or malicious peers.

The current shared-secret comparison improvement is only an initial security measure. A complete peer identity and secure transport architecture remains necessary.

# 9. Development and Testing

ADUBA-NODE uses Go for its current node software development.

The following commands are available for local development and testing:

```bash
cd node

go test ./...
go test -race ./...
go vet ./...
go build -o aduba-node .
```

## 9.1 Example Validator Command

```bash
./aduba-node \
  -rpc :8080 \
  -node-id v1 \
  -validator-key ./validator.key \
  -p2p-secret dev-secret
```

This is an example development configuration.

Production deployments require secure validator key management, appropriate network configuration, and additional security controls.

# 10. Security and Reliability

Security is a core priority in the development of ADUBA-NODE.

Further engineering and validation are required in the following areas:

- Independent security review.
- Multi-process Byzantine fault-injection testing.
- Stronger peer identity and authentication.
- Secure peer-to-peer transport.
- Durable database storage.
- Validator key protection.
- Validator economics and incentive mechanisms.
- Consensus safety and liveness analysis.
- Formal protocol specification.
- Independent implementation and integration testing.

No production security guarantee is currently claimed.

# 11. Development Roadmap

The following areas represent the intended technical development direction.

| Area | Development Objective | Status |
|---|---|---|
| Node Core | Improve node operation and reliability | Under Development |
| Validator | Develop validator infrastructure | Under Development |
| P2P Networking | Improve peer communication and security | Under Development |
| Consensus | Develop the ACP specification and implementation | Research / Development |
| Storage | Develop durable blockchain data storage | Planned / Under Development |
| Security | Conduct security testing and independent review | Ongoing |
| Network Integration | Integrate node software with the broader ADUBA architecture | Planned |

The roadmap is subject to technical validation and development progress.

# 12. Production Readiness

ADUBA-NODE v1.3-testnet is experimental software intended for development and testnet/devnet activities.

It is not production-ready.

Before production deployment, the project requires further work, including:

- Complete and reviewed protocol specifications.
- Reliable persistent storage.
- Secure validator infrastructure.
- Robust peer-to-peer networking.
- Multi-node testing.
- Byzantine fault-injection testing.
- Independent security assessment.
- Consensus safety and liveness validation.
- Operational monitoring and recovery procedures.

**Do not use this software to secure real funds or operate production financial infrastructure.**

# 13. Relationship with ADUBA Chain

ADUBA-NODE is one component of the broader ADUBA Chain ecosystem.

ADUBA Chain aims to develop an independent Layer-1 blockchain with its own:

- Consensus protocol.
- Native account identity.
- Execution environment.
- Digital asset standards.
- Validator infrastructure.
- Network governance.
- Interoperability architecture.

ADUBA-NODE focuses on node software and network infrastructure, while the ADUBA-CHAIN repository documents the broader blockchain architecture and protocol direction.

The development status of each component may differ.

# 14. ADUBA Ecosystem Repositories

| Repository | Description |
|---|---|
| [ADUBA-CHAIN](https://github.com/exploreidr-id/ADUBA-CHAIN) | Core blockchain architecture and protocol development |
| [ADUBA-NODE](https://github.com/exploreidr-id/ADUBA-NODE) | Node software and network infrastructure |
| [ADUBA-WEB](https://github.com/exploreidr-id/ADUBA-WEB) | Web frontend and deployment infrastructure |
| [ADUBA-Preview](https://github.com/exploreidr-id/ADUBA-Preview) | Project preview and presentation |
| [GitHub Profile](https://github.com/exploreidr-id) | ADUBA project profile and development updates |

# 15. Official Links

- Website: https://aduba.io
- GitHub: https://github.com/exploreidr-id
- ADUBA-CHAIN: https://github.com/exploreidr-id/ADUBA-CHAIN
- ADUBA-NODE: https://github.com/exploreidr-id/ADUBA-NODE
- ADUBA-WEB: https://github.com/exploreidr-id/ADUBA-WEB

---

<p align="center">
  <strong>ADUBA Chain</strong>
  <br>
  Building an Independent Layer-1 Blockchain Ecosystem.
</p>
