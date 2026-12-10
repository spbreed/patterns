# Agent Sandboxing Design Patterns Across Enterprise Platforms

**Scope:** Isolation, credential, and data-access patterns for running untrusted AI agents across On-Prem Windows, On-Prem Linux / Treadmill, On-Prem Kubernetes / OpenShift, and AWS. Every pattern here integrates with AFS and Treadmill.

> **Interactive version:** open [`agent-sandbox-explorer.html`](agent-sandbox-explorer.html) for clickable, colour-coded diagrams with live traffic paths and pattern spotlighting.

**Diagram key:** 🟥 untrusted agent · 🟩 trusted control · 🟦 enterprise system · 🟧 network fence · 🟪 read-only supply · 🔵 platform service · 🟨 credential store

---

## The invariant

> **Keep the local isolation boundary separate from legacy enterprise trust primitives.**
> AFS kernel credentials (PAGs, tokens) and Treadmill Kerberos identities (TGT caches, `proid` keytabs) must **never** enter an untrusted agent's execution space.

Each platform pattern below is a different way to keep this invariant on a different compute substrate. With the invariant held, the platform becomes a compute-driver choice, and identity and data boundaries stay the same.

---

## Pattern catalog

| # | Pattern | Type | Platforms |
| --- | --- | --- | --- |
| C1 | [Immutable Toolchain Layer](#c1-immutable-toolchain-layer) | Cross-cutting (data) | All |
| C2 | [Out-of-Sandbox AFS Broker](#c2-out-of-sandbox-afs-broker) | Cross-cutting (data) | All |
| C3 | [Supervisor-Side Credential Injection](#c3-supervisor-side-credential-injection) | Cross-cutting (identity) | All |
| C4 | [Identity-Bridging Gateway (Treadmill Broker)](#c4-identity-bridging-gateway-treadmill-broker) | Cross-cutting (identity) | All |
| C5 | [Outer Network Fence](#c5-outer-network-fence) | Cross-cutting (network) | All |
| C6 | [Policy-as-Code with Pre-Rollout Proving](#c6-policy-as-code-with-pre-rollout-proving) | Cross-cutting (governance) | All |
| W1 | [MicroVM Sandbox with Clone-Mode Workspace](#w1-microvm-sandbox-with-clone-mode-workspace-production) | Platform | On-Prem Windows |
| W2 | [Native Windows Process Container](#w2-native-windows-process-container-pilot-only) | Platform | On-Prem Windows |
| W3 | [Host SSPI Broker](#w3-host-sspi-broker) | Platform integration | On-Prem Windows |
| L1 | [Dedicated KVM Cell](#l1-dedicated-kvm-cell) | Platform | On-Prem Linux / Treadmill |
| L2 | [Kernel-Primitive Sandbox](#l2-kernel-primitive-sandbox-non-kvm-cell) | Platform | On-Prem Linux / Treadmill |
| L3 | [PAG-Stripped Launch](#l3-pag-stripped-launch) | Platform integration | On-Prem Linux / Treadmill |
| K1 | [RuntimeClass-Isolated Sandbox (Two-Pod)](#k1-runtimeclass-isolated-sandbox-two-pod) | Platform | On-Prem K8s / OpenShift |
| K2 | [Restricted Sidecar Sandbox](#k2-restricted-sidecar-sandbox) | Platform | On-Prem K8s / OpenShift |
| K3 | [Secret Quarantine Namespace](#k3-secret-quarantine-namespace) | Platform integration | On-Prem K8s / OpenShift |
| A1 | [Nitro Sandbox Tiering](#a1-nitro-sandbox-tiering) | Platform | AWS |
| A2 | [Attestation-Gated Key Release](#a2-attestation-gated-key-release) | Platform | AWS |
| A3 | [SigV4 Re-Signing Proxy](#a3-sigv4-re-signing-proxy) | Platform integration | AWS |
| A4 | [PrivateLink AFS / Treadmill Bridge](#a4-privatelink-afs--treadmill-bridge) | Platform integration | AWS |

---

## Part I: Cross-cutting patterns (the universal substrate)

Every platform pattern builds on these six.

```mermaid
flowchart LR
  subgraph SBX["Untrusted agent sandbox"]
    AG["🤖 Agent process<br/>placeholder creds only<br/>no PAG, no TGT"]
    WS["📁 Workspace<br/>staged files only"]
    TC["📦 Read-only toolchain<br/>OCI / SquashFS / EROFS"]
  end
  FENCE{{"🧱 C5 Outer network fence<br/>firewall, netns or NetworkPolicy"}}
  subgraph CTRL["Trusted side, outside the boundary"]
    SUP["🛡️ C3 Supervisor / sbx proxy<br/>deny-by-default egress<br/>in-flight credential injection"]
    AFSB["🔑 C2 AFS Broker<br/>scoped proid keytab<br/>cell, volume, path allowlist"]
    TB["🔁 C4 Identity-Bridging Gateway<br/>Treadmill Broker"]
    POL["📜 C6 OpenShell policy bundle<br/>proven in CI by openshell-prover"]
    TEL["📈 OCSF JSONL telemetry"]
  end
  subgraph ENT["Enterprise trust primitives"]
    AFS[("🗄️ AFS cells")]
    TM["🖥️ Treadmill cells<br/>ZooKeeper, LDAP, Kerberos"]
    PUB["🔄 C1 Toolchain sync pipeline"]
  end
  AG -->|"all egress"| FENCE
  FENCE -->|"only permitted path"| SUP
  SUP -->|"allowlisted AFS ops"| AFSB
  AFSB --> AFS
  SUP -->|"discovery, job submission"| TB
  TB --> TM
  AFSB -.->|"stages approved files"| WS
  AFS -.->|"dist trees"| PUB
  PUB -.->|"read-only layers, no tokens"| TC
  POL -.->|"policy"| SUP
  SUP --> TEL
  classDef agent fill:#fde8e8,stroke:#d93a3f,color:#5c1012,stroke-width:2px
  classDef trust fill:#dff5f1,stroke:#0e9384,color:#06413a,stroke-width:2px
  classDef ent fill:#e6ecfd,stroke:#3e63dd,color:#14245e,stroke-width:2px
  classDef fence fill:#ffe9d6,stroke:#e8650a,color:#6b2c00,stroke-width:2px
  classDef data fill:#f1e7fb,stroke:#8e4ec6,color:#3b1560,stroke-width:2px
  classDef cloud fill:#e0f1fb,stroke:#0b84c6,color:#073a57,stroke-width:2px
  classDef secret fill:#fdf3d6,stroke:#b78105,color:#4d3600,stroke-width:2px
  class AG,WS agent
  class TC,PUB data
  class FENCE fence
  class SUP,AFSB,TB,POL,TEL trust
  class AFS,TM ent
  style SBX fill:#fff6f6,stroke:#d93a3f,stroke-width:2px
  style CTRL fill:#f2fbf9,stroke:#0e9384,stroke-width:2px
  style ENT fill:#f4f6fe,stroke:#3e63dd,stroke-width:2px
```

### C1. Immutable Toolchain Layer

- **Problem:** Agents need internal build toolchains and libraries from `/afs/.../dist`, but mounting live AFS trees exposes AFS credentials and a writable enterprise filesystem.
- **Solution:** Sync approved toolchains **asynchronously** into content-addressed, read-only artifacts and mount those with **no AFS tokens attached**:
  - OCI artifact layers
  - SquashFS / EROFS images
  - Regional cloud registries (ECR, Artifact Registry)
- **Never:** mount live `/afs` into a sandbox over `virtiofs` or FUSE.
- **Consequence:** The sandbox gets reproducible, versioned toolchains. Toolchain freshness depends on the sync pipeline.

### C2. Out-of-Sandbox AFS Broker

- **Problem:** Some agents legitimately need to read or write live AFS data.
- **Solution:** Strip the agent process tree of any host PAG before startup. Expose approved AFS operations only through a broker (HTTP or MCP server) that runs **outside** the sandbox and:
  - holds a scoped Kerberos `proid` keytab
  - enforces cell, volume, and path allowlists
  - stages only approved files into the sandbox workspace
- **Consequence:** AFS access becomes an auditable, policy-evaluated API call instead of ambient filesystem authority.

### C3. Supervisor-Side Credential Injection

- **Problem:** Agents need to call authenticated services, but any credential inside the sandbox can be exfiltrated.
- **Solution:** A supervisor (OpenShell Supervisor or the `sbx` host proxy) sits **outside** the agent boundary and:
  - enforces deny-by-default egress
  - gives the workload only **placeholder** credentials
  - injects real SPNEGO/Kerberos, OAuth, or cloud-signed credentials **in flight**, and only for allowlisted endpoints
- **Never:** hand the agent raw `KRB5CCNAME` TGT caches or API keys.

### C4. Identity-Bridging Gateway (Treadmill Broker)

- **Problem:** Treadmill schedules containers across ZooKeeper-backed cells using LDAP manifests, cgroups, and Kerberos `proid` identities. Agents may need discovery or job submission, but must not touch ZooKeeper or Kerberos directly.
- **Solution:** Resolve Treadmill services through an internal discovery proxy or an mTLS/OIDC **Treadmill API Gateway**. The broker exchanges the sandbox's native identity (host SSPI, K8s JWT, IAM SigV4) for a tightly scoped Kerberos `proid` call.
- **Never:** give agents direct ZooKeeper write access, or peer agent subnets with ZooKeeper or LDAP.

### C5. Outer Network Fence

- **Problem:** A supervisor proxy only enforces policy if traffic actually goes through it. A compromised workload can try to go around it.
- **Solution:** Enforce a second fence that does not depend on the agent's cooperation: a host firewall, a Treadmill per-container network namespace, or CNI `NetworkPolicy`. It denies all direct egress except the channel to the supervisor, and blocks the cloud metadata IP `169.254.169.254`.

### C6. Policy-as-Code with Pre-Rollout Proving

- **Problem:** Platform policy drifts across five ecosystems.
- **Solution:** All ecosystems consume **one declarative OpenShell policy schema**, validated in CI with `openshell-prover`. The prover flags expanded credential reach, unsafe HTTP methods, or metadata access before rollout. All ecosystems emit uniform **OCSF JSONL** telemetry.

---

## Part II: Platform patterns

### 1. On-Prem Windows (developer workstations, VDI, Windows hosts)

Windows has two requirements: running Linux-native coding agents safely on corporate desktops, and running Windows-native binaries (.NET, MSVC, COM).

```mermaid
flowchart LR
  subgraph HOST["Windows host, trusted"]
    LSA["🎟️ LSA / SSPI<br/>developer Kerberos TGT"]
    WCM["🔐 Windows Credential Manager<br/>API keys, proxy creds"]
    PROXY["🛡️ sbx host forward proxy<br/>allowlist, credential injection"]
    HB["🔁 W3 Kerberos / Treadmill Host Broker<br/>host-only interface"]
    CO["📁 Local checkout"]
    IMG["📦 Read-only OCI base image<br/>synced dist toolchains"]
    FW["🧱 Host firewall + corporate web proxy"]
  end
  subgraph VM["W1 · Docker VMM microVM"]
    AG["🤖 Linux agent<br/>placeholder creds only"]
    CL["📁 Cloned workspace"]
  end
  subgraph PILOT["W2 · mxc, pilot only"]
    WAG["⚠️ Windows-native agent<br/>MSVC, .NET, COM"]
  end
  CO -->|"sbx clone mode, no RW virtiofs"| CL
  IMG -->|"read-only"| AG
  AG -->|"all egress"| PROXY
  WCM -.->|"real secrets stay on host"| PROXY
  PROXY -->|"allowlisted only"| HB
  LSA -.->|"SSPI auth, ticket never leaves host"| HB
  HB --> TD["🖥️ Treadmill discovery / REST, read-only"]
  HB --> AFSB["🔑 AFS Broker"]
  PROXY --> NET["🌐 Approved internal and external APIs"]
  WAG --> FW
  FW --> NET
  classDef agent fill:#fde8e8,stroke:#d93a3f,color:#5c1012,stroke-width:2px
  classDef trust fill:#dff5f1,stroke:#0e9384,color:#06413a,stroke-width:2px
  classDef ent fill:#e6ecfd,stroke:#3e63dd,color:#14245e,stroke-width:2px
  classDef fence fill:#ffe9d6,stroke:#e8650a,color:#6b2c00,stroke-width:2px
  classDef data fill:#f1e7fb,stroke:#8e4ec6,color:#3b1560,stroke-width:2px
  classDef cloud fill:#e0f1fb,stroke:#0b84c6,color:#073a57,stroke-width:2px
  classDef secret fill:#fdf3d6,stroke:#b78105,color:#4d3600,stroke-width:2px
  class LSA,WCM secret
  class PROXY,HB,AFSB trust
  class CO,IMG data
  class FW fence
  class AG,CL,WAG agent
  class TD ent
  class NET cloud
  style HOST fill:#f2fbf9,stroke:#0e9384,stroke-width:2px
  style VM fill:#fff6f6,stroke:#d93a3f,stroke-width:2px
  style PILOT fill:#fff6f6,stroke:#d93a3f,stroke-width:2px,stroke-dasharray:6 4
```

#### W1. MicroVM Sandbox with Clone-Mode Workspace *(production)*

| Aspect | Design |
| --- | --- |
| Isolation boundary | **Docker `sbx` on Docker VMM.** Each agent boots in a dedicated microVM with Hyper-V-grade hardware isolation, dynamic memory reclamation after jobs, and an in-VM Docker Engine. |
| Filesystem | Run in **`--clone` mode** against a locally checked-out workspace. Never expose read-write host directories over `virtiofs`. This neutralizes host-side virtio-fs path-traversal classes. |
| Egress and credentials | All outbound traffic goes through the host-side `sbx` forward proxy. Real API keys and corporate proxy credentials stay in Windows Credential Manager, and the VM holds only placeholders (C3). |
| When to use | Default for Linux-native coding agents on Windows desktops and VDI. |

#### W2. Native Windows Process Container *(pilot only)*

| Aspect | Design |
| --- | --- |
| Isolation boundary | NVIDIA OpenShell `compute_driver = "mxc"`, using Microsoft MXC `ProcessContainer` isolation (built from the `windows` branch). |
| When to use | Agents that must invoke native Windows compilers or desktop tools. |
| Production gate | **Not production-qualified.** It lacks the loopback metadata emulator available on Linux runtimes. Restrict it to non-production pilot rings behind a **mandatory host firewall and corporate web proxy** until qualification completes. |

#### W3. Host SSPI Broker

- **AFS:** Never bridge OpenAFS Windows client drives (`\\afs\...`) or SMB shares across `virtiofs`. Sync `/afs/.../dist` toolchains into a local read-only OCI base image or staged directory **before** launching `sbx --clone` (C1).
- **Treadmill and Kerberos:** The developer's Windows TGT stays inside the host's LSA/SSPI layer. A lightweight **local Kerberos/Treadmill Host Broker**:
  - is bound to a host-only interface
  - is reachable **only** through the `sbx` proxy allowlist
  - proxies read-only `treadmill discovery` / REST queries and AFS Broker requests using host SSPI authentication
  - never leaks the ticket cache into the microVM

---

### 2. On-Prem Linux (bare metal and Treadmill cells)

You can choose between hardware-virtualized microVMs and high-density kernel-primitive isolation. The choice depends on kernel version and whether `/dev/kvm` is available.

```mermaid
flowchart TB
  subgraph CELL["Treadmill cell"]
    SUP["🛡️ OpenShell Supervisor<br/>Treadmill app under dedicated proid<br/>holds the Kerberos tickets"]
    subgraph KVM["L1 · KVM node"]
      VM["⚙️ libkrun microVM<br/>own guest kernel, NVMe scratch"]
    end
    subgraph NOKVM["L2 · non-KVM, 6.2+"]
      CT["📦 Agent container on host kernel<br/>Landlock ABI 3+, seccomp user notify<br/>loopback SO_BINDTODEVICE"]
    end
    NS{{"🧱 L3 per-container netns + host firewall<br/>PAG cleared, clean mount and PID ns"}}
    RO["💿 Read-only SquashFS / OCI overlay<br/>dist toolchains"]
  end
  SUP -->|"spawns"| VM
  SUP -->|"probes primitives, fails closed"| CT
  VM --> NS
  CT --> NS
  NS -->|"only channel"| SUP
  RO -.-> VM
  RO -.-> CT
  SUP --> TREST["🖥️ Treadmill REST endpoints"]
  SUP --> AFSB["🔑 AFS Broker"]
  AFSB --> AFS[("🗄️ AFS")]
  SUP --> CFP["🌐 Corporate forward proxy"]
  CFP --> EXT["☁️ External services"]
  classDef agent fill:#fde8e8,stroke:#d93a3f,color:#5c1012,stroke-width:2px
  classDef trust fill:#dff5f1,stroke:#0e9384,color:#06413a,stroke-width:2px
  classDef ent fill:#e6ecfd,stroke:#3e63dd,color:#14245e,stroke-width:2px
  classDef fence fill:#ffe9d6,stroke:#e8650a,color:#6b2c00,stroke-width:2px
  classDef data fill:#f1e7fb,stroke:#8e4ec6,color:#3b1560,stroke-width:2px
  classDef cloud fill:#e0f1fb,stroke:#0b84c6,color:#073a57,stroke-width:2px
  classDef secret fill:#fdf3d6,stroke:#b78105,color:#4d3600,stroke-width:2px
  class SUP,AFSB trust
  class VM,CT agent
  class NS,CFP fence
  class RO data
  class TREST,AFS ent
  class EXT cloud
  style CELL fill:#f6f7f9,stroke:#64748b,stroke-width:2px
  style KVM fill:#fff6f6,stroke:#d93a3f,stroke-width:2px
  style NOKVM fill:#fff6f6,stroke:#d93a3f,stroke-width:2px
```

#### L1. Dedicated KVM Cell

| Aspect | Design |
| --- | --- |
| Topology | A dedicated bare-metal Treadmill cell whose hosts expose `/dev/kvm` to authorized agent-runner allocations. |
| Control plane | Treadmill schedules the **OpenShell Supervisor** (and an optional local Gateway) as a standard Treadmill app under a dedicated `proid`. |
| Isolation boundary | The supervisor uses the **`libkrun` microVM compute driver** (or Docker VMM on standalone hosts) to spawn each agent in its own guest kernel with ephemeral local NVMe scratch. |
| Why | The agent never shares the Treadmill host kernel. This eliminates host-kernel exploit chains and container-escape lateral movement across multi-tenant nodes. |
| When to use | High-risk or autonomous agents. |

#### L2. Kernel-Primitive Sandbox (non-KVM cell)

| Aspect | Design |
| --- | --- |
| Topology | Treadmill runs the OpenShell workload container directly on the host kernel. Use this where virtualization is unavailable or density matters most. |
| Fail-closed admission | OpenShell probes the runtime at startup and **refuses to start** if any primitive is missing. |
| Required primitives | **Landlock LSM** (`hard_requirement`): Linux 6.2+ with Landlock ABI 3+. RHEL 9.4 5.14 kernels lack Landlock and fail admission. **Seccomp-BPF user notification + `process_vm_readv`:** lets the non-dumpable supervisor inspect syscall arguments and enforce per-binary policy. **Loopback `SO_BINDTODEVICE`:** forces every workload socket onto loopback without extra capabilities. |
| Rollout gate | Verify 6.2+ kernel Landlock support across the fleet before rollout. |

#### L3. PAG-Stripped Launch

- **Outer fence (C5):** Treadmill's per-container network namespace and the host firewall deny all direct egress except the authenticated channel to the supervisor. The supervisor forwards internal traffic to Treadmill REST endpoints and external traffic to the operator-owned corporate forward proxy.
- **Kerberos confinement:** Treadmill ticket delivery stays inside the supervisor's `proid` context.
- **Launch sequence:**
  1. Drop privileges.
  2. Enter a clean mount and PID namespace.
  3. Clear any inherited AFS PAG so host `/afs` mounts are unreachable.
  4. Mount AFS software distributions as read-only overlay/SquashFS layers (C1).
  5. Route dynamic AFS reads and writes through the AFS Broker (C2).

---

### 3. On-Prem Kubernetes and OpenShift

Layer **Kubernetes SIG Apps `agent-sandbox`** (`Sandbox`, `SandboxTemplate`, `SandboxClaim`, `SandboxWarmPool`) beneath the **NVIDIA OpenShell Gateway Helm chart**.

```mermaid
flowchart LR
  subgraph SBXNS["Sandbox ns · NetworkPolicy enforced"]
    subgraph WP["Workload pod · Kata or gVisor"]
      AG["🤖 Agent container<br/>non-root, no SA token automount"]
      SC["🛡️ K2 sidecar, restricted SCC<br/>proxy + gateway auth"]
    end
    SP["🛡️ K1 Supervisor pod"]
  end
  subgraph CREDNS["K3 · openshell-credentials"]
    SEC[("🔐 Keytabs, proxy secrets, API tokens")]
  end
  GW["🚪 OpenShell Gateway, Helm<br/>Gateway API + BackendTLSPolicy"]
  REG["📦 Internal OCI registry<br/>or read-only CSI SquashFS"]
  AFSS["🔑 AFS Broker Service"]
  TAG["🔁 Treadmill API Gateway<br/>mTLS / OIDC"]
  AG -->|"TLS + short-lived JWT"| SP
  AG -.->|"sidecar topology"| SC
  SP --> GW
  SC --> GW
  GW -->|"namespace-scoped Role"| SEC
  REG -.->|"image_pull_secrets"| WP
  SP -->|"L7 / MCP policy"| AFSS
  AFSS --> AFS[("🗄️ AFS")]
  SP -->|"SPNEGO via broker"| TAG
  TAG --> TM["🖥️ Treadmill cells, ZooKeeper"]
  classDef agent fill:#fde8e8,stroke:#d93a3f,color:#5c1012,stroke-width:2px
  classDef trust fill:#dff5f1,stroke:#0e9384,color:#06413a,stroke-width:2px
  classDef ent fill:#e6ecfd,stroke:#3e63dd,color:#14245e,stroke-width:2px
  classDef fence fill:#ffe9d6,stroke:#e8650a,color:#6b2c00,stroke-width:2px
  classDef data fill:#f1e7fb,stroke:#8e4ec6,color:#3b1560,stroke-width:2px
  classDef cloud fill:#e0f1fb,stroke:#0b84c6,color:#073a57,stroke-width:2px
  classDef secret fill:#fdf3d6,stroke:#b78105,color:#4d3600,stroke-width:2px
  class AG agent
  class SC,SP,GW,AFSS,TAG trust
  class SEC secret
  class REG data
  class AFS,TM ent
  style SBXNS fill:#fff7f0,stroke:#e8650a,stroke-width:2px
  style WP fill:#fff6f6,stroke:#d93a3f,stroke-width:2px
  style CREDNS fill:#fffaeb,stroke:#b78105,stroke-width:2px
```

#### K1. RuntimeClass-Isolated Sandbox (Two-Pod)

| Aspect | Design |
| --- | --- |
| Isolation boundary | `RuntimeClass`: **Kata Containers** (`kata-containers`) on bare-metal KVM worker pools for per-pod microVMs, or **gVisor (`runsc`)** where nested virtualization is unavailable. |
| Topology | OpenShell's K8s driver creates an `agent-sandbox` `Sandbox` (the untrusted workload pod) next to a dedicated or shared **Supervisor Pod**. They connect over server-authenticated TLS with short-lived sandbox JWTs (`gateway_jwt.ttl_secs`). |
| Outer fence | **Mandatory** CNI that enforces ingress and egress `NetworkPolicy` (Cilium, Calico, OVN-Kubernetes) in every sandbox namespace. Without it, a compromised pod can bypass the supervisor entirely. |

#### K2. Restricted Sidecar Sandbox

- **When:** Cluster admission forbids capabilities on the agent container.
- **Design:** `topology: sidecar`. The agent container runs with `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`. The sidecar owns proxy enforcement and gateway authentication.
- **OpenShift specifics:**
  - Require **OpenShift 4.19+**. RHCOS kernels in 4.16–4.18 (RHEL 9.4 `5.14.0-427`) lack Landlock and fail startup probes.
  - Runs **without** the privileged SCC.
  - Expose the gateway through the **OpenShift 4.22+ Gateway API** with `BackendTLSPolicy` for end-to-end TLS re-encryption. Never disable gateway TLS.

#### K3. Secret Quarantine Namespace

- **Credentials:** OpenShell's `kubernetesSecrets` driver targets a dedicated `openshell-credentials` namespace. Only the Gateway holds a namespace-scoped Role to read Kerberos keytabs, proxy Basic-auth secrets, or API tokens. **Never auto-mount default ServiceAccount tokens** into agent pods.
- **AFS software (C1):** Use private internal registries (OpenShell propagates `image_pull_secrets` into managed workspace namespaces automatically) or read-only CSI volumes backed by SquashFS snapshots.
- **AFS data (C2):** A cluster-hosted **AFS Broker Service**, reachable only through supervisor-evaluated L7/MCP policy.
- **Treadmill (C4):** Treadmill cell APIs and ZooKeeper-backed discovery sit behind an internal mTLS/OIDC **Treadmill API Gateway**. The supervisor exchanges the sandbox identity for a scoped Kerberos/SPNEGO call, so agents can query or submit batch jobs without touching tickets or ZooKeeper ports.

---

### 4. AWS (EKS, EC2, Nitro Sandboxes)

Hardware-enforced microVM isolation inside your own VPC, with no `.metal` instances or third-party sandbox SaaS.

```mermaid
flowchart LR
  subgraph EKS["EKS · Kubernetes 1.36+"]
    subgraph NITRO["A1 · Nitro Sandbox pod"]
      AG["🤖 Agent<br/>placeholder AWS creds"]
    end
    SUP["🛡️ A3 OpenShell Supervisor pod<br/>SigV4 provider, IRSA / Pod Identity"]
    NP{{"🧱 CNI NetworkPolicy<br/>blocks 169.254.169.254<br/>IMDSv2 hop-limit 1"}}
    GPU["🎛️ GPU node group on gVisor<br/>for GPU-dependent agents"]
  end
  ECR["📦 ECR OCI layers<br/>read-only EBS snapshots"]
  KMS["🔑 A2 AWS KMS<br/>attestation vs CI Cedar policy"]
  AWSAPI["☁️ Allowed AWS APIs"]
  PL["🔗 PrivateLink or DX + TGW"]
  AFSB["🔑 A4 AFS-to-AWS Broker<br/>IAM principal to proid"]
  subgraph TRANSIT["Trusted transit subnet"]
    TGI["🔁 Gateway Interceptor / Treadmill Broker"]
  end
  ONP["🗄️ On-prem AFS + Treadmill cells"]
  AWSTM["🖥️ AWS-resident Treadmill cells"]
  AG --> NP
  NP --> SUP
  SUP -->|"re-signed SigV4"| AWSAPI
  AG -.->|"confidential-sandbox attestation"| KMS
  KMS -.->|"decryption keys"| AG
  ECR -.->|"read-only"| AG
  SUP -->|"SigV4 / IAM"| PL
  PL --> AFSB
  AFSB --> ONP
  SUP --> TGI
  TGI --> AWSTM
  TGI --> ONP
  classDef agent fill:#fde8e8,stroke:#d93a3f,color:#5c1012,stroke-width:2px
  classDef trust fill:#dff5f1,stroke:#0e9384,color:#06413a,stroke-width:2px
  classDef ent fill:#e6ecfd,stroke:#3e63dd,color:#14245e,stroke-width:2px
  classDef fence fill:#ffe9d6,stroke:#e8650a,color:#6b2c00,stroke-width:2px
  classDef data fill:#f1e7fb,stroke:#8e4ec6,color:#3b1560,stroke-width:2px
  classDef cloud fill:#e0f1fb,stroke:#0b84c6,color:#073a57,stroke-width:2px
  classDef secret fill:#fdf3d6,stroke:#b78105,color:#4d3600,stroke-width:2px
  class AG,GPU agent
  class SUP,AFSB,TGI trust
  class NP fence
  class ECR data
  class KMS,AWSAPI,PL cloud
  class ONP,AWSTM ent
  style EKS fill:#f6f7f9,stroke:#64748b,stroke-width:2px
  style NITRO fill:#fff6f6,stroke:#d93a3f,stroke-width:2px
  style TRANSIT fill:#f2fbf9,stroke:#0e9384,stroke-width:2px
```

#### A1. Nitro Sandbox Tiering

| Aspect | Design |
| --- | --- |
| Isolation boundary | **AWS Nitro Sandboxes** on EKS (Kubernetes 1.36+; turnkey through **EKS Auto Mode**, or self-managed through **Karpenter 1.14+** with `enclaveOptions` on `EC2NodeClass`). Each opted-in pod runs in its own Nitro lightweight VM with a dedicated kernel (pod memory + 256 MiB overhead). |
| Tier 1: `isolated-sandbox` | Default for untrusted coding and autonomous agents. Protects the host node and neighboring pods. |
| Tier 2: `confidential-sandbox` | High-assurance tier for regulated financial data or proprietary models. The parent node cannot read sandbox memory, and `kubectl exec` is denied (see A2). |
| Known gaps | No **GPU passthrough** and no **live memory snapshots** yet. Pair the sandboxes with `agent-sandbox` warm pools to cut cold starts, and send GPU-dependent agents to a separate EKS GPU node group running gVisor. |

#### A2. Attestation-Gated Key Release

- The `confidential-sandbox` produces cryptographic attestation.
- **AWS KMS** checks it against a **CI-generated Cedar policy** before releasing decryption keys.
- **Result:** Data keys are released only to a measured, policy-approved sandbox.

#### A3. SigV4 Re-Signing Proxy

- The OpenShell Supervisor runs in a standard EKS pod paired with the Nitro workload pod.
- The **AWS SigV4 provider** gives the workload **placeholder** AWS credentials. The supervisor re-signs allowed outbound AWS API calls using IRSA / EKS Pod Identity (C3).
- **Metadata lockdown:** A CNI `NetworkPolicy` blocks direct egress to `169.254.169.254`, plus **IMDSv2 `hop-limit=1`**.

#### A4. PrivateLink AFS / Treadmill Bridge

- **Never** stretch raw AFS Rx/UDP over Direct Connect into EKS workload pods.
- **Immutable packages (C1):** An on-prem publisher pipeline syncs curated `/afs/.../dist` into **Amazon ECR** (OCI layers) or versioned **S3 / EBS snapshot volumes**, mounted read-only.
- **Live AFS (C2):** An **AFS-to-AWS Broker** sits behind **AWS PrivateLink** (or Direct Connect + Transit Gateway). The supervisor authenticates with SigV4/IAM, and the broker maps that IAM principal to an allowlisted Kerberos `proid` and runs scoped AFS operations on-prem.
- **Treadmill hybrid (C4):** Treadmill already supports AWS cells backed by FreeIPA/Kerberos, LDAP, and ZooKeeper inside a VPC. Connect EKS sandboxes to AWS-resident or on-prem cells through a **Gateway Interceptor / Treadmill Broker** in a trusted transit subnet. Never peer agent subnets directly with ZooKeeper or LDAP.

---

---

## Part III: Cross-ecosystem matrix

```mermaid
flowchart TB
  POL["📜 One OpenShell policy bundle<br/>proven in CI"]
  subgraph DRIVERS["Pluggable compute drivers"]
    W["💻 On-Prem Windows<br/>Docker VMM microVM"]
    L["🐧 On-Prem Linux / Treadmill<br/>libkrun or Landlock + seccomp"]
    K["☸️ K8s / OpenShift<br/>Kata or gVisor"]
    A["☁️ AWS<br/>Nitro Sandboxes"]
  end
  subgraph SHARED["Shared identity and data seams"]
    AFSB["🔑 AFS Broker"]
    TB["🔁 Treadmill Identity-Bridging Gateway"]
  end
  POL --> W
  POL --> L
  POL --> K
  POL --> A
  W --> AFSB
  L --> AFSB
  K --> AFSB
  A --> AFSB
  W --> TB
  L --> TB
  K --> TB
  A --> TB
  classDef agent fill:#fde8e8,stroke:#d93a3f,color:#5c1012,stroke-width:2px
  classDef trust fill:#dff5f1,stroke:#0e9384,color:#06413a,stroke-width:2px
  classDef ent fill:#e6ecfd,stroke:#3e63dd,color:#14245e,stroke-width:2px
  classDef fence fill:#ffe9d6,stroke:#e8650a,color:#6b2c00,stroke-width:2px
  classDef data fill:#f1e7fb,stroke:#8e4ec6,color:#3b1560,stroke-width:2px
  classDef cloud fill:#e0f1fb,stroke:#0b84c6,color:#073a57,stroke-width:2px
  classDef secret fill:#fdf3d6,stroke:#b78105,color:#4d3600,stroke-width:2px
  class POL,AFSB,TB trust
  class W,L,K,A cloud
  style DRIVERS fill:#f2f9fd,stroke:#0b84c6,stroke-width:2px
  style SHARED fill:#f2fbf9,stroke:#0e9384,stroke-width:2px
```

| Ecosystem | Isolation plane | Agent control plane | Immutable AFS (`/dist`) delivery | Live AFS and Treadmill integration | Primary guardrail |
| --- | --- | --- | --- | --- | --- |
| **On-Prem Windows** | Docker VMM microVM (`sbx`); native MXC pilot only | `sbx` host proxy; OpenShell `mxc` (non-prod) | Local read-only OCI image; `sbx --clone` | Host SSPI/Kerberos Broker through `sbx` proxy allowlist | Never expose OpenAFS/SMB drives over `virtiofs` |
| **On-Prem Linux / Treadmill** | KVM (`libkrun`/VMM) cell, or Landlock ABI 3+ / seccomp | OpenShell Supervisor as a Treadmill `proid` app | Read-only SquashFS / OCI overlay (PAG stripped) | Supervisor holds `proid` Kerberos; Treadmill firewall is the outer fence | Verify 6.2+ kernel Landlock before non-KVM rollout |
| **On-Prem K8s / OpenShift** | Kata (KVM) or gVisor via `RuntimeClass` | `agent-sandbox` + OpenShell Helm (`managed`/`operator` workspaces) | Internal OCI registry (`image_pull_secrets`) / read-only CSI | Keytabs isolated in `openshell-credentials`; Treadmill API Gateway | Mandatory CNI `NetworkPolicy`; OpenShift 4.19+ |
| **AWS (EKS / EC2)** | Nitro Sandboxes (`isolated-sandbox` / `confidential-sandbox`) | OpenShell Supervisor + SigV4 provider + `agent-sandbox` | Async sync to ECR OCI layers / read-only EBS snapshots | PrivateLink/Direct Connect broker bridging IAM SigV4 to Kerberos `proid` | K8s 1.36+; route GPU off Nitro; block IMDS |

---

## Part IV: Choosing a pattern

| If the agent… | Prefer |
| --- | --- |
| Runs Linux-native code on a Windows desktop | W1 |
| Must run MSVC/.NET/COM natively | W2, pilot rings only |
| Is high-risk or autonomous on-prem | L1 or K1 (Kata) |
| Needs maximum density on modern kernels without KVM | L2 or K1 (gVisor) |
| Runs under restricted SCC / no capabilities | K2 |
| Touches regulated data or proprietary models on AWS | A1 `confidential-sandbox` + A2 |
| Needs GPU on AWS | A1 gap: GPU node group on gVisor |

---

## Part V: Anti-patterns

| Anti-pattern | Why it fails | Use instead |
| --- | --- | --- |
| Mounting live `/afs` over `virtiofs`/FUSE | Puts AFS authority and path-traversal surface inside the sandbox | C1 + C2 |
| Passing `KRB5CCNAME` or keytabs into the workload | Exfiltratable long-lived identity | C3 + C4 |
| Supervisor proxy with no outer fence | Workload bypasses the proxy with direct egress | C5 |
| Auto-mounted default ServiceAccount tokens | Gives ambient cluster identity to the agent | K3 |
| Reaching real `169.254.169.254` from a pod | Cloud credential theft | A3 + C5 |
| Peering agent subnets with ZooKeeper/LDAP | Direct path to the enterprise control plane | C4 broker in a transit subnet |
| Running native MXC in production | Not qualified; no metadata emulator | W1, or W2 in pilot rings only |
| Non-KVM rollout on RHEL 9.4 / OpenShift < 4.19 | No Landlock; admission fails | Kernel 6.2+ / OpenShift 4.19+ |

---

## Verify before relying

Several specifics here are version-, date- or identifier-bound. Confirm them against vendor documentation before you build on them:

- Docker Desktop / Docker VMM GA version on Windows x86-64, and the virtio-fs CVE identifier cited for `--clone` mode
- OpenShell `mxc` qualification status, and `openshell-prover`
- AWS Nitro Sandboxes: Kubernetes 1.36+, Karpenter 1.14+, `enclaveOptions`, 256 MiB overhead, GPU/snapshot gaps
- OpenShift 4.19 (Landlock) and 4.22 (Gateway API `BackendTLSPolicy`) version floors

---

## Bottom line

Standardize three things: the **AFS Broker**, the **Treadmill Identity-Bridging Gateway**, and the **OpenShell policy bundle**. Then platform differences come down to a pluggable compute-driver choice. An agent and its policy can move from a Windows `sbx` workstation to a Treadmill/OpenShift cell or an AWS Nitro cluster without redesigning identity or data boundaries.
