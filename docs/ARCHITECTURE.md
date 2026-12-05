# Architecture and QNX contribution

```mermaid
flowchart LR
  subgraph Linux host
    C[Controller and UDP client]
    G[Output validator and simulation gate]
    W[Downstream watchdog]
    S[In-memory simulator]
    C -->|Matching response| G
    G -->|Checked output or protective zero| S
    G -->|Fresh approved output renews deadline| W
    W -->|Missing approval at deadline forces zero| S
    S --> T[Recorded telemetry]
  end
  subgraph QNX 8.0 x86-64 guest
    Q[UDP runtime and authentication]
    A[QNX adapter and SafetyCore]
    Q -->|Validated request| A
    A -->|Evaluation result| Q
  end
  C -->|Motion request| Q
  Q -->|Authenticated output via relay| C
  T -->|Existing recording| D[Offline Qt dashboard]
```

- [QNX toolchain](../QNX/platform/qnx-x86_64.cmake) and [CMake](../QNX/CMakeLists.txt) target QNX x86-64 and link the target socket and crypto libraries. [Diagnostic entry point](../QNX/runtime/main.cpp) provides the inhibited baseline.
- [Cross-OS runtime](../QNX/runtime/cross_os_runtime.cpp) runs the guest UDP service and uses `clock_gettime(CLOCK_MONOTONIC)` for its local timing. [Protocol](../QNX/runtime/cross_os_protocol.cpp) encodes and authenticates frames. [Adapter](../QNX/runtime/adapter.cpp) evaluates through [SafetyCore](../safety.cpp) and applies the target's output policy. [Simulation policy](../QNX/runtime/simulation_policy.cpp) restricts the opt-in simulation artifact.
- [Linux QNX link](../GenHacks/linux/controller/qnx_link.py) matches and checks replies. [Simulator adapter](../GenHacks/linux/simulator/qnx_adapter.py) and [robot](../GenHacks/linux/simulator/robot.py) apply the checked output or latch zero through the host fault path. The [controlled runner](../QNX/tools/controlled-simulation.py) records the distinct downstream watchdog outcome. [Qt dashboard](../GenHacks/linux/monitoring/amr_dashboard.py) displays recorded state, events and analysis.
- Overspeed demonstrates a QNX-authenticated protective rejection. Communication Loss demonstrates a Linux downstream watchdog stop after an actual response was dropped. The QNX moving watchdog remains UNVERIFIED.
