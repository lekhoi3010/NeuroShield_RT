# NeuroShield RT

Runtime command protection for AI-driven Autonomous Mobile Robot simulations. A portable C++ safety core validates motion, freshness and controller sequence; rejected commands latch protective stop with zero effective output. Recovery is explicit. Linux simulation independently checks runtime publication age, order and session identity.

The repository has three logical areas:

| Area | Contents |
|---|---|
| Project root | Canonical safety.hpp/safety.cpp, CMake/test.sh and common product/architecture/protocol documents |
| [QNX](QNX/README.md) | QNX 8.0 development workflow and diagnostic cross-OS runtime integration |
| [GenHacks](GenHacks/README.md) | Linux gateway/controller/simulator, portable core and integration tests, competition submission and historical evidence |

## Build and test

Requires Linux, a C++17 compiler, CMake >=3.20, Python >=3.10, Bash and standard coreutils. No external Python packages. From the repository root:

```sh
NEUROSHIELD_BUILD_DIR=/tmp/neuroshield-rt-linux ./test.sh
```

The script works from any invoking working directory when called by absolute path. Its default build directory is external, derived from the checkout path and printed at startup; NEUROSHIELD_BUILD_DIR can select another external directory. In-source builds are rejected. Equivalent manual commands:

```sh
cmake -S . -B /tmp/neuroshield-rt-linux -DCMAKE_BUILD_TYPE=Debug
cmake --build /tmp/neuroshield-rt-linux --parallel 2
ctest --test-dir /tmp/neuroshield-rt-linux --output-on-failure
```

## Run the Linux simulation

After the build above, from the repository root:

```sh
python3 GenHacks/linux/simulator/demo.py --gateway /tmp/neuroshield-rt-linux/neuroshield_gateway --scenario normal --svg /tmp/neuroshield-trajectory.svg
python3 GenHacks/linux/simulator/demo.py --gateway /tmp/neuroshield-rt-linux/neuroshield_gateway --scenario linear_overspeed
python3 GenHacks/linux/simulator/demo.py --gateway /tmp/neuroshield-rt-linux/neuroshield_gateway --scenario runtime_loss
```

The normal demo emits a CSV trajectory and optional SVG. Fault demos show protective stop or independent runtime-loss watchdog. [Linux demonstration instructions](GenHacks/docs/DEMO.md) include delayed-reader and delayed-stop regressions.

## Current implementation and limits

Functional Linux components: the single root C++ validator/state machine; dual receipt/evaluation acceleration checks; latched stop and owner recovery channel; bounded publication transport; session/order/generation-time checks; event-confirmed differential-drive simulator and independent 150 ms watchdog. The original 38 CTest entries remain registered. [Current verification status](VERIFICATION_STATUS.md) and [restructure report](RESTRUCTURE_REPORT.md) record actual fresh results.

QNX cross-compilation is verified with installed SDP 8.0 / GCC 12.2.0: C/C++17 bootstrap, canonical core, portable test executables and the zero-only diagnostic runtime build successfully. Actual QNX 8.0.0 serial deployment/execution passes 40 target checks plus a local runtime smoke. The authenticated cross-OS challenge protocol and Linux consumer pass isolated tests, and the bridged Linux-host↔QNX-guest stationary/zero-output smoke passes. Nonzero motion remains inhibited pending adverse bridge testing and trust review. [QNX daily workflow](QNX/START_HERE.md), [current implementation report](QNX/docs/CROSS_OS_IMPLEMENTATION_REPORT.md), and [test results](QNX/docs/CROSS_OS_TEST_RESULTS.md) record verified status. No hardware safety, certification or hard real-time guarantee is claimed. Linux development remains independent of QNX licensing.

## Documents and history

Common documents: [PRD](PRD.md), [architecture](SYSTEM_ARCHITECTURE.md), [protocol](COMMUNICATION_PROTOCOL.md), [roadmap](DEVELOPMENT_ROADMAP.md), [decisions](DECISIONS.md), [protocol type ownership](PROTOCOL_TYPES.md).

Historical audits and evidence: [Phase G](GenHacks/docs/audits/PHASE_G_CODE_AUDIT.md), [Phase H](GenHacks/docs/audits/PHASE_H_REMEDIATION_REPORT.md), [earlier rebuild history](GenHacks/docs/history/rebuild/REBUILD_REPORT.md), [ChatGPT resources](GenHacks/docs/history/chatgpt_project_resources/INDEX.md), [Phase 0 README](QNX/docs/history/README_PHASE0.md). Historical files are preserved byte-for-byte; their embedded old paths are not current instructions. [Path migration map](PATH_MIGRATION_MAP.md) resolves old locations and documents intentionally unchanged historical references. Checksummed archives and the pre-restructure snapshot are under GenHacks/docs/archive/.
# NeuroShield_RT
# NeuroShield_RT
