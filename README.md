# NeuroShield RT

**Drawerrr AI Mobility Safety Challenge** · [Vacuum demonstration](drawerrr/README.md) · [90-second video](drawerrr/demo.mp4) · [Submission](drawerrr/SUBMISSION.md)

The standalone Linux replay compares 20 mm against 0 mm of simulated movement during a missed-person event. The original project overview follows.

NeuroShield RT evaluates motion requests for an in-memory robot simulator. Linux sends requests to an authenticated C++ service in a QNX 8.0 x86-64 guest. The simulator applies checked outputs and has a separate Linux downstream watchdog. The desktop Qt dashboard displays recorded requests, approved outputs, applied values and safety events.

- [QNX SDP 8.0 and QEMU build and run](docs/QNX.md) describes the stationary target diagnostic and opt-in simulation target build.
- [Architecture and implementation](docs/ARCHITECTURE.md) traces the two safety paths.
- [Dashboard installation and recording playback](docs/DASHBOARD.md) uses recordings supplied by the operator.
- [Source provenance](docs/PROVENANCE.md) describes the origin of this source snapshot.

## Linux build and core verification

Use CMake 3.20+, a C++17 compiler, Bash and Python 3.10+. From the repository root, choose an external build directory:

```bash
build_dir="$(mktemp -d)"
cmake -S . -B "$build_dir" -DCMAKE_BUILD_TYPE=Debug
cmake --build "$build_dir" --parallel 2
PYTHONDONTWRITEBYTECODE=1 ctest --test-dir "$build_dir" --output-on-failure
```

The full suite includes local subprocess and IPC integration checks. In an environment that restricts IPC, use `ctest --test-dir "$build_dir" -R '^(core_|timing_|simulator_timing)'` for portable core and simulator timing tests. The Linux gateway builds from the root CMake project. QNX and optional host transport targets are defined in [QNX/CMakeLists.txt](QNX/CMakeLists.txt).

The portable core validates command limits, freshness and controller sequence. Rejected commands latch a protective stop with zero effective output and require explicit recovery. The Linux simulator independently checks the publication age, order and session.

You can also run `NEUROSHIELD_BUILD_DIR="$build_dir" ./test.sh` to configure, build and test out of tree.

## Run the Linux simulation

After the Linux build, run these examples from the repository root. The normal scenario prints a CSV trajectory and can write an SVG to a path you choose.

```bash
python3 host/linux/simulator/demo.py --gateway "$build_dir/neuroshield_gateway" --scenario normal --svg /tmp/neuroshield-trajectory.svg
python3 host/linux/simulator/demo.py --gateway "$build_dir/neuroshield_gateway" --scenario linear_overspeed
python3 host/linux/simulator/demo.py --gateway "$build_dir/neuroshield_gateway" --scenario runtime_loss
```

The Linux gateway examples exercise the native Linux path. The [QNX guide](docs/QNX.md) covers target build and stationary diagnostics. The original project verified QNX 8.0 execution in QEMU. The source was tested on Linux and cross-built for QNX 8.0. Execution of the renamed revision on QNX remains unverified.

## Limits

The QNX guest and simulator are development environments. The demonstrated watchdog paths have different owners: QNX can reject a received request and Linux can stop the simulator when approval fails to arrive. Moving QNX watchdog intervention remains unverified. This project presents simulation behavior without a hardware braking or safety-certification claim.
