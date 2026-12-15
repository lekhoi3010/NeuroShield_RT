# QNX SDP 8.0 and QEMU

The documented target is QNX Neutrino 8.0.0 x86-64 in QEMU on a Linux host. Prepare a legitimately obtained QNX SDP 8.0 install with both Bash and Fish environment scripts, a compatible official QEMU image with `output/ifs.bin` and `output/disk-qemu`, CMake 3.20+, Bash, Fish, Python 3, `qemu-system-x86_64` and `qemu-img`. Keep the SDK, guest image, guest login and licenses in your own environment. The toolchain uses `qcc` with `gcc_ntox86_64` for C and `q++` with `gcc_ntox86_64_gpp` for C++. See the [toolchain file](../QNX/platform/qnx-x86_64.cmake) and [target definitions](../QNX/CMakeLists.txt).

## Existing stationary diagnostic workflow

The original project verified this serial-only TCG workflow. The repository preparation was cross-built with QNX SDP 8.0. The resulting binaries have no recorded guest execution in this preparation. Use the same environment paths in both host terminals and run commands from the candidate root. Replace the example paths before use. Use a new state directory and external build directory on a user account without the optional installed NeuroShield systemd user unit. The launch helper refuses direct TCG startup when that unit owns the guest lifecycle.

```bash
export QNX_SDP_ROOT=/path/to/qnx800
export QNX_IMAGE_DIR=/path/to/qemu-image-directory
export QNX_DEV_STATE=/path/to/new-external-qnx-state
export NEUROSHIELD_QNX_BUILD_DIR=/path/to/new-external-qnx-build
```

Terminal A:

```bash
./QNX/tools/start-dev.fish --serial-only --tcg --foreground
```

Terminal B:

```bash
./QNX/tools/check-dev.fish --login
./QNX/tools/build.sh
./QNX/tools/deploy.sh
./QNX/tools/run-tests.sh
./QNX/tools/check-dev.fish --serial-only --tcg
./QNX/tools/stop-dev.fish
```

Use the official guest login when prompted. The scripts use a qcow2 overlay and a serial channel to authenticate, transfer and verify artifacts. Target tests run in the identified guest. Inspect guest identity, target exit statuses, and runtime smoke output under the state directory. The TCG route exercises the diagnostic path without a guest non-loopback address. The historical bridged configuration used KVM and a libvirt bridge, with addresses discovered at runtime.

## Simulation transport build

[The existing build script](../QNX/tools/build-simulation.sh) configures the same QNX project with `NEUROSHIELD_BUILD_SIMULATION=ON`, producing `neuroshield_qnx_simulation_transport` in the script's separate build tree. It records sources and artifact identity. Its directory guard restricts `NEUROSHIELD_SIM_BUILD_DIR` to the phase2b build tree under the user's cache. Use a fresh path within that tree:

```bash
export NEUROSHIELD_SIM_BUILD_DIR="$HOME/.cache/neuroshield-build/phase2b/hackathon-build"
./QNX/tools/build-simulation.sh
```

The simulation artifact requires the owner-controlled session and simulation gates implemented by the runtime and host tools. The public-facing demonstration path for historical simulation is [local recording playback](DASHBOARD.md). The stationary guest recipe above is the target execution check.
