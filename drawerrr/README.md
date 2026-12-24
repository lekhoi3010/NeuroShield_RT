# Drawerrr submission — NeuroShield RT vacuum supervisor

A simulated vacuum requests forward motion while its primary sensor misses a person.
A second synthetic observation triggers a stop before the first movement and hands
the decision to a human. The operator can hold the stop or authorize recovery
after both observations report fresh clearance. The same command trace runs
through the original C++ SafetyCore alone and with this additional policy.

## Replay from the repository root

Use Linux, a C++17 compiler and Python 3 for tests.

```sh
sh drawerrr/run.sh | tee /tmp/vacuum.csv
diff drawerrr/replay.csv /tmp/vacuum.csv
sh drawerrr/run.sh --test
sh drawerrr/run.sh --operator
```

Enter one command per line. Try `person`, `wait`, `take`, `resume`, `clear`,
`resume`, `wait`, then `quit`. The first resume is denied. The second
rearms at zero. Each line advances one 100 ms step with a new 0.05 m/s
request. Waiting at the prompt freezes simulated time. Use `wait` to retain
the current scene. Scene inputs also include `obstacle`, `unknown` and `stale`.
Redirect stdout to save CSV. The alert appears as HUMAN_REQUIRED after
the immediate PROTECTIVE_STOP. Entering `take` transfers supervisory authority
and applies zero velocity, including from AUTONOMOUS and READY. A clear
`resume` is still required before a later step can move.

## Reading replay.csv

Both runs start with a stationary command at time zero. Each row gives decision
time and position after applying that velocity for the following 100 ms.
Baseline ignores intervention inputs and environmental evidence. During the
first four person frames it advances 20 mm while protected motion stays at zero.
At 600 ms recovery consumes the request sequence at zero. At 700 ms a new
request moves 5 mm. An obstacle then stops the protected path again.
The tests also exercise 600 unattended wait steps after clearance.

The independent field is supplied separately in a script. Both channels are
synthetic and refreshed each step unless marked stale (maximum age at least
100 ms, a demo choice). The same console can inject scenes and authorize
recovery. This demonstrates policy logic only. There is no physical vacuum,
perception validation, authenticated operator, restart persistence, braking
model, QNX execution or real-time guarantee in this standalone harness.

## Evidence for Drawerrr judges

[90-second captioned replay](demo.mp4) · [Submission text](SUBMISSION.md) · [Raw CSV](replay.csv)

The silent video plots the CSV at a slower pace. Operator actions are scripted in the video. The terminal accepts live input. The horizontal scale stays fixed at 0–70 mm.

| Video time | Trace steps | Evidence |
|---|---|---|
| 00:00–00:22 | 1–2 | Missed person, immediate stop, no response |
| 00:22–00:45 | 3–4 | Takeover and denied resume. Four steps × 0.1 s × 50 mm/s give 20 mm for baseline and 0 mm protected |
| 00:45–01:00 | 5–6 | Clearance alone holds. Authorized recovery consumes sequence 7 at zero |
| 01:00–01:07 | 7 | Fresh sequence 8 moves 5 mm |
| 01:07–01:30 | 8–14 | Obstacle, stale and unknown observations. Final totals are 70 mm and 5 mm |

### Verification and safety review

The ZIP comment records the full Git commit used to build the package. Run
`unzip -z NeuroShield-Drawerrr.zip` to read it or `git rev-parse HEAD` in a Git
checkout of the release. The video footer identifies the original replay
implementation, 40533af. The release replay reproduces that CSV byte for byte.
Run the Linux suite from the repository root.

```sh
build_dir=$(mktemp -d)
cmake -S . -B "$build_dir" -DCMAKE_BUILD_TYPE=Debug
cmake --build "$build_dir" --parallel 2
PYTHONDONTWRITEBYTECODE=1 ctest --test-dir "$build_dir" --output-on-failure
```

In [the supervisor](vacuum.cpp), both observations must be clear and below the
age limit before a motion request reaches [SafetyCore](../safety.cpp). A stop
clears core velocities before position integration. PROTECTIVE_STOP is a
transition within the same step. Recovery requires HUMAN_CONTROL, current
clearance, and finite motion intent within the velocity limit. READY checks
the next frame again. Duplicate, regressing, and unrepresentable ticks stop
the simulation output in every state.

A shared false-clear reading can still permit motion. The fixture supplies age directly and generates fresh command sequences internally. It cannot establish actual sensor independence, operator identity, response latency or physical stopping distance. This package exercises the portable core directly and excludes the gateway and QNX runtime from its comparisons.
