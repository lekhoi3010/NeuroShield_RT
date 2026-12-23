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
the immediate PROTECTIVE_STOP. Only take transfers supervisory authority.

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

At implementation commit 40533af, a clean Linux Debug build passed 38/38 CTest cases. The separate vacuum suite passed 6/6 and fresh replay output matched the committed CSV byte for byte. For the Linux suite run these commands from the repository root.

```sh
build_dir=$(mktemp -d)
cmake -S . -B "$build_dir" -DCMAKE_BUILD_TYPE=Debug
cmake --build "$build_dir" --parallel 2
PYTHONDONTWRITEBYTECODE=1 ctest --test-dir "$build_dir" --output-on-failure
```

Review of [the supervisor](vacuum.cpp) and [SafetyCore](../safety.cpp) found no critical bypass in this single-process trace. Only two clear observations below the age limit permit evaluation. The stop clears core velocities before position integration. PROTECTIVE_STOP is a transition within the same step. The latch persists through takeover. Authorization requires HUMAN_CONTROL and current clearance. READY checks the next frame again.

A shared false-clear reading can still permit motion. The fixture supplies age directly and generates fresh command sequences internally. It cannot establish actual sensor independence, operator identity, response latency or physical stopping distance. This package exercises the portable core directly and excludes the gateway and QNX runtime from its comparisons.
