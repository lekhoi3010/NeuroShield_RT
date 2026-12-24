# NeuroShield RT engineering demo review

**PASS — verified standalone video.** The walkthrough uses the local source commit `4169fb1355a965e4c90cc9541e2e50e3a639584f` on `drawerrr-vacuum`. The public repository URL on the closing frame identifies the project. The local revision was not pushed.

| File | Playback |
|---|---|
| [NeuroShield_Drawerrr_Engineering_Demo.mp4](NeuroShield_Drawerrr_Engineering_Demo.mp4) | 90.000 seconds, 1280 × 720, 30 fps, H.264 in MP4, silent |

SHA-256 `3b82ae6304e94cc62112f9a5dcca6853d14e64391ee2b7a03f645ecab9b3f744`

## Evidence by scene

| Time | What appears on screen | Evidence |
|---|---|---|
| 00:00–00:12 | Top-down schematic of a vacuum and a person. A valid 0.050 m/s request meets conflicting observations. | Illustrated from the first frame of [the replay fixture](../drawerrr/replay.csv). The illustration is labeled synthetic. |
| 00:12–00:30 | One displacement chart compares the first four hazardous steps. | The two modes received matching inputs. The baseline accumulated 20 mm and the protected mode 0 mm. Every chart point is from the corresponding CSV row, with both positions seeded at zero. |
| 00:30–00:55 | Recorded terminal as the path check stops motion, an operator takes over, a resume request is denied, and clearance alone holds the stop. | Actual xterm captures of `sh drawerrr/run.sh --operator`, using scripted inputs `person`, `take`, `resume`, and `clear`. The output shows the simulated transition through `PROTECTIVE_STOP` to `HUMAN_REQUIRED`, then stationary `HUMAN_CONTROL`. |
| 00:55–01:10 | Explicit authorization returns the controller to `READY` at zero. A fresh command then moves 5 mm. | The same operator session, with `resume` then `wait`. This run rearms on sequence 6 and moves on sequence 7. The bundled replay has one extra wait during the initial hazard, so it rearms on sequence 7 and moves on sequence 8. |
| 01:10–01:25 | Terminal excerpts show Linux CTest, vacuum tests, and replay comparison. | Fresh Debug build and actual command output from the exported commit. Linux 38/38, vacuum 8/8, and two fresh executions identical to each other and to the committed CSV. |
| 01:25–01:30 | Project name, public GitHub repository and simulation disclaimer. | Repository URL from the configured Git remote. Closing caption states the simulation and certification limits. |

## Editorial and technical checks

- The old per-frame cards give way to a schematic, one chart, and a continuous terminal session shown through held screen captures. English captions explain the current decision. Operator keystrokes are scripted and disclosed on screen. The application output was captured from xterm rather than recreated.
- Independently integrated all replay rows at 100 ms per step. Hazardous-interval displacement was 20 mm baseline and 0 mm protected. Full-trace totals were 70 mm and 5 mm. The recorded console rows matched a second execution with the same operator inputs.
- Checked actual decoded video frames for legibility and correspondence with the edit. The screen captures show the project CLI and relative test paths. The only public identifier included is the requested repository URL. No credentials, private workstation paths, personal desktop content, or audio were included.
- The original [demo.mp4](../drawerrr/demo.mp4), source, CSV and release ZIP were preserved. This edit is a separate deliverable and was not added to the frozen ZIP.
