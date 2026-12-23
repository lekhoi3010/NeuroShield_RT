# NeuroShield RT | Stopping a robot vacuum before it moves

## Drawerrr AI Mobility Safety Challenge

A vacuum requests a valid forward movement. Its primary observation says the path is clear, but a second synthetic observation reports a person. Can a supervisor prevent the very first movement and leave the decision with a human?

We replayed identical inputs through two instances of the same C++ SafetyCore. During four 100 ms steps the baseline advanced **20 mm**. The protected simulation advanced **0 mm**. The supervisor blocked motion before asking for help, rejected an unsafe resume request and stayed stopped when the path cleared. Explicit authorization returned it to READY at zero. Only a fresh, checked command produced 5 mm of movement.

[Watch the 90-second comparison](demo.mp4) · [Replay instructions](README.md) · [Paired measurements](replay.csv)

The video visualizes scripted human inputs. Reviewers can exercise takeover in a terminal. The observations, timing and motion are synthetic. This Linux demonstration makes no claim about physical sensing, braking, QNX execution or certification.
