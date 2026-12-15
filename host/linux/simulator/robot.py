"""Event-confirmed differential-drive simulation of approved output only.
Pose advances to fresh publication generation times; never extrapolate through a
pending stop. This is a simulation timeline, not physical actuator dynamics.
"""

import json
import math
import re
import time


class Robot:
    def __init__(self, timeout=0.15):
        if not math.isfinite(timeout) or timeout <= 0 or timeout > 0.15:
            raise ValueError('watchdog must be positive and at most 150 ms')
        self.timeout_ns = int(timeout * 1_000_000_000)
        self.x = self.y = self.theta = 0.0
        self.linear = self.angular = 0.0
        self.session = None
        self.start_ns = self.generated_ns = None
        self.publication = 0
        self.link_latched = False
        self.watchdog_stopped = True
        self.armed = False

    def bind_session(self, session, started_ns):
        """Explicit supervisor operation on restart, never taken from wire data.
        Owner must launch a new runtime with a new random session. Pose is retained.
        """
        if (
            not isinstance(session, str)
            or not re.fullmatch('[0-9a-f]{32}', session)
            or session == self.session
            or type(started_ns) is not int
            or started_ns < 0
            or started_ns > time.monotonic_ns()
        ):
            raise ValueError('invalid new runtime binding')
        self.session = session
        self.start_ns = started_ns
        self.generated_ns = None
        self.publication = 0
        self.link_latched = False
        self.armed = False
        self.linear = self.angular = 0.0
        self.watchdog_stopped = True

    def transport_fault(self):
        """Latch downstream stop until an explicit new runtime binding."""
        self.linear = self.angular = 0.0
        self.watchdog_stopped = True
        self.link_latched = True

    def _expire(self, now):
        baseline = self.generated_ns if self.generated_ns is not None else self.start_ns
        if baseline is not None and (now < baseline or now - baseline >= self.timeout_ns):
            self.transport_fault()

    def receive(self, line, received_at=None):
        """Validate publication provenance/order/age; received_at is ignored.
        Freshness is exclusively generated_ns in the bound same-host clock domain.
        """
        now = time.monotonic_ns()
        self._expire(now)
        try:
            o = json.loads(line)
            stamp, publication = o['generated_ns'], o['publication']
            v, w = o['linear'], o['angular']
            if (
                self.session is None
                or self.link_latched
                or type(o['version']) is not int
                or o['version'] != 2
                or o['session'] != self.session
                or type(stamp) is not int
                or stamp < self.start_ns
                or stamp > now
                or now - stamp >= self.timeout_ns
                or (self.generated_ns is not None and stamp < self.generated_ns)
                or type(publication) is not int
                or not self.publication < publication <= 2**64 - 1
                or type(o['sequence']) is not int
                or not 0 <= o['sequence'] <= 2**64 - 1
                or o['state'] not in ('ready', 'stopped')
                or not isinstance(o['fault'], str)
                or (o['state'] == 'ready' and o['fault'] != 'None')
                or (o['state'] == 'stopped' and o['fault'] == 'None')
                or type(v) not in (int, float)
                or type(w) not in (int, float)
                or not math.isfinite(v)
                or not math.isfinite(w)
                or (o['state'] == 'stopped' and (v != 0 or w != 0))
                or (not self.armed and (o['state'] != 'ready' or v != 0 or w != 0))
            ):
                raise ValueError('invalid, expired or replayed publication')
        except (ValueError, KeyError, TypeError, OverflowError):
            self.transport_fault()
            return False
        # Only confirmed ordered generation intervals contribute displacement.
        # step() never speculates beyond this point, so queued stop cannot require
        # rewinding pose or extend earlier movement through its delivery time.
        if self.generated_ns is not None:
            dt = (stamp - self.generated_ns) / 1_000_000_000
            self.x += self.linear * math.cos(self.theta) * dt
            self.y += self.linear * math.sin(self.theta) * dt
            self.theta += self.angular * dt
        self.linear, self.angular = v, w
        self.generated_ns, self.publication = stamp, publication
        self.watchdog_stopped = False
        self.armed = True
        return True

    def receive_qnx(self, output):
        """Apply only an authenticated output accepted for a live Linux query.

        QNX and Linux monotonic clocks are unrelated. The QNX link verifies the
        HMAC, one-use query token and Linux-local deadline, then supplies the
        local socket receipt instant as the simulator event time. No QNX stamp
        crosses this boundary and this method independently preserves the
        simulator's session/publication/watchdog checks.
        """
        fields = (
            'session',
            'query_sequence',
            'publication',
            'accepted_sequence',
            'state',
            'fault',
            'linear',
            'angular',
            'received_ns',
        )
        if any(not hasattr(output, name) for name in fields):
            self.transport_fault()
            return False
        try:
            envelope = {
                'version': 2,
                'session': output.session,
                'publication': output.publication,
                'generated_ns': output.received_ns,
                'sequence': output.accepted_sequence,
                'state': output.state,
                'fault': output.fault,
                'linear': output.linear,
                'angular': output.angular,
            }
            line = json.dumps(envelope, separators=(',', ':'), allow_nan=False)
        except (TypeError, ValueError, OverflowError):
            self.transport_fault()
            return False
        return self.receive(line)

    def step(self):
        """Independent wall-time expiry; no speculative position integration."""
        self._expire(time.monotonic_ns())
        return self.x, self.y, self.theta
