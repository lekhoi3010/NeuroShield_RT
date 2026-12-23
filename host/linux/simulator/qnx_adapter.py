"""Direct, bounded QNX-output adapter for the differential-drive simulator."""

import json
from pathlib import Path
import select
import time

from controller.qnx_link import QnxLink


class QnxSimulatorAdapter:
    """Own the UDP socket and apply each verified QNX result immediately.

    There is no Python output queue and no controller-to-robot bypass. The
    existing Robot owns a separate 150 ms watchdog and event-confirmed pose.
    """

    QUERY_PERIOD_NS = 50_000_000

    def __init__(
        self,
        host_ip,
        guest_ip,
        guest_port,
        session,
        key_path,
        sample_after_challenge,
        robot,
        *,
        host_port=0,
    ):
        self.robot = robot
        self.link = QnxLink.connect(
            host_ip,
            host_port,
            guest_ip,
            guest_port,
            session,
            key_path,
            sample_after_challenge,
            robot,
        )
        self.next_query_ns = 0
        self.last_fault = 'None'

    @classmethod
    def from_config(cls, config_path, sample_after_challenge, robot):
        config = json.loads(Path(config_path).read_text())
        required = ('host_ip', 'guest_ip', 'guest_port', 'session', 'key_file')
        if any(name not in config for name in required):
            raise ValueError(
                'QNX config requires host_ip, guest_ip, guest_port, session and key_file'
            )
        return cls(
            config['host_ip'],
            config['guest_ip'],
            int(config['guest_port']),
            config['session'],
            config['key_file'],
            sample_after_challenge,
            robot,
            host_port=int(config.get('host_port', 0)),
        )

    def step(self, timeout=0.0):
        """Pump once on the simulator owner thread and return the current pose."""
        now = time.monotonic_ns()
        if not self.link.check_deadline(now):
            return self.robot.step()
        if self.link.pending is None and now >= self.next_query_ns:
            self.link.issue_query()
            self.next_query_ns = now + self.QUERY_PERIOD_NS
        if timeout > 0 and not self.link.latched:
            select.select([self.link.sock], [], [], min(timeout, 0.01))
        if not self.link.latched:
            output = self.link.receive_one()
            if output is not None:
                self.last_fault = output.fault
        return self.robot.step()

    def close(self):
        self.link.close()
