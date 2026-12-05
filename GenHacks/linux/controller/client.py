"""Bounded local transport. This owner holds the separate recovery descriptor.
Hand command producers only send(); recovery health/ack remain owner assertions.
"""
import os
import queue
import secrets
import subprocess
import threading
import time


class Gateway:
    QUEUE_CAPACITY = 64
    DRAIN_BUDGET = 8
    MAX_OUTPUT_BYTES = 1024

    def __init__(self, executable):
        self.session = secrets.token_hex(16)
        self.started_ns = time.monotonic_ns()
        read_fd, self._control_fd = os.pipe()
        env = dict(os.environ, NEUROSHIELD_SESSION=self.session,
                   NEUROSHIELD_CONTROL_FD=str(read_fd))
        try:
            self.process = subprocess.Popen([executable], stdin=subprocess.PIPE,
                                            stdout=subprocess.PIPE, text=True,
                                            encoding='ascii', bufsize=1,
                                            env=env, pass_fds=(read_fd,))
        except BaseException:
            os.close(self._control_fd)
            raise
        finally:
            os.close(read_fd)
        os.set_blocking(self._control_fd, False)
        os.set_blocking(self.process.stdin.fileno(), False)
        self.outputs = queue.Queue(maxsize=self.QUEUE_CAPACITY)
        self.reader_failed = threading.Event()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            while True:
                line = self.process.stdout.readline(self.MAX_OUTPUT_BYTES + 1)
                if not line:
                    return  # EOF leaves expiry to the robot's own watchdog.
                if len(line) > self.MAX_OUTPUT_BYTES or not line.endswith('\n'):
                    self.reader_failed.set()
                    return
                try:
                    self.outputs.put_nowait(line)
                except queue.Full:
                    self.reader_failed.set()  # no dropping stop/move events
                    return
        except (OSError, UnicodeError, ValueError):
            self.reader_failed.set()

    def _write(self, fd, packet):
        data = (packet + '\n').encode('ascii')
        if len(data) > 257:
            raise ValueError('input record exceeds 256 bytes')
        try:
            if os.write(fd, data) != len(data):
                raise OSError('short atomic pipe write')
        except OSError:
            self.reader_failed.set()
            raise

    def send(self, packet):
        """Command-only writer; RECOVER on this channel is rejected by gateway."""
        self._write(self.process.stdin.fileno(), packet)

    def recover(self, sequence, *, acknowledge, healthy):
        """Trusted supervisor only: these booleans are not health measurements."""
        if type(acknowledge) is not bool or type(healthy) is not bool:
            raise ValueError('explicit boolean owner assertions required')
        self._write(self._control_fd,
                    f'RECOVER 1 {sequence} 0 0 {int(acknowledge)} {int(healthy)}')

    def drain(self, robot=None):
        if robot is not None and robot.session is None:
            robot.bind_session(self.session, self.started_ns)
        if self.reader_failed.is_set():
            if robot is not None:
                robot.transport_fault()
            return []
        result = []
        for _ in range(self.DRAIN_BUDGET):
            try:
                line = self.outputs.get_nowait()
            except queue.Empty:
                break
            if robot is not None:
                robot.receive(line)
            result.append(line)
        # Catch a concurrent overflow rather than leave motion active this turn.
        if self.reader_failed.is_set() and robot is not None:
            robot.transport_fault()
        return result

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
        self.process.wait(timeout=2)
        self.reader.join(timeout=2)
        if self.reader.is_alive():
            raise RuntimeError('reader did not terminate')
        if self._control_fd is not None:
            os.close(self._control_fd)
            self._control_fd = None
        self.process.stdin.close()
        self.process.stdout.close()
