"""Headless, lightweight CSV trajectory and observable fault demonstration."""

import argparse
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller.client import Gateway
from controller.simulated_source import SimulatedControllerSource
from fault_injection.scenarios import PACKETS
from simulator.qnx_adapter import QnxSimulatorAdapter
from simulator.robot import Robot


def main():
    p = argparse.ArgumentParser()
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--gateway', help='existing same-host Linux gateway')
    mode.add_argument(
        '--qnx-config',
        help='verified cross-OS endpoint/session JSON; requires a live QNX transport runtime',
    )
    p.add_argument(
        '--scenario',
        choices=['normal', 'stationary', 'controller_timeout', 'runtime_loss'] + list(PACKETS),
        default='normal',
    )
    p.add_argument('--svg', help='write a lightweight trajectory SVG')
    args = p.parse_args()
    robot = Robot()
    g = Gateway(args.gateway) if args.gateway else None
    qnx = None
    print('seconds,x,y,theta,linear,angular,watchdog')
    start = time.monotonic()
    next_command = start
    sequence = 0
    injected = False
    fault = 'None'
    controller_source = None
    if args.qnx_config:
        if args.scenario == 'runtime_loss':
            raise SystemExit(
                'QNX runtime-loss injection requires a supervised process controller; use the cross-OS integration tests'
            )
        if args.scenario in ('nan', 'infinity', 'duplicate', 'outdated', 'malformed', 'version'):
            raise SystemExit(
                'QNX mode requires authenticated fault-injection tests for malformed/replay/version cases; it will not forge producer samples'
            )
        controller_source = SimulatedControllerSource(args.scenario)
        qnx = QnxSimulatorAdapter.from_config(
            args.qnx_config, controller_source.sample_after_challenge, robot
        )
    trajectory = []
    try:
        while time.monotonic() - start < 1.2:
            now = time.monotonic()
            if g is not None and now >= next_command:
                sequence += 1
                if sequence <= 3 or args.scenario == 'normal':
                    g.send(f'CMD 1 {sequence} {min((sequence-1)*0.03,0.15)} 0')
                elif not injected:
                    injected = True
                    if args.scenario in PACKETS:
                        packet = PACKETS[args.scenario][0].split()
                        if args.scenario not in ('duplicate', 'outdated', 'malformed'):
                            packet[2] = str(sequence)
                        g.send(' '.join(packet))
                    elif args.scenario == 'runtime_loss':
                        g.close()
                next_command = now + 0.1
            if g is not None:
                for line in g.drain(robot):
                    fault = json.loads(line)['fault']
            else:
                qnx.step(timeout=0.01)
                fault = qnx.link.fault or qnx.last_fault
            robot.step()
            trajectory.append((robot.x, robot.y))
            print(
                f'{now-start:.3f},{robot.x:.5f},{robot.y:.5f},{robot.theta:.5f},{robot.linear},{robot.angular},{int(robot.watchdog_stopped)}'
            )
            time.sleep(0.02 if g is not None else 0.005)
        print(f'fault={fault} watchdog_stopped={robot.watchdog_stopped}', file=sys.stderr)
    finally:
        if g is not None:
            g.close()
        if qnx is not None:
            qnx.close()
        if controller_source is not None:
            controller_source.close()
    if args.svg:
        from monitoring.trajectory import write_svg

        write_svg(args.svg, trajectory)


if __name__ == '__main__':
    main()
