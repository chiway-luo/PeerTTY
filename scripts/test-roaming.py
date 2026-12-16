#!/usr/bin/env python3
"""Run all local handover groups and account for every expected subtest."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
NETWORK = {
    "Networks": 68, "CandidateOrder": 12, "Combined": 12, "NoReturnPath": 2,
    "LossPhase": 11, "ReplyLoss": 8, "Hotspot": 16, "SplitPorts": 8,
    "Burst": 8, "LossSweep": 46, "FirstReturnLoss": 16,
}
# File name, shuffle seed, parallelism, timeout per round in minutes, group sizes.
BATCHES = [
    ("network", 121619, 16, 19, NETWORK),
    ("old-exit", 121625, 16, 4, {"OldDiscovery": 16}),
    ("shared-exit", 121626, 16, 4, {"SharedExit": 8}),
    ("sockets", 121628, 16, 4, {"SocketFault": 16}),
    ("old-exit-timing", 121629, 16, 6, {"OldExitTiming": 32}),
    ("recovery", 121637, 16, 5, {"OneWayIngress": 4, "ICEHealth": 12, "PortReuse": 4}),
]
CROSS = [("cross", 121631, 12, 7, {"CrossFaults": 48})]
IPV6 = [("ipv6", 121633, 24, 4, {"IPv6Destination": 24})]
SSH = [
    ("ssh-ports", 121610, 8, 4, {"SplitSSH": 8}),
    ("ssh-loss", 121627, 10, 4, {"LossSSH": 10}),
    ("ssh-old-exit", 121630, 12, 4, {"OldExitSSH": 12}),
    ("ssh-recovery", 121638, 4, 4, {"RecoverySSH": 4}),
]


def run_batch(path, batch, rounds):
    name, seed, jobs, minutes, groups = batch
    env = dict(os.environ, PEERTTY_NETWORK_MATRIX="1", PEERTTY_NETWORK_STRESS="1")
    if batch in CROSS:
        env["PEERTTY_NETWORK_CROSS"] = "1"
    if batch in IPV6:
        env["PEERTTY_NETWORK_IPV6"] = "1"
    if batch in SSH:
        env["PEERTTY_NETWORK_SSH"] = "1"
    pattern = "^TestRoaming(" + "|".join(groups) + ")$"
    command = ["go", "test", "-mod=readonly", "-json", "-race", f"-parallel={jobs}",
               f"-shuffle={seed}", f"-count={rounds}", f"-timeout={minutes*rounds}m",
               "-run", pattern, "./internal/transport"]
    print(f"Running {name}, {sum(groups.values())} cases x {rounds}", flush=True)
    with path.open("xb") as stream:
        return subprocess.run(command, env=env, cwd=ROOT, stdout=stream).returncode


def summarize(path, groups, rounds):
    # Each fresh control is nested under its corresponding handover. A
    # failed or skipped control must never be counted as a successful move.
    names, controls, ok, failed = Counter(), Counter(), Counter(), Counter()
    # Report a late recovery separately from an absent return path. These
    # markers are diagnostic only and cannot turn a failed check into a pass.
    on_b, back_on_a, late_data, late_shell = Counter(), Counter(), Counter(), Counter()
    skipped = False
    finished = None
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            event = json.loads(line)
            action, test = event["Action"], event.get("Test", "")
            if action == "output" and "/" in test and not test.endswith("/fresh"):
                group = test.split("/", 1)[0].removeprefix("TestRoaming")
                text = event.get("Output", "")
                if "old, control and new streams verified on B" in text:
                    on_b[group] += 1
                elif "original grant usable again on A" in text:
                    back_on_a[group] += 1
                elif "old stream exceeded" in text and "budget on B" in text:
                    late_data[group] += 1
                elif "exceeded the worker's standard 15s" in text:
                    late_shell[group] += 1
            if action == "skip":
                skipped = True
            if action not in {"pass", "fail"}:
                continue
            if not test:
                finished = action
            elif test.endswith("/fresh"):
                if action == "pass":
                    controls[test.removesuffix("/fresh")] += 1
            elif "/" in test:
                group = test.split("/", 1)[0].removeprefix("TestRoaming")
                names[test] += 1
                if action == "pass":
                    ok[group] += 1
                else:
                    failed[group] += 1
                    print(f"  FAIL {test} round {names[test]}")

    actual = Counter(name.split("/", 1)[0].removeprefix("TestRoaming") for name in names)
    expected_fresh = Counter({name: rounds for name in names if not name.endswith("/standby")})
    complete = (not skipped and actual == groups and all(n == rounds for n in names.values())
                and controls == expected_fresh and finished in {"pass", "fail"})
    for group, size in groups.items():
        scope = "negative controls" if group == "NoReturnPath" else "checks"
        print(f"  {group:<18} {ok[group]:3}/{size*rounds} {scope} passed, {failed[group]} failed")
        if group == "NoReturnPath":
            print(f"    Original grant verified back on A: {back_on_a[group]}/{size*rounds}")
        else:
            print(f"    Streams verified on B: {on_b[group]}/{size*rounds}, "
                  f"over data budget: {late_data[group]}, over 15s SSH reference: {late_shell[group]}")
    print(f"  Fresh B pairings passed: {sum(controls.values())}")
    if not complete:
        print(f"  INCOMPLETE {path.name}: check case counts, skips and fresh pairings", file=sys.stderr)
    return complete and finished == "pass" and not failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new log directory, or existing logs with --summarize")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--cross", action="store_true", help="add 48 combinations of split ports and other faults")
    parser.add_argument("--ipv6", action="store_true", help="add 24 handovers to a new IPv6 prefix")
    parser.add_argument("--ssh", action="store_true", help="also run local built-in SSH sessions on macOS/Linux")
    parser.add_argument("--summarize", action="store_true", help="read the logs without starting any tests")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be positive")
    if not args.summarize:
        if args.ssh and sys.platform not in ("darwin", "linux"):
            parser.error("--ssh requires macOS or Linux")
        if args.directory.exists():
            parser.error("choose a new directory to preserve previous results")
        args.directory.mkdir(parents=True)
    success = True
    batches = BATCHES + (CROSS if args.cross else []) + (IPV6 if args.ipv6 else [])
    for batch in batches + (SSH if args.ssh else []):
        path = args.directory / (batch[0] + ".jsonl")
        if not args.summarize and run_batch(path, batch, args.rounds):
            success = False
        try:
            if not summarize(path, batch[-1], args.rounds):
                success = False
        except (OSError, ValueError, KeyError) as err:
            print(f"  INCOMPLETE {path.name}: {err}", file=sys.stderr)
            success = False
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())
