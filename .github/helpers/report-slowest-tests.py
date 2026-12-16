#!/usr/bin/env python3
"""Summarizes the run time of each test, from a nextest JUnit report, as Markdown.

Usage: report-slowest-tests.py <junit.xml> [--top <count>]

Prints the total run time of the tests, the `--top` slowest tests, and the run
time of each test binary. Times are the time that each test ran, summed over
tests: with concurrent tests, the wall time of the run is shorter.

The report is the one that nextest wrote in the same job, so the standard
library parser is enough: the input is not untrusted XML.
"""

import argparse
import enum
import sys
import xml.etree.ElementTree as ElementTree

# The number of slowest tests that the report lists, unless `--top` says otherwise.
DEFAULT_TOP = 30


class Outcome(enum.Enum):
    """The outcome of a test case, as the JUnit report records it."""

    PASSED = 'passed'
    FAILED = 'failed'
    SKIPPED = 'skipped'

    @classmethod
    def of(cls, case):
        """Returns the outcome of a JUnit `testcase` element."""
        if case.find('failure') is not None or case.find('error') is not None:
            return cls.FAILED
        if case.find('skipped') is not None:
            return cls.SKIPPED
        return cls.PASSED


def read_cases(path):
    """Returns `(binary, test, seconds, outcome)` for each test case of the report."""
    root = ElementTree.parse(path).getroot()
    cases = []
    for suite in root.iter('testsuite'):
        binary = suite.get('name', '')
        for case in suite.iter('testcase'):
            seconds = float(case.get('time', '0'))
            cases.append((binary, case.get('name', ''), seconds, Outcome.of(case)))
    return cases


def binary_totals(cases):
    """Returns `(binary, test count, seconds)` for each binary, slowest first."""
    totals = {}
    for binary, _, seconds, _ in cases:
        count, total = totals.get(binary, (0, 0.0))
        totals[binary] = (count + 1, total + seconds)
    rows = [(binary, count, total) for binary, (count, total) in totals.items()]
    return sorted(rows, key=lambda row: row[2], reverse=True)


def report(cases, top):
    """Returns the Markdown report of `cases`, listing the `top` slowest tests."""
    total = sum(seconds for _, _, seconds, _ in cases)
    slowest = sorted(cases, key=lambda case: case[2], reverse=True)[:top]
    lines = [
        '## Test run times',
        '',
        f'{len(cases)} tests ran for {total:.0f} s in total.',
        '',
        f'### The {len(slowest)} slowest tests',
        '',
        '| Seconds | Share | Outcome | Binary | Test |',
        '|--:|--:|---|---|---|',
    ]
    for binary, name, seconds, outcome in slowest:
        share = seconds / total if total else 0.0
        lines.append(
            f'| {seconds:.1f} | {share:.1%} | {outcome.value} | `{binary}` | `{name}` |'
        )
    lines += [
        '',
        '### Run time of each test binary',
        '',
        '| Seconds | Tests | Binary |',
        '|--:|--:|---|',
    ]
    for binary, count, seconds in binary_totals(cases):
        lines.append(f'| {seconds:.1f} | {count} | `{binary}` |')
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(
        description='Summarizes the run time of each test as Markdown.'
    )
    parser.add_argument('junit', help='the JUnit report that nextest wrote')
    parser.add_argument(
        '--top',
        type=int,
        default=DEFAULT_TOP,
        help=f'the number of slowest tests to list (default {DEFAULT_TOP})',
    )
    args = parser.parse_args()
    sys.stdout.write(report(read_cases(args.junit), args.top))


if __name__ == '__main__':
    main()
