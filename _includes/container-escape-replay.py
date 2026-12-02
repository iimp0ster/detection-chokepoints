#!/usr/bin/env python3
"""Print one fixed, synthetic catalog sample to stdout."""

import argparse
import sys


SAMPLES = {
{% for log in site.data.container_escape_exercises.RawLogs %}    {{ log.Id | jsonify }}: {{ log.Sample | jsonify }},
{% endfor %}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", nargs="?", choices=SAMPLES)
    parser.add_argument("--list", action="store_true", help="list the sample names")
    args = parser.parse_args()

    if args.list and args.sample is None:
        print(*SAMPLES, sep="\n")
    elif args.sample and not args.list:
        sys.stdout.write(SAMPLES[args.sample])
    else:
        parser.error("choose one sample name or --list")


if __name__ == "__main__":
    main()
