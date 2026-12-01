# Python runtime

The proof of concept evaluates policy for mediated tool requests and produces
declared provenance, a risk report, and a hash-chained audit log. The agent
scenarios use a deterministic harness. See the
[repository README](../README.md) for the root-level offline demo and scope.

## Live Docker run

Use a Linux host with Docker. From this directory, install the package in a
Python 3.11+ virtual environment and run the live harness:

```sh
python -m pip install -e .
python -m asr run --policy policies/default-deny.yaml \
  --scenario scenarios/compromised.json --workdir fixtures --out reports
```

The live mode uses strace by default. An eBPF observer is available on a Linux
host with system BCC bindings, compatible kernel headers, cgroup v2, and
privileges to load BPF programs. The [contributor guide](../CONTRIBUTING.md)
describes how to run the tests for both modes.

Reports include `security.json`, `provenance.json` / `provenance.dot`, and
`audit.jsonl`. See the [PoC design notes](docs/poc-design.md) for the component
map.
