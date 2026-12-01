# Contributing

Contributions to tool mediation, policy tests, and reproducible security
evidence are welcome. Keep changes focused on the proof of concept and describe
the behavior a test covers.

## Develop and test

Use Python 3.11+ with `venv`, Make, and Node.js 24 to match the SDK CI job.
Run these commands from the repository root.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e './poc[dev,mcp]'
.venv/bin/python -m pytest -c poc/pyproject.toml poc/tests
make demo

npm --prefix poc/sdk-ts ci
npm --prefix poc/sdk-ts run build
ASR_SDK_TEST_PYTHON="$PWD/.venv/bin/python" npm --prefix poc/sdk-ts test
```

The full Python suite reports skips when live prerequisites are unavailable.
Docker is required for live container tests. The eBPF test additionally needs
Linux with cgroup v2, headers for the running kernel, system BCC Python
bindings, and privileges to load eBPF programs. CI uses a virtual environment
created by the system Python with `--system-site-packages` for that job.

## Submit a change

- Describe the behavior under test and any environment-dependent skips in
  your pull request.
- Update the docs if a command, security decision, or output changes.
- Keep fixtures synthetic and leave credentials and sensitive trace data out
  of issues, commits, and pull requests.
- Use the private channel in [SECURITY.md](SECURITY.md) for vulnerabilities.
