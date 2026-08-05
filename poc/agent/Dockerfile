FROM python:3.12-slim

# strace is the PoC's substrate observer. (Production would use eBPF/LSM so
# ptrace is never exposed to the sandboxed workload.)
RUN apt-get update \
    && apt-get install -y --no-install-recommends strace \
    && rm -rf /var/lib/apt/lists/*

# The agent runs as an unprivileged user.
RUN useradd -m -u 1000 agent

WORKDIR /app
