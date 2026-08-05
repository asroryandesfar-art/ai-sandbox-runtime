"""IsolationBackend: the interface every isolation substrate implements.

docs/RFC-002-architecture-v2.md #5 specifies this interface at the
*future* Runtime API's vocabulary -- SandboxSpec / SandboxHandle / Action /
Effect / Event. Those types don't exist yet, and building them now would
mean designing a wire contract for mechanisms that are still moving; RFC-002
#14's sequencing puts the Runtime API (#8) *after* this interface and the
observer split precisely so it can be designed against stable shapes
instead of guessed ones.

What's defined here is the minimal, concrete contract the PoC's own
mediation loop (runtime.py) already calls on a substrate today: start a
traced process, learn its host PID, stop it. `DockerBackend` (see
sandbox.py) is its first implementation -- a structural one: `Sandbox`
already has these three methods, so no rewrite was needed to satisfy this
protocol, only the interface itself and the name mapping to it. Backends
added later per the existing roadmap (GVisorBackend for the README's
`Strong` tier, MicroVMBackend for `Max`) implement the same three methods;
runtime.py's orchestration does not change when they're added.
"""

from __future__ import annotations

import subprocess
from typing import Protocol, runtime_checkable


@runtime_checkable
class IsolationBackend(Protocol):
    """What runtime.py needs from an isolation substrate."""

    def start(self) -> subprocess.Popen:
        """Start the traced process. stdin/stdout carry the mediation
        JSON-RPC channel runtime.py drives."""
        ...

    def pid(self) -> int:
        """Host-visible root PID of the running process. Used to scope
        observation (see observer_ebpf.cgroup_id_for_pid). Only meaningful
        after start() and before stop()."""
        ...

    def stop(self, timeout: float = 5.0) -> int:
        """Stop the process, returning its exit code (0 if it had not
        been started)."""
        ...
