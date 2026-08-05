# Contributing

Thanks for your interest in AI Sandbox Runtime. The project is at the RFC/PoC
stage; the most valuable contribution right now is **review of the design and
the PoC**.

## How to help today

- Read [`README.md`](README.md) and the design references it points to.
- Run the PoC and the demo:
  ```sh
  cd poc && make install && make test && make demo
  ```
- Open issues for disagreements, gaps, or threat-model concerns. Substantive
  critique of the security model is especially welcome.
- If you work on an AI framework, a container runtime, the Linux kernel, or
  security tooling, your perspective is directly relevant.

## Design first

This project is RFC-driven. Non-trivial changes should reference or update the
design. Prefer opening an issue to discuss before large PRs.

## Development workflow

- Tests are written first (TDD). Pure-logic tests require no Docker; substrate
  tests are marked `@pytest.mark.integration` and skip without Docker.
- Keep the PoC in scope (see `poc/docs/poc-design.md`). No marketplace,
  dashboard, multi-user, k8s, or plugin system in the PoC.
- Keep the trusted computing base small and readable.

## Pull requests

- One logical change per PR.
- Include or update tests. `make test` must pass (integration tests may skip).
- Document honest limitations rather than overstating guarantees.
- Sign large commits where possible.

## Code of conduct

Be respectful and constructive. Security discussions benefit from precise,
good-faith disagreement. Assume good intent.
