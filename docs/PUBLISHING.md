# Publishing guide

How to publish this PoC release to GitHub.

## 1. Create the repository

Create an empty repo on GitHub (no README/license/gitignore — this tree already
has them). Suggested metadata:

- **Name:** `ai-sandbox-runtime`
- **Description:** `A security runtime for autonomous AI agents. Policy-driven isolation, provenance-aware access control, and deterministic audit between agent and OS.`
- **Topics:** `security` `ai-agents` `sandbox` `isoleration` `ebpf` `prompt-injection` `provenance` `zero-trust` `runtime` `llm`

## 2. Push

```sh
cd ai-sandbox-runtime
git init
git add .
git commit -m "PoC v0.1.0: isolation runtime + provenance-aware access control"
git branch -M main
git remote add origin git@github.com:<you>/ai-sandbox-runtime.git
git push -u origin main
```

## 3. Tag the release

```sh
git tag -a v0.1.0-poc -m "PoC v0.1.0: first proof of isolation + PAAC"
git push origin v0.1.0-poc
```

Then on GitHub: **Releases → Draft a new release** using tag `v0.1.0-poc` and
the notes in [`docs/RELEASE-v0.1.0-poc.md`](RELEASE-v0.1.0-poc.md). Attach the
demo transcript as an artifact if desired.

## 4. Render the provenance graph (optional, for the README)

With Graphviz installed:

```sh
dot -Tsvg reports/demo/compromised/provenance.dot -o docs/provenance-compromised.svg
```

Then reference the SVG in the README.

## 5. Enable security features

- Settings → Security → enable Dependabot and private vulnerability reporting.
- Add the `SECURITY.md` policy (already in this tree).
