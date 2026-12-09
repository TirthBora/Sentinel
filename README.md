# Sentinel
Unified AI-Powered Code Security and Runtime Threat Intelligence Platform

Sentinel aims to connect vulnerabilities found in code with security events observed at runtime.

## Status

**Foundation.** The repository holds specifications, research and shared contracts. There is no
runnable application, scanner integration or detection model yet. See
[development state](docs/operations/DEVELOPMENT_STATE.md).

## Setup

Only the contract tests can be run:

```
python -m venv .venv
.venv/bin/pip install -r requirements-dev.txt     # Windows: .venv\Scripts\pip
.venv/bin/python -m pytest tests                  # Windows: .venv\Scripts\python
```

## Documentation

Start with the [master specification](docs/product/SENTINEL_MASTER_SPEC.md); its
[documentation map](docs/product/SENTINEL_MASTER_SPEC.md#8-documentation-map) lists everything else.

- Contributors and agents: [AGENTS.md](AGENTS.md), [Git workflow](docs/operations/GIT_WORKFLOW.md)
- Security: [policy and reporting](SECURITY.md)

## Authorized use

Sentinel is a defensive tool. Use it only on systems and repositories you are authorized to assess.

## License

No license has been chosen yet, so no reuse rights are granted.
