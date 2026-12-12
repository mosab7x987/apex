# Contributing
1. Fork, branch, keep zero-dependency rule (stdlib only).
2. New checks go in `apex/modules/checks.py` and register in `registry.py`.
3. Every check needs tests and a remediation recommendation.
4. New chain rules go in `apex/chain.py` with impact narrative.
