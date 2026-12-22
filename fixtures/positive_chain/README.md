# Positive chain fixture

This loopback-only application has a seeded mass-assignment weakness. A caller
can register an account with `role=admin`, log in, and reach `/admin`. It is an
isolated test target with in-memory state and no outbound requests.

Run the focused end-to-end test with:

```sh
./.venv/bin/python -m pytest -q tests/test_positive_chain_fixture.py
```

The test supplies route and request-shape findings to the deterministic
fallback planner, then validates the three-step chain against this server. It
does not exercise scanner discovery or an LLM response.

To start the server manually:

```sh
./.venv/bin/python fixtures/positive_chain/server.py
```
