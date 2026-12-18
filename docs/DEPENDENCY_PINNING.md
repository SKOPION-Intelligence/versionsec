# Dependency pinning

Every package this project installs from an index is pinned to an exact version
and to a set of SHA-256 hashes. `pip` is always invoked with `--require-hashes`,
so an artifact whose bytes do not match a recorded hash is refused before it is
unpacked.

## Layers

| Input | Lock | Used by |
| --- | --- | --- |
| `requirements/runtime.in` | `requirements/runtime.txt` | the built wheel's own dependencies, installed into the clean smoke environment |
| `requirements/dev.in` | `requirements/dev.txt` | the CI test job (includes the runtime layer) |
| `requirements/build.in` | `requirements/build.txt` | the CI build job and the ForgeGuard bridge build |
| `requirements/fuzz.in` | `requirements/fuzz.txt` | fuzzing and property-based testing (includes the runtime layer) |

`dev.in` and `fuzz.in` start with `-r runtime.in` so that a single hash-locked
file installs everything those jobs need, and so the runtime layer can never be
resolved to two different versions in two different jobs.

## The project itself is never resolved from an index

CI installs the dependency layer first and then adds the project with
`--no-deps`:

```bash
python -m pip install --require-hashes -r requirements/dev.txt
python -m pip install --no-deps -e .
```

`pip check` afterwards proves the locked versions still satisfy the ranges
declared in `pyproject.toml`. The same pattern installs the built wheel in the
smoke environment, so `dist/*.whl` is the only unhashed input and it is a local
artifact this workflow just built, not an index download.

## Regenerating a lock

Resolve on **Python 3.11** (the lowest version the project supports) with `--universal` so platform-specific markers (such as Linux keyring backends and Windows `colorama`/`pywin32-ctypes`) remain hash-pinned across Linux and Windows, and compile `dev`/`fuzz`/`build` against the lower layers with `-c` so the runtime layer cannot drift:

```bash
uv pip compile --generate-hashes --universal --python-version 3.11 --no-emit-index-url \
  -o requirements/runtime.txt requirements/runtime.in
uv pip compile --generate-hashes --universal --python-version 3.11 --no-emit-index-url \
  -c requirements/runtime.txt -o requirements/dev.txt requirements/dev.in
uv pip compile --generate-hashes --universal --python-version 3.11 --no-emit-index-url \
  -c requirements/dev.txt -o requirements/fuzz.txt requirements/fuzz.in
uv pip compile --generate-hashes --universal --python-version 3.11 --no-emit-index-url \
  -c requirements/dev.txt -o requirements/build.txt requirements/build.in
```

After regenerating, verify the lock on **both** supported interpreters (`3.11` and `3.12`) using `pip install --require-hashes -r requirements/dev.txt`.

When a version in `requirements/dev.in` changes, change the matching pin in the
`dev` extra of `pyproject.toml` too. `tests/test_dependency_pinning.py` fails if
the two disagree.

## What the drift guard enforces

`tests/test_dependency_pinning.py` runs in the normal suite, offline, and fails
if any of the following stops being true:

- every layer has both an input and a lock;
- every requirement in every lock carries at least one `--hash=sha256:`;
- every pin declared in a `.in` appears at the same version in its `.txt`;
- the runtime layer resolves to identical versions inside `dev.txt` and `fuzz.txt`;
- the `dev` extra in `pyproject.toml` matches `requirements/dev.in`;
- no workflow contains a `pip install` without `--require-hashes` (index fetch)
  or `--no-deps` (local artifact).

Each of those was confirmed by deliberately breaking it and observing the
matching test fail.

## Scope

Hash pinning covers packages installed from an index. GitHub Actions are pinned
separately, by full commit SHA, in the workflow files themselves.
