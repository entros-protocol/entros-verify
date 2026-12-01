# Contributing to entros-verify

This repository contains the Entros TypeScript and Python SDKs.
Use [SECURITY.md](SECURITY.md) for reports about a possible vulnerability.

## Proposing a change

Discuss new public interfaces before editing.
Target `develop` when you open a pull request.
Describe the affected interface and include the verification results.

## TypeScript checks

Use the Node.js version in [`.nvmrc`](.nvmrc). Run these checks from the repository root.

```bash
npm ci
npm run typecheck
npm test
npm run check-licenses -- --clean-room
npm run build
npm run verify-publish-contents
```

## Python checks

Use Python 3.11 or newer. Run the package checks from the Python directory.

```bash
cd python
python -m pip install ".[dev]" ./plugins/livekit-plugins-entros ./plugins/pipecat-entros
pytest -v
mypy --strict src
mypy --strict plugins/livekit-plugins-entros/src plugins/pipecat-entros/src scripts
ruff check src plugins scripts tests
```

See the [CI workflow](.github/workflows/ci.yml) for the clean-room Python license check.
Keep captured evidence within the documented interface and use fixtures in tests.
Preserve existing public exports or document the migration.

## Licence

By contributing you agree that your contribution is licensed under the same terms as
this repository.
