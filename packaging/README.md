# Packaging (PyPI and npm, no Rust needed for users)

Status: 0.1.0 is on PyPI and npm, except Windows on npm: the spam filter rejected
`ai-lockfile-win32-x64`, so from 0.1.1 that package is `ai-lockfile-windows-x64`
(its `os`/`cpu` stay `win32`/`x64`).

Package name on both registries: `ai-lockfile`. The installed command is the
`[[bin]] name` of the root `Cargo.toml`; scripts read it, nothing is hardcoded.

## Build

Needs: rustup targets (`aarch64-apple-darwin x86_64-apple-darwin
x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-unknown-linux-gnu
aarch64-unknown-linux-gnu x86_64-pc-windows-msvc`), `zig`, `cargo-zigbuild`,
`cargo-xwin`, `maturin` (`uv tool install maturin`), Node/npm.

```sh
packaging/build-all.sh     # about 5 min; output in packaging/dist/ (gitignored)
```

- `dist/wheels/`: macOS arm64 and x86_64, manylinux2014 and musllinux (x86_64,
  aarch64), Windows x86_64, plus the sdist.
- `dist/npm/`: `ai-lockfile` (launcher) and `ai-lockfile-{darwin-arm64,
  darwin-x64,linux-x64,linux-arm64,windows-x64}` (static musl on Linux), as
  folders and as `.tgz` from `npm pack`. Unscoped names on purpose: scoped
  `@ai-lockfile/*` would need an npm org.

Bump the version in the root `Cargo.toml` (both builds read it) and the
`ai-lockfile==` pin in the root `pyproject.toml`. That file is not the PyPI
package: pre-commit installs it, and `action.yml` reads its default version from it.

## Check (before any upload)

```sh
twine check packaging/dist/wheels/*
python3 -m venv /tmp/v && /tmp/v/bin/pip install packaging/dist/wheels/<macos wheel>
/tmp/v/bin/ai-lockfile --version
unzip -l packaging/dist/wheels/<wheel>      # one binary under *.data/scripts/
cd $(mktemp -d) && npm init -y && npm i /abs/path/dist/npm/ai-lockfile-darwin-arm64-*.tgz /abs/path/dist/npm/ai-lockfile-0.*.tgz && npx ai-lockfile --version
```

## Release (only with the owner's OK; needs PyPI and npm tokens)

PyPI:

```sh
twine upload packaging/dist/wheels/*     # or: maturin upload packaging/dist/wheels/*
```

npm: platform packages first, the main package last (it depends on them).

```sh
cd packaging/dist/npm
for p in ai-lockfile-darwin-arm64 ai-lockfile-darwin-x64 ai-lockfile-linux-x64 \
         ai-lockfile-linux-arm64 ai-lockfile-windows-x64; do npm publish "$p" --access public; done
npm publish ai-lockfile --access public
```

### 0.1.1, step by step

1. Set 0.1.1 in `Cargo.toml` (and `Cargo.lock`), check the pin in `pyproject.toml`
   and the `0.1.1` mentions in `README.md` and `llms.txt`; commit.
2. `packaging/build-all.sh`, the checks above, then upload to PyPI and npm.
3. Tag only after `uvx ai-lockfile@X.Y.Z --version` works (here X.Y.Z is 0.1.1):
   the action and the hook install it from PyPI. Right after publishing, PyPI may
   not serve the new version yet, and a demo run failed because `v0` had already
   moved.

```sh
git tag v0.1.1
git tag -f v0 v0.1.1     # the moving tag behind `uses: cr0hn/ai-lockfile@v0`
git push origin master v0.1.1
git push -f origin v0
```

## Known limits

- Wheels carry no LICENSE files (maturin only adds them to the sdist); the
  license is in the metadata (`License-Expression`).
- Linux and Windows binaries are cross-compiled and only inspected, never run
  on their OS.
- No code signing or notarization of the macOS binaries.
