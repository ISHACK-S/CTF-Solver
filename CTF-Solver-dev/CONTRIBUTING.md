# Contributing

CTF-Solver is an experimental Windows-first CTF analysis project. Contributions should preserve that direction and describe capabilities in terms of behavior that is implemented and tested.

## Before opening a change

- Read the root README and [Windows architecture notes](WINDOWS_ARCHITECTURE.md).
- Keep the HTTP service loopback-only and retain bearer-token authentication.
- Use typed operations and explicit executable paths/argument arrays for external tools. Do not add shell-based command execution.
- Treat uploaded archives, binaries, captures, and web artifacts as untrusted input. Keep parsers bounded and avoid executing challenge files.
- Keep findings evidence-based. Candidate flags remain unverified unless a checker or independent reproduction validates them.
- Mark optional executables and unsupported operations honestly. An executable being installed does not by itself make an analysis capability functional.

## Tests

From the repository root, with the virtual environment activated and source paths configured as described in the README, run:

~~~powershell
python -m unittest discover -s tests -v
~~~

Add focused synthetic fixtures for security-sensitive parsing and dispatch. Clearly distinguish source-transcribed reference data from original challenge artifacts. Do not put challenge answers in production code.

## Documentation

Update the README and capability notes when commands, tool schemas, limits, dependencies, or support status change. Do not publish private service tokens, user-specific absolute paths, local configuration, or challenge data that is not authorized for release.

## Licensing

The repository includes an MIT license. Contributions are submitted under the terms that apply to the project; please ensure you have the right to contribute all code and fixtures.
