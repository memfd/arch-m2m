# Contributing to arch-m2m

[Русский](CONTRIBUTING-ru.md)

Use `make check` for the Python test suite and `make check-install` to exercise a staged installation. For the checks that require a real process tree, follow the [testing guide](docs/maintainers/TESTING.md). Use synthetic history, buffers and application files in fixtures.

Native checkpoints pin the contents of the registered control files under `src/runtime`. Changing even the formatting alters the hash. A change to this toolkit needs a reviewed profile revision, regression coverage and a real dump and restore using the supported Arch builds. The package installs under `/usr`. Runtime initialization, instance selection and restore are explicit operator actions.

Describe which application states a change preserves, which states it refuses and how the restored program behaves at the first input. For a new application profile, record the exact software builds, the outcome of the independent state comparison and which CPU directions were exercised. Keep reports suitable for publication. Keep process memory, terminal output, command histories, credentials, machine identifiers and private deployment paths out of examples, commits and CI artifacts.

Maintain the English and Russian guides together. Give the English file the name `NAME.md`, its Russian counterpart `NAME-ru.md`, and link each to the other. The [maintainer index](docs/maintainers/README.md) covers adapters, packaging and Wiki updates.

Original contributions use MIT. Retain the upstream notices for material derived from tmux (ISC) and CRIU (GPL-2.0-only).
