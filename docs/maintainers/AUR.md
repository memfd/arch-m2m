# Building and distributing the Arch package

[Русский](AUR-ru.md)

From a clean checkout, build the local recipe and compare its package metadata with the output of the Arch tools. Run `makepkg` as a regular user in a clean Arch build environment with `base-devel`. Use the repository root for the first three commands.

The source policy and packaging tests require PyYAML. Install `python-yaml` with the build tools. The generated PKGBUILD declares it as a check dependency.

```sh
make check
make check-install
make aur-local
cd dist/local-aur
makepkg --printsrcinfo > .SRCINFO.actual
diff -u .SRCINFO .SRCINFO.actual
makepkg --cleanbuild --syncdeps
```

`make dist` builds a source tarball from a list of allowed files. It normalizes archive order, owners and timestamps, using `SOURCE_DATE_EPOCH` or zero. The generated local recipe verifies its SHA-256. `make check-install` stages the package under a temporary `DESTDIR`.

The package installs the command in `/usr/bin`, both backends and their profiles in `/usr/lib/arch-m2m`, and manuals, documentation and license notices under `/usr/share`. Initializing an instance is a separate operation. Package dependencies install the named tools. Live operations additionally require exact registered ELF builds and the approved CRIU executable with its libraries. Semantic restore uses GDB and either GCC or separately qualified prebuilt helpers. The CRIU launcher uses `dirname` from coreutils. Preserve the MIT, ISC and GPL-2.0-only notices when distributing the sources and patches.

The reviewed file inventory is `SOURCE-FILES`. Keep it sorted and include it in the Git index. To add or remove source files, review and stage the changed membership together with this inventory. The release targets reject missing or extra files in the source tree, including untracked or Git-ignored local payloads outside the excluded build directories. An unpacked source release uses the same manifest without Git. Public recipe generation checks the existing archive's file membership, modes and bytes against the corresponding release checkout.

## Preparing a public recipe

Publish a source release at a stable HTTPS URL and check that downloading it reproduces the digest of the file in `dist/`. Return to the repository root before running `make aur-release`. Supply the release URL, project URL and maintainer contact to the generator.

```sh
make aur-release \
  SOURCE_URL="$release_source_url" \
  PROJECT_URL="$project_url" \
  MAINTAINER="$maintainer_name_and_contact"
```

The generator reads the existing archive and writes the recipe to `dist/aur-release/`. Repeat the `.SRCINFO` comparison there. Build in a clean Arch environment, inspect the package contents and run `namcap` on the recipe and package. Provide access to the approved patched CRIU build or document how to reproduce and qualify it. The AUR Git repository takes the recipe, metadata and necessary packaging sources. The upstream release hosts the downloadable source tarball. [PKGBUILD(5)](https://man.archlinux.org/man/PKGBUILD.5.en) · [Arch AUR submission guidelines](https://wiki.archlinux.org/title/AUR_submission_guidelines)
