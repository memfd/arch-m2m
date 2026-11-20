# Building an Arch package

[Русский](README-ru.md)

From the project root, generate the recipe and build with an unprivileged account.

```sh
make aur-local
cd dist/local-aur
makepkg --printsrcinfo > .SRCINFO.actual
diff -u .SRCINFO .SRCINFO.actual
makepkg --cleanbuild --syncdeps
```

The local recipe uses the source archive in the build directory. A public AUR recipe requires a release URL, the checksum of the published archive and maintainer details. See the [AUR release guide](../../docs/maintainers/AUR.md) before generating submission metadata.
