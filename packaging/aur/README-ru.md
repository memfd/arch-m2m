# Сборка пакета Arch

[English](README.md)

Из корня проекта создайте рецепт и соберите пакет под непривилегированной учётной записью.

```sh
make aur-local
cd dist/local-aur
makepkg --printsrcinfo > .SRCINFO.actual
diff -u .SRCINFO .SRCINFO.actual
makepkg --cleanbuild --syncdeps
```

Локальный рецепт берёт архив исходников из каталога сборки. Для публичного рецепта AUR нужны URL релиза, контрольная сумма опубликованного архива и данные мейнтейнера. Порядок подготовки метаданных приведён в [руководстве по выпуску для AUR](../../docs/maintainers/AUR-ru.md).
