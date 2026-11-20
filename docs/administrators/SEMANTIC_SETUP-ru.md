# Сохранение и восстановление семантического снимка

[English](SEMANTIC_SETUP.md)

Эта процедура переносит управляемое дерево tmux на другую машину с Arch Linux x86-64. Выполняйте команды в оболочке root на хосте, вне tmux. В примерах используются новые имена экземпляров и каталогов снимков. До начала работы в сессии ознакомьтесь с [поддерживаемыми состояниями](PORTABILITY-ru.md).

## Подготовка программ

На обеих машинах нужны зарегистрированные сборки tmux 3.8, Bash 5.3.20, Readline 8.3.6, nano 9.3 и соответствующих библиотек. Утилита проверяет содержимое ELF. Совпадение номера версии пакета ещё не гарантирует совместимости. Поддерживаемые сборки описаны в установленных профилях и в выводе `arch-m2m adapters`.

Нужны Python, основная система с systemd, cgroup v2 с заморозкой и пространства имён Linux для PID, монтирований и времени. Установите GCC для локальной сборки вспомогательного кода либо передайте команде `new` или `restore` проверенный каталог через `--helpers-dir`. Каталог должен принадлежать root, иметь режим 0700 и содержать ожидаемые файлы и их манифест. На целевой машине установите GDB и инструменты util-linux, включая `nsenter`. В `PATH` контроллера должна быть доступна команда `dirname` из coreutils.

## Создание экземпляра и снимка

```sh
arch-m2m new --name source-01 --session work
owner=/srv/arch-m2m/semantic/instances/source-01/constructor-owner.json
arch-m2m ls --owner "$owner"
arch-m2m attach --owner "$owner" --session work
```

Новый экземпляр запускает tmux и Bash с отдельным домашним каталогом. Файлы инициализации оболочки при этом не выполняются. Запись владельца связывает дальнейшие операции с экземпляром и его пространствами имён. Работайте в сессии до нужного момента. Чтобы затем можно было восстановить nano, откройте один существующий файл в отдельном домашнем каталоге, явно задав параметры, например `nano -I --quotestr=x notes.txt`.

Отсоедините всех клиентов сочетанием клавиш tmux для отсоединения и завершите неподдерживаемые задания. Оставьте оболочку в основном приглашении ввода или в ожидании поддерживаемого nano на переднем плане. На исходном хосте выполните:

```sh
bundle=/root/work-bundle
arch-m2m capture --owner "$owner" --output "$bundle"
arch-m2m verify "$bundle"
arch-m2m inspect "$bundle"
```

Для снимка нужен свободный путь. Контроллер ненадолго замораживает группу приложений и снимает заморозку по окончании захвата, в том числе при ошибке проверки. Скопируйте на целевую машину весь готовый каталог вместе с манифестом и сжатыми разделами экранов. В примере восстановления на целевой машине он расположен в `/root/work-bundle`.

## Подготовка целевой машины

Команда `new` автоматически инициализирует каталог семантического режима. Если на машине планируется только восстановление, запустите ту же процедуру из установленного пакета до размещения комплекта CRIU:

```sh
/usr/bin/python3 -I - <<'PY'
import sys
sys.path.insert(0, '/usr/lib/arch-m2m')
from semantic.linux import HOST_ROOT, initialize_state

print(initialize_state(HOST_ROOT))
PY
```

Будут подготовлены каталог `/srv/arch-m2m/semantic`, его маркер `OWNER` и закрытые подкаталоги `instances` и `runtime`. Если каталог или маркер уже существуют и не прошли проверку, сначала выясните, какой установке они принадлежат.

| Компонент | Где разместить |
|---|---|
| Проверенная сборка CRIU с патчами, библиотеки для соответствующего загрузчика, сценарий запуска и манифест | Распакуйте комплект с корнем в `/srv/arch-m2m/semantic/runtime/criu-runtime/`. Внутри должны находиться `bin/criu`, `run-criu` и `runtime-manifest.json` |
| Отладочная информация tmux в формате DWARF | Укажите канонический абсолютный путь к файлу. В примере используется `/srv/arch-m2m/semantic/runtime/debug/tmux.debug` |

Получите компоненты из доверенного источника. CRIU должен содержать зарегистрированные патчи для выделения PTY и раннего назначения управляющего терминала. Профиль программы установлен в `/usr/lib/arch-m2m/profiles/criu-116e56b-fds64-earlyctty.json`. Сам комплект CRIU и отладочный файл tmux поставляются отдельно. Проверка размещённого комплекта CRIU:

```sh
/usr/bin/python3 -I - <<'PY'
import sys
sys.path.insert(0, '/usr/lib/arch-m2m')
from semantic.native.checkpoint import verify_criu

print(verify_criu('/srv/arch-m2m/semantic/runtime/criu-runtime'))
PY
```

## Восстановление и подключение

```sh
bundle=/root/work-bundle
runtime=/srv/arch-m2m/semantic/runtime
arch-m2m verify "$bundle"
arch-m2m restore "$bundle" --name restored-01 \
  --tmux-debug "$runtime/debug/tmux.debug" \
  --criu-runtime "$runtime/criu-runtime"
owner=/srv/arch-m2m/semantic/instances/restored-01/constructor-owner.json
arch-m2m ls --owner "$owner"
arch-m2m attach --owner "$owner" --session work
```

Контроллер проверяет архив и хеш отладочного файла, затем создаёт новое дерево процессов. Он независимо считывает состояние приложений, ячейки экранов и ресурсы ядра, а затем сохраняет и восстанавливает отдельную копию через CRIU на целевой машине. Для публикации экземпляра должны пройти все проверки. При неудачном импорте изучите диагностику, устраните причину и повторите попытку под новым именем.

## Остановка экземпляра

В версии 0.3 нет команды CLI для остановки и автоматического восстановления при загрузке ОС. После отсоединения клиента tmux продолжает работать. Прежде чем остановить экземпляр, сохраните снимок нужного состояния. Следующий пример получает блокировку операции и проверяет владельца перед остановкой соответствующей службы `arch-m2m-semantic-ИМЯ.service`. Подключённый клиент или другая операция могут удерживать блокировку.

```sh
/usr/bin/python3 -I - "$owner" <<'PY'
import fcntl
import os
import sys
from pathlib import Path

sys.path.insert(0, '/usr/lib/arch-m2m')
from semantic.linux import HOST_ROOT, open_runtime_lock
from semantic.native.factory import Factory

owner = Path(sys.argv[1]).absolute()
if owner.name != 'constructor-owner.json' or owner.parent.parent != HOST_ROOT / 'instances':
    raise SystemExit('Expected a semantic instance on this host')
factory = Factory(owner.parent)
fd = open_runtime_lock(factory.case)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    factory.assert_owned()
    factory.stop()
finally:
    os.close(fd)
PY
```

После перезагрузки восстановите сохранённый снимок под новым именем. Храните совместимые версии программ и отдельные резервные копии внешних файлов, которые потребуются для продолжения работы.
