from html import escape

from .storage import Device


def layout(body: str) -> str:
    return (
        '<!doctype html><meta charset="utf-8">'
        + '<meta name="viewport" content="width=device-width">'
        + "<title>Tunnelgate</title>"
        + "<style>body{font:16px system-ui;max-width:960px;margin:40px auto;"
        + "padding:16px;background:#f5f7fa;color:#182332}"
        + "article,form{padding:16px;background:white;margin:16px 0;"
        + "border-radius:10px}input,button{font:inherit;padding:8px}"
        + "pre{white-space:pre-wrap;overflow-wrap:anywhere}a{color:#1760b5}"
        + "</style><h1>Tunnelgate</h1>"
        + body
    )


def login_page() -> str:
    return layout(
        '<form method="post" action="/login">'
        + "<p>Ключ администратора</p>"
        + '<input type="password" name="key" required><button>Войти</button>'
        + "</form>"
    )


def message_page(message: str) -> str:
    return layout(f"<p>{escape(message)}</p>")


def enrolled_page(public_url: str, token: str) -> str:
    command = f"cd /tmp/tunnelgate\nsh install.sh '{public_url}' '{token}'"
    return layout(
        (
            "<h2>Устройство создано</h2>"
            + "<p>Токен регистрации действует час. Скопируйте папку client/ "
            + "на устройство в /tmp/tunnelgate и выполните:</p>"
            + '<pre>%s</pre><a href="/">К списку</a>'
        )
        % escape(command)
    )


def dashboard_page(devices: list[Device], active_ports: set[int]) -> str:
    cards = [
        '<form method="post" action="/add">'
        + '<input name="name" placeholder="Название устройства" required>'
        + "<button>Добавить</button></form>"
    ]
    for device in devices:
        rid = escape(device.id, quote=True)
        connected = device.sshport in active_ports and device.luciport in active_ports
        status = "Подключён" if connected else "Недоступен"
        cards.append(
            (
                "<article><h2>%s</h2><p>%s</p>"
                + '<a target="_blank" rel="noreferrer" href="/open/%s">'
                + "Открыть LuCI</a>"
                + "<p>SSH — выполните на сервере:</p>"
                + "<pre>ssh -p %d root@127.0.0.1</pre>"
                + '<form method="post" action="/delete">'
                + '<input type="hidden" name="id" value="%s">'
                + "<button>Удалить</button></form></article>"
            )
            % (
                escape(device.name),
                status,
                rid,
                device.sshport,
                rid,
            )
        )
    cards.append(
        "<article><h2>Конфигурация</h2>"
        + "<p>Архив для переноса сервера: устройства, ключ администратора "
        + "и SSH-ключ сервера. Храните его как пароль.</p>"
        + '<a href="/export">Скачать (tar.gz)</a></article>'
    )
    cards.append('<form method="post" action="/logout"><button>Выйти</button></form>')
    return layout("".join(cards))


def deleted_page() -> str:
    return layout(
        "<p>Устройство удалено. Ключ отозван, активный туннель закрыт.</p>"
        + '<a href="/">К списку</a>'
    )
