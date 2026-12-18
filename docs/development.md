# Разработка

## Проверки

Зависимости Python — только стандартная библиотека:

```sh
python3 -m unittest discover -s server -p 'test_*.py' -v
sh -n client/install.sh client/tunnel.sh client/tunnelgate.init \
    deploy/install.sh deploy/push-client.sh deploy/update-server.sh
pyright server
```

## Структура

- `client/` — установщик install.sh, tunnel.sh (запуск туннеля) и шаблон
  procd-службы tunnelgate.init.
- `server/` — точка входа main.py и пакет tunnelgate: настройки, хранилище
  SQLite, логика туннелей, HTTP-обработчики, HTML-страницы и общий
  TLS-gate для Caddy.
- `deploy/` — install.sh (установка и обновление сервера),
  push-client.sh (доставка клиента на устройство по SSH),
  update-server.sh (обновление сервера из локальной копии) и files/ с
  шаблонами sshd и systemd-юнитов (расширение .in; install.sh подставляет
  в них имя экземпляра, пути и порты).

## Интеграционные тесты

Интеграционные тесты запускают панель и подставной LuCI на loopback,
проверяют вход, регистрацию, запрет повторного токена, привязку портов,
доступ через прокси, проверку Origin, удаление, настраиваемый диапазон
портов и TLS-gate. Они не устанавливают системные службы. Проверка
настоящих туннелей, DNS, сертификатов и восстановления после перезагрузки
проводится на целевом сервере и реальном OpenWrt.
