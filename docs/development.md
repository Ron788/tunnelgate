# Разработка

## Проверки

Зависимости Python — только стандартная библиотека:

```sh
python3 -m unittest discover -s server -p 'test_*.py' -v
sh -n client/install.sh client/tunnel.sh client/tunnelgate.init \
    deploy/install.sh deploy/push-client.sh deploy/update-server.sh
pyright server deploy/import_config.py
```

## Структура

- `client/` — установщик install.sh, tunnel.sh (запуск туннеля) и шаблон
  procd-службы tunnelgate.init.
- `server/` — точка входа main.py и пакет tunnelgate: настройки, хранилище
  SQLite, логика туннелей, HTTP-обработчики, HTML-страницы, экспорт
  конфигурации для переноса сервера (backup.py: маршрут /export панели
  и CLI на сервере) и общий TLS-gate для Caddy.
- `deploy/` — install.sh (установка, обновление и импорт архива
  `--import`), import_config.py (проверка архива при импорте),
  push-client.sh (доставка клиента на устройство по SSH),
  update-server.sh (обновление сервера из локальной копии) и files/ с
  шаблонами sshd и systemd-юнитов (расширение .in; install.sh подставляет
  в них имя экземпляра, пути и порты).

## Интеграционные тесты

Интеграционные тесты запускают панель и подставной LuCI на loopback,
проверяют вход, регистрацию, запрет повторного токена, привязку портов,
доступ через прокси, проверку Origin, удаление, настраиваемый диапазон
портов, TLS-gate, а также экспорт конфигурации из панели, валидацию
архива deploy/import_config.py (включая подделанные архивы) и
восстановление панели из архива без перерегистрации устройств. Они не
устанавливают системные службы. Проверка
настоящих туннелей, DNS, сертификатов и восстановления после перезагрузки
проводится на целевом сервере и реальном OpenWrt.
