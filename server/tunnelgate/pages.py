from html import escape

from . import __version__
from .storage import Device


def layout(body: str) -> str:
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        + '<meta name="viewport" content="width=device-width, initial-scale=1">'
        + "<title>Tunnelgate</title>"
        + "<style>body{font:16px system-ui;max-width:960px;margin:40px auto;"
        + "padding:16px;background:#f5f7fa;color:#182332}"
        + "article,.panel{padding:16px;background:white;margin:12px 0;border-radius:10px}"
        + ".row{display:flex;flex-wrap:wrap;align-items:center;gap:8px 16px}"
        + ".device{padding:10px 12px;margin:6px 0;font-size:.9rem}"
        + ".device h2{font-size:1rem;margin:0;flex:1 1 10rem;overflow-wrap:anywhere}"
        + ".device button{padding:3px 6px}.online{color:#14643d}"
        + ".warning{color:#914b13}small,.offline{color:#4b5868}"
        + "input,button,select{font:inherit;padding:6px;max-width:100%;box-sizing:border-box}"
        + "a{color:#1760b5}pre{white-space:pre-wrap;overflow-wrap:anywhere}"
        + "</style><h1>Tunnelgate</h1>"
        + body
    )


def login_page() -> str:
    return layout(
        '<form class="panel row" method="post" action="/login">'
        + '<label for="admin-key">Admin key</label>'
        + '<input type="password" id="admin-key" name="key" required>'
        + "<button>Sign in</button>"
        + "</form>"
    )


def message_page(message: str) -> str:
    return layout(f"<p>{escape(message)}</p>")


def enrolled_page(public_url: str, token: str) -> str:
    command = f"cd /tmp/tunnelgate\nsh install.sh '{public_url}' '{token}'"
    return layout(
        "<h2>Device added</h2>"
        + "<p>The enrollment token expires in one hour. Copy the client/ directory "
        + "to /tmp/tunnelgate on the device, then run:</p>"
        + f'<pre>{escape(command)}</pre><a href="/">Back to devices</a>'
    )


def ssh_generator(devices: list[Device]) -> str:
    options = "".join(
        f'<option value="{device.sshport}">{escape(device.name)} ({device.sshport})</option>'
        for device in devices
    )
    return (
        '<details class="panel"><summary>SSH command generator</summary>'
        + "<p>Run this command on the Tunnelgate server.</p>"
        + '<label for="ssh-device">Device</label> '
        + f'<select id="ssh-device">{options}</select>'
        + f'<pre id="ssh-command">ssh -p {devices[0].sshport} root@127.0.0.1</pre>'
        + """<script>
const device = document.getElementById('ssh-device');
const command = document.getElementById('ssh-command');
function updateCommand() {
    command.textContent = `ssh -p ${device.value} root@127.0.0.1`;
}
device.addEventListener('change', updateCommand);
updateCommand();
</script></details>"""
    )


def dashboard_page(devices: list[Device], active_ports: set[int]) -> str:
    cards = [
        f"<p><small>Server version: {__version__}</small></p>"
        + '<form class="panel row" method="post" action="/add">'
        + '<label for="device-name">Device name</label>'
        + '<input name="name" id="device-name" maxlength="100" required>'
        + "<button>Add device</button></form>"
    ]
    for device in devices:
        rid = escape(device.id, quote=True)
        connected = device.sshport in active_ports and device.luciport in active_ports
        status = (
            '<span class="online">Online</span>'
            if connected
            else '<span class="offline">Offline</span>'
        )
        version = escape(device.client_version or "Unknown")
        if device.client_version and (
            device.client_version.partition(".")[0] != __version__.partition(".")[0]
        ):
            version += ' <strong class="warning">(major version differs)</strong>'
        cards.append(
            f'<article class="device row"><h2>{escape(device.name)}</h2>{status}'
            + f"<span>SSH: {device.sshport}</span>"
            + f"<span>Client at enrollment: {version}</span>"
            + f'<a target="_blank" rel="noreferrer" href="/open/{rid}">LuCI</a>'
            + '<form method="post" action="/delete">'
            + f'<input type="hidden" name="id" value="{rid}">'
            + "<button>Delete</button></form></article>"
        )
    if devices:
        cards.append(ssh_generator(devices))
    else:
        cards.append("<p>No devices yet.</p>")
    cards.append(
        '<details class="panel"><summary>Configuration backup</summary>'
        + "<p>The archive contains devices, the admin key and the SSH host key. "
        + "Keep it as safe as a password.</p>"
        + '<a href="/export">Download (tar.gz)</a></details>'
    )
    cards.append(
        '<form method="post" action="/logout"><button>Sign out</button></form>'
    )
    return layout("".join(cards))


def deleted_page() -> str:
    return layout(
        "<p>Device deleted. Its key was revoked and any active tunnel was closed.</p>"
        + '<a href="/">Back to devices</a>'
    )
