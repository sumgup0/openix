"""Send one command to the same user's running Openix LAN broker."""

import socket
import sys
from pathlib import Path

if __name__ == "__main__":
    command = sys.argv[1:] or ["status"]
    if len(command) != 1 or not command[0].isascii() or not command[0].isalpha():
        raise SystemExit("Specify one command, or use help")
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(8)
        try:
            client.connect(str(Path.home() / ".local/share/openix/control.sock"))
            client.sendall(command[0].encode("ascii") + b"\n")
            with client.makefile("r") as response:
                line = response.readline()
        except OSError as exc:
            raise SystemExit(f"Cannot reach local Openix broker: {exc}") from None
    if not line or not line.startswith("OK "):
        raise SystemExit(line.strip() or "No response from broker")
    print(line[3:].strip())
