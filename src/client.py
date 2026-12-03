#!/usr/bin/env python3
"""client.py - entry point of the VC client.

Starts the network core and a local web UI (raw-socket HTTP server) and prints the URL
to open in your browser.

Run:  python client.py --server 127.0.0.1:9000 --key "my secret" --ui-port 8080
Several clients on one machine: use a different --ui-port for each one.
"""
import argparse
import logging
import os
import socket
import sys
import threading
import webbrowser

from client_core import ClientCore
from webui import WebUI


def main():
    ap = argparse.ArgumentParser(description="VC collaboration client (web UI)")
    ap.add_argument("--server", default="127.0.0.1:9000", help="server HOST:PORT (UDP)")
    ap.add_argument("--key", default=os.environ.get("VC_KEY", "vc-demo-key"),
                    help="shared secret (must be identical to the server's --key)")
    ap.add_argument("--ui-host", default="127.0.0.1")
    ap.add_argument("--ui-port", type=int, default=8080)
    ap.add_argument("--download-dir", default=None, help="where received files are saved")
    ap.add_argument("--loss", type=float, default=0.0, help="simulate outgoing packet loss (0..1)")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S")

    host, _, port = a.server.rpartition(":")
    try:
        server = (socket.gethostbyname(host or "127.0.0.1"), int(port))
    except (socket.gaierror, ValueError):
        sys.exit(f"Invalid --server '{a.server}' (expected HOST:PORT)")

    core = ClientCore(server, a.key, a.download_dir or f"downloads-{a.ui_port}", a.loss)
    web_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
    if not os.path.isdir(web_dir):
        alt = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")
        if os.path.isdir(alt):
            web_dir = alt
    try:
        ui = WebUI(core, a.ui_host, a.ui_port, web_dir)
    except OSError as e:
        sys.exit(f"Cannot open UI port {a.ui_port}: {e} (try another --ui-port)")

    url = f"http://{a.ui_host}:{a.ui_port}/"
    print(f"VC client -> server {server[0]}:{server[1]}   UI: {url}   (Ctrl+C to quit)")
    if not a.no_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        ui.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        core.logout()
        ui.stop()


if __name__ == "__main__":
    main()
    # tui muốn lấy huy hiệu YOLO xcxcxc
