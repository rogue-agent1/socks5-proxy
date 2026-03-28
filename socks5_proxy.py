#!/usr/bin/env python3
"""socks5_proxy - SOCKS5 proxy server from scratch."""
import argparse, socket, struct, threading, select

def handle_client(client):
    # Greeting
    ver, nmethods = struct.unpack('BB', client.recv(2))
    methods = client.recv(nmethods)
    client.sendall(struct.pack('BB', 5, 0))  # No auth
    # Request
    ver, cmd, _, atyp = struct.unpack('BBBB', client.recv(4))
    if atyp == 1:  # IPv4
        addr = socket.inet_ntoa(client.recv(4))
    elif atyp == 3:  # Domain
        length = client.recv(1)[0]
        addr = client.recv(length).decode()
    elif atyp == 4:  # IPv6
        addr = socket.inet_ntop(socket.AF_INET6, client.recv(16))
    else:
        client.close(); return
    port = struct.unpack('>H', client.recv(2))[0]
    if cmd != 1:  # Only CONNECT
        client.sendall(struct.pack('BBBBIH', 5, 7, 0, 1, 0, 0)); client.close(); return
    try:
        remote = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        remote.settimeout(10); remote.connect((addr, port))
        bind = remote.getsockname()
        reply = struct.pack('BBBB', 5, 0, 0, 1) + socket.inet_aton(bind[0]) + struct.pack('>H', bind[1])
        client.sendall(reply)
        print(f"CONNECT {addr}:{port}")
    except Exception as e:
        client.sendall(struct.pack('BBBBIH', 5, 5, 0, 1, 0, 0)); client.close(); return
    # Relay
    while True:
        r, _, _ = select.select([client, remote], [], [], 60)
        if not r: break
        for s in r:
            data = s.recv(8192)
            if not data: client.close(); remote.close(); return
            (remote if s is client else client).sendall(data)

def main():
    p = argparse.ArgumentParser(description="SOCKS5 proxy")
    p.add_argument("-p", "--port", type=int, default=1080)
    args = p.parse_args()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(('0.0.0.0', args.port)); sock.listen(5)
    print(f"SOCKS5 proxy on :{args.port}")
    try:
        while True:
            client, addr = sock.accept()
            threading.Thread(target=handle_client, args=(client,), daemon=True).start()
    except KeyboardInterrupt: sock.close()

if __name__ == "__main__":
    main()
