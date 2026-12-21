#!/usr/bin/env python3
"""Expose local serial (COM) ports over raw TCP, one TCP server per port.

Each serial port is opened once and relayed bidirectionally to every connected
TCP client (fan-out): bytes from the port go to all clients, bytes from any
client go to the port. DTR/RTS are held released so opening a port does not
reset an attached ESP32 (EN/BOOT).

Default map (edit MAP or pass COM=HOST:PORT args):
  Hub USB console  COM9  -> 192.168.1.196:21009
  Sniffer          COM10 -> 192.168.1.196:21010
  Hub UART         COM11 -> 192.168.1.196:21011

A pyserial URL (socket://, loop://, ...) may be used in place of a COM name.
Needs pyserial. Stop with Ctrl-C.

NOTE: raw TCP, no authentication. Anyone who can reach the bound address can
read from and write to the attached device. Bind to 127.0.0.1 if you do not
want it on the LAN.
"""
import socket
import sys
import threading
import time

import serial

MAP = [
    ("COM9", "192.168.1.196", 21009),
    ("COM10", "192.168.1.196", 21010),
    ("COM11", "192.168.1.196", 21011),
]
BAUD = 460800


def log(msg: str) -> None:
    print(time.strftime("%H:%M:%S ") + msg, flush=True)


class PortBridge:
    def __init__(self, com: str, host: str, tcp_port: int, baud: int):
        self.com, self.host, self.tcp_port, self.baud = com, host, tcp_port, baud
        self.ser = None
        self.clients: list[socket.socket] = []
        self.lock = threading.Lock()

    # --- serial side -------------------------------------------------------
    def open_serial(self):
        if "://" in self.com:
            s = serial.serial_for_url(self.com, baudrate=self.baud, timeout=0.2, do_not_open=True)
        else:
            s = serial.Serial()
            s.port = self.com
            s.baudrate = self.baud
            s.timeout = 0.2
        try:
            s.dtr = False
            s.rts = False
        except Exception:
            pass
        s.open()
        self.ser = s

    def serial_reader(self):
        while True:
            if self.ser is None:
                try:
                    self.open_serial()
                    log(f"{self.com}: opened")
                except Exception as e:
                    log(f"{self.com}: open failed ({e}); retrying in 3s")
                    time.sleep(3.0)
                    continue
            try:
                n = self.ser.in_waiting
                data = self.ser.read(n or 1)
            except Exception as e:
                log(f"{self.com}: read error ({e}); reopening")
                try:
                    self.ser.close()
                except Exception:
                    pass
                self.ser = None
                time.sleep(2.0)
                continue
            if data:
                self.broadcast(data)

    def broadcast(self, data: bytes):
        with self.lock:
            dead = []
            for c in self.clients:
                try:
                    c.sendall(data)
                except Exception:
                    dead.append(c)
            for c in dead:
                self.clients.remove(c)
                try:
                    c.close()
                except Exception:
                    pass

    def write_serial(self, data: bytes):
        if self.ser is not None:
            try:
                self.ser.write(data)
            except Exception as e:
                log(f"{self.com}: write error ({e})")

    # --- TCP side ----------------------------------------------------------
    def serve(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.tcp_port))
        srv.listen(5)
        log(f"{self.com} <-> {self.host}:{self.tcp_port}  listening")
        while True:
            conn, addr = srv.accept()
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with self.lock:
                self.clients.append(conn)
            log(f"{self.com}: client {addr[0]}:{addr[1]} connected ({len(self.clients)} total)")
            threading.Thread(target=self.client_reader, args=(conn, addr), daemon=True).start()

    def client_reader(self, conn: socket.socket, addr):
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                self.write_serial(data)
        except Exception:
            pass
        finally:
            with self.lock:
                if conn in self.clients:
                    self.clients.remove(conn)
            try:
                conn.close()
            except Exception:
                pass
            log(f"{self.com}: client {addr[0]}:{addr[1]} disconnected")

    def start(self):
        threading.Thread(target=self.serial_reader, daemon=True).start()
        threading.Thread(target=self.serve, daemon=True).start()


def parse_args(argv):
    out = []
    for a in argv:
        com, _, hp = a.partition("=")
        host, _, port = hp.rpartition(":")
        out.append((com, host or "0.0.0.0", int(port)))
    return out or MAP


def main():
    mapping = parse_args(sys.argv[1:])
    log(f"pyserial {serial.VERSION}; exposing {len(mapping)} port(s)")
    bridges = [PortBridge(com, host, port, BAUD) for com, host, port in mapping]
    for b in bridges:
        b.start()
    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        log("stopping")


if __name__ == "__main__":
    main()
