#!/usr/bin/env python3
"""Prueba de humo de Zeus: se conecta, se registra y comprueba bienvenida, ISON y WATCH.

Uso: tools/prueba-arranque.py [host] [puerto]     (por defecto 127.0.0.1 6667)
Sale con codigo 0 si todo responde bien y con 1 si algo falla (e imprime lo recibido).
"""
import socket
import sys
import time

host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 6667
nick = "ci_prueba"

recibido = []


def leer(s, hasta, espera=10.0):
    """Lee lineas hasta que alguna contenga `hasta`; contesta a los PING. Devuelve la linea o None."""
    fin = time.time() + espera
    buf = ""
    while time.time() < fin:
        try:
            datos = s.recv(4096)
        except socket.timeout:
            continue
        if not datos:
            break
        buf += datos.decode(errors="replace")
        while "\r\n" in buf:
            linea, buf = buf.split("\r\n", 1)
            recibido.append(linea)
            if linea.startswith("PING"):
                s.sendall(("PONG" + linea[4:] + "\r\n").encode())
            if hasta in linea:
                return linea
    return None


def fallo(motivo):
    print("FALLO:", motivo)
    print("--- lo recibido (ultimas 25 lineas) ---")
    print("\n".join(recibido[-25:]))
    sys.exit(1)


try:
    s = socket.create_connection((host, port), timeout=5)
except OSError as e:
    fallo("no se pudo conectar a %s:%d (%s)" % (host, port, e))
s.settimeout(1)
s.sendall(("NICK %s\r\nUSER %s 0 * :prueba\r\n" % (nick, nick)).encode())
if not leer(s, " 001 "):
    fallo("no llego la bienvenida (001)")
print("ok: bienvenida (001)")

s.sendall(("ISON %s nadie_xx\r\n" % nick).encode())
linea = leer(s, " 303 ", 5)
if not linea or nick not in linea.split(":", 2)[-1].split():
    fallo("ISON no devolvio el nick conectado (303)")
print("ok: ISON (303)")

s.sendall(b"WATCH +nadie_xx\r\n")
if not leer(s, " 605 ", 5):
    fallo("WATCH no respondio 605 para un nick desconectado")
print("ok: WATCH (605)")

s.sendall(b"QUIT :fin\r\n")
s.close()
print("Todo correcto.")
