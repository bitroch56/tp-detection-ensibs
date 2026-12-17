#!/usr/bin/env python3
"""Client Modbus/TCP du TP : trafic legitime, puis trame UMAS 0x5A.

A executer depuis DEBIAN-13-CLI-2, qui joue le role de la machine compromise.
L'automate simule ne connait pas le code fonction 0x5A et repond par une
exception "illegal function" : c'est normal, seule compte la presence de la
requete sur le reseau, ou la sonde Suricata l'observe.

Usage : python3 modbus_client.py [ip_automate]
"""
import socket
import struct
import sys
import time

PLC = sys.argv[1] if len(sys.argv) > 1 else "192.168.2.50"
PORT = 502
UNIT = 1


def trame(tid, pdu):
    """En-tete MBAP (tid, protocol id 0, length, unit id) suivi du PDU."""
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, UNIT) + pdu


def envoyer(sock, tid, pdu, libelle):
    sock.sendall(trame(tid, pdu))
    try:
        rep = sock.recv(512)
    except socket.timeout:
        print(f"[{tid}] {libelle} -> pas de reponse")
        return
    print(f"[{tid}] {libelle} -> {rep.hex()}")
    if len(rep) > 8 and rep[7] & 0x80:
        print(f"      exception Modbus, code {rep[8]}")


def main():
    with socket.create_connection((PLC, PORT), timeout=5) as s:
        print(f"--- Phase 1 : trafic legitime vers {PLC}:{PORT} ---")
        envoyer(s, 1, struct.pack(">BHH", 3, 0, 2), "FC3 lecture consigne et mode")
        envoyer(s, 2, struct.pack(">BHH", 4, 0, 3), "FC4 lecture temperature, niveau, cycles")
        envoyer(s, 3, struct.pack(">BHH", 1, 0, 3), "FC1 lecture pompe, vanne, chauffage")
        envoyer(s, 4, struct.pack(">BHH", 2, 0, 2), "FC2 lecture alarmes")
        envoyer(s, 5, struct.pack(">BHH", 6, 0, 650), "FC6 consigne a 65.0 C")
        envoyer(s, 6, struct.pack(">BHH", 5, 0, 0xFF00), "FC5 demarrage pompe")

        time.sleep(2)

        print("--- Phase 2 : trame qui ne devrait jamais exister ---")
        envoyer(s, 7, struct.pack(">BB", 0x5A, 0x02), "FC 0x5A UMAS")


if __name__ == "__main__":
    main()
