"""Espion réseau : se place entre deux machines et enregistre tout ce qui passe en HTTP. Sans droits root.

    python3 -m outils.espion --ecoute 8081 --vers 8080 --mots Amina 699112233 demo-kaman-2026

Puis lancer le client à travers lui : python3 client.py --serveur http://localhost:8081
Le fichier capture.pcap s'ouvre dans Wireshark. Au départ, un envoi témoin NON protégé montre que l'espion sait lire.
"""
import argparse
import asyncio
import json
import struct
import time
from collections import Counter

ROUGE, VERT, GRIS, FIN = "\033[1;31m", "\033[1;32m", "\033[90m", "\033[0m"


class Pcap:
    """Écrit les octets captés au format pcap (IPv4 sans couche Ethernet), avec des en-têtes TCP reconstitués."""

    def __init__(self, chemin):
        self.f = open(chemin, "wb", 0)
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))

    def paquet(self, src, dst, seq, ack, drapeaux, donnees=b""):
        tcp = struct.pack("!HHIIBBHHH", src, dst, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, 5 << 4, drapeaux, 65535, 0, 0)
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40 + len(donnees), 0, 0, 64, 6, 0, b"\x7f\0\0\1", b"\x7f\0\0\1")
        somme = sum(struct.unpack("!10H", ip))
        somme = (somme & 0xFFFF) + (somme >> 16)
        ip = ip[:10] + struct.pack("!H", ~(somme + (somme >> 16)) & 0xFFFF) + ip[12:]
        t = time.time()
        trame = ip + tcp + donnees
        self.f.write(struct.pack("<IIII", int(t), int(t % 1 * 1e6), len(trame), len(trame)) + trame)


class Espion:
    def __init__(self, ecoute, vers, mots, pcap):
        self.ecoute, self.vers, self.mots, self.pcap = ecoute, vers, mots, pcap
        self.trouves, self.octets, self.messages = Counter(), 0, 0

    def montrer(self, sens, donnees):
        texte = donnees.decode("utf-8", "replace")
        self.octets += len(donnees)
        self.messages += 1
        vus = [m for m in self.mots if m.lower() in texte.lower()]
        self.trouves.update(vus)
        premiere, _, reste = texte.partition("\r\n")
        corps = reste.partition("\r\n\r\n")[2].strip() or ("" if "\r\n" in texte else texte)
        print(f"{GRIS}{time.strftime('%H:%M:%S')} {sens}{FIN} {premiere[:90] if reste else ''}")
        if corps:
            print(f"   {corps[:230]}{'…' if len(corps) > 230 else ''}")
        print(f"   {ROUGE}LISIBLE : {', '.join(vus)}{FIN}" if vus else f"   {VERT}aucun mot recherché{FIN}", flush=True)

    async def connexion(self, lecteur, ecrivain):
        try:
            l2, e2 = await asyncio.open_connection("127.0.0.1", self.vers)
        except OSError:
            print(f"Rien n'écoute sur le port {self.vers}")
            return ecrivain.close()
        port = ecrivain.get_extra_info("peername")[1]
        seq = {"→": 1, "←": 1}
        self.pcap.paquet(port, self.ecoute, 0, 0, 0x02)
        self.pcap.paquet(self.ecoute, port, 0, 1, 0x12)
        self.pcap.paquet(port, self.ecoute, 1, 1, 0x10)

        async def passer(source, cible, sens):
            a, b = (port, self.ecoute) if sens == "→" else (self.ecoute, port)
            retour = "←" if sens == "→" else "→"
            try:
                while donnees := await source.read(32768):
                    self.pcap.paquet(a, b, seq[sens], seq[retour], 0x18, donnees)
                    seq[sens] += len(donnees)
                    self.montrer(sens, donnees)
                    cible.write(donnees)
                    await cible.drain()
            except OSError:
                pass
            cible.close()
        await asyncio.gather(passer(lecteur, e2, "→"), passer(l2, ecrivain, "←"))

    async def temoin(self):
        """Ce que donnerait le même formulaire sans protection. Le serveur refuse d'ailleurs cet envoi."""
        print("\n=== TÉMOIN : le même type d'envoi SANS protection ===")
        mots = dict(enumerate(self.mots))
        corps = json.dumps({"identifiant": "amina", "valeurs": list(mots.values())}, ensure_ascii=False).encode()
        l, e = await asyncio.open_connection("127.0.0.1", self.ecoute)
        e.write(b"POST /api/connexion HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\n"
                b"Content-Length: " + str(len(corps)).encode() + b"\r\n\r\n" + corps)
        await e.drain()
        await l.read()
        e.close()
        await asyncio.sleep(0)
        print("=== FIN DU TÉMOIN. Tout ce qui suit est le trafic réel de l'application ===\n", flush=True)
        self.trouves, self.octets, self.messages = Counter(), 0, 0

    async def lancer(self, temoin):
        serveur = await asyncio.start_server(self.connexion, "127.0.0.1", self.ecoute)
        if temoin:
            await self.temoin()
        async with serveur:
            await serveur.serve_forever()


def main():
    p = argparse.ArgumentParser(prog="outils.espion")
    p.add_argument("--ecoute", type=int, default=8081)
    p.add_argument("--vers", type=int, default=8080)
    p.add_argument("--mots", nargs="+", default=["Amina", "699112233", "demo-kaman-2026", "Acte de"])
    p.add_argument("--pcap", default="capture.pcap")
    p.add_argument("--sans-temoin", action="store_true")
    a = p.parse_args()
    espion = Espion(a.ecoute, a.vers, a.mots, Pcap(a.pcap))
    print(f"Espion : {a.ecoute} vers {a.vers}. Mots recherchés : {', '.join(a.mots)}. Ctrl+C pour le bilan.", flush=True)
    try:
        asyncio.run(espion.lancer(not a.sans_temoin))
    except KeyboardInterrupt:
        pass
    bilan = ", ".join(f"{m} ({n})" for m, n in espion.trouves.items())
    print(f"\nBilan du trafic réel : {espion.messages} messages, {espion.octets} octets. "
          + (f"{ROUGE}Lisible : {bilan}{FIN}" if bilan else f"{VERT}Aucun mot recherché n'est lisible.{FIN}")
          + f" Capture : {a.pcap}")


if __name__ == "__main__":
    main()
