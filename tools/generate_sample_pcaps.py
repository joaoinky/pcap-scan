"""Gera capturas sintéticas determinísticas para leitura offline; não usa a rede."""
from pathlib import Path

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, wrpcap

DESTINO = "203.0.113.10"
INICIO = 1_700_000_000


def registro(origem, camada, instante, destino=DESTINO):
    pacote = IP(src=origem, dst=destino) / camada
    pacote.time = INICIO + instante
    return pacote


def consulta(origem, instante, nome="example.com"):
    return registro(
        origem, UDP(sport=53000, dport=53) / DNS(rd=1, qd=DNSQR(qname=nome)),
        instante,
    )


def benignos():
    cliente = "192.0.2.20"
    return [
        registro(cliente, TCP(sport=49152, dport=443, flags="S", seq=10), 0),
        registro(DESTINO, TCP(sport=443, dport=49152, flags="SA", seq=20, ack=11), 0.1, cliente),
        registro(cliente, TCP(sport=49152, dport=443, flags="A", seq=11, ack=21), 0.2),
        consulta(cliente, 0.3),
        consulta(cliente, 0.4),
        registro(cliente, ICMP(type=8), 0.5),
        registro(cliente, ICMP(type=8), 0.6),
    ]


def indicadores():
    # Registros fictícios para cruzar os limiares do analisador offline.
    yield from (registro("192.0.2.31", UDP(sport=54000, dport=40000+i), 1+i/20)
                for i in range(15))
    yield from (registro("192.0.2.32", TCP(sport=50000+i, dport=443, flags="S", seq=i), 1+i/20)
                for i in range(100))
    yield from (registro("192.0.2.33", ICMP(type=8), 1+i/20, f"198.51.100.{i+1}")
                for i in range(20))
    yield consulta("192.0.2.34", 1, "a"*44 + ".example.com")
    yield from (consulta("192.0.2.34", 1+i/20) for i in range(1, 100))


def main():
    destino = Path(__file__).resolve().parents[1] / "samples"
    destino.mkdir(exist_ok=True)
    normal = benignos()
    wrpcap(str(destino / "clean.pcap"), normal)
    wrpcap(str(destino / "attack.pcap"),
           sorted([*normal, *indicadores()], key=lambda pacote: pacote.time))


if __name__ == "__main__":
    main()
