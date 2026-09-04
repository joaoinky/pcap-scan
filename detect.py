from scapy.all import rdpcap, IP, TCP, UDP
from collections import defaultdict
from colorama import Fore, Style, init
import sys

init(autoreset=True)

# limite de portas diferentes pra considerar port scan
# 15 foi o que funcionou melhor nos testes que fiz, mas dá pra ajustar dependendo do tráfego
PORT_SCAN_THRESHOLD = 15
TIME_WINDOW_SEC = 10  # janela de tempo (segundos) pra considerar as tentativas "rápidas demais"

# arquivo pcap escolhido por linha de comando, fallback cai em um pcap padrão
PCAP_FILE = sys.argv[1] if len(sys.argv) > 1 else "sample.pcap"

packets = rdpcap(PCAP_FILE)
print(f"[*] {len(packets)} pacotes carregados de '{PCAP_FILE}'\n")

# aqui é guardado, pra cada IP de origem, quais portas ele tentou acessar
# e quando foi a primeira vez que o IP apareceu
ip_ports = defaultdict(set)       # ip -> conjunto de portas (set pra nao contar porta repetida)
ip_first_ts = defaultdict(float)  # ip -> timestamp do primeiro pacote dele
anomalies = []

for pkt in packets:
    # pacotes sem camada IP (tipo ARP) nao interessam aqui, entao pula
    if not pkt.haslayer(IP):
        continue

    ip_src = pkt[IP].src
    ip_dst = pkt[IP].dst
    ts = float(pkt.time)

    # se for a primeira vez esse IP aparece, seu horário é salvo
    if ip_src not in ip_first_ts:
        ip_first_ts[ip_src] = ts

    # porta de destino pode vir de TCP ou UDP, dependendo do pacote
    dst_port = None
    if pkt.haslayer(TCP):
        dst_port = pkt[TCP].dport
    elif pkt.haslayer(UDP):
        dst_port = pkt[UDP].dport

    if dst_port is not None:
        ip_ports[ip_src].add(dst_port)

    # checagem de port scan: muitas portas diferentes num intervalo curto de tempo
    n_ports = len(ip_ports[ip_src])
    time_span = ts - ip_first_ts[ip_src]

    if n_ports >= PORT_SCAN_THRESHOLD and time_span <= TIME_WINDOW_SEC:
        alert = {
            "type": "PORT_SCAN",
            "src": ip_src,
            "dst": ip_dst,
            "ports": n_ports,
            "timespan": round(time_span, 2),
        }
 
        # sem esse if, o mesmo IP ia gerar um alerta pra CADA pacote seguinte
        #(ja que ele continua batendo no threshold pacote apos pacote), entao 
        #só guardo se for diferente do ultimo alerta ja registrado
        if not anomalies or anomalies[-1]["src"] != ip_src:
            anomalies.append(alert)

# resultado final
if not anomalies:
    print(Fore.GREEN + "[OK] Nenhuma anomalia detectada.")
else:
    print(Fore.RED + f"[!] {len(anomalies)} anomalia(s) detectada(s):\n")
    for a in anomalies:
        print(
            Fore.YELLOW + f"  [{a['type']}] "
            + Style.RESET_ALL
            + f"IP {a['src']} → {a['ports']} portas em {a['timespan']}s"
        )

# resumo geral do trafego, independente de ter dado alerta ou nao
print(f"\n[*] IPs únicos vistos: {len(ip_ports)}")
top5 = sorted(ip_ports.items(), key=lambda x: len(x[1]), reverse=True)[:5]
print("[*] Top 5 IPs por número de portas acessadas:")
for ip, ports in top5:
    print(f"    {ip:20s} → {len(ports)} porta(s)")