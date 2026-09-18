from scapy.all import rdpcap, IP, TCP, UDP, ICMP, DNS, DNSQR
from collections import defaultdict, deque
from colorama import Fore, Style, init
import sys

init(autoreset=True)

# limite de portas diferentes pra considerar port scan
# 15 foi o que funcionou melhor nos testes que fiz, mas dá pra ajustar dependendo do tráfego
PORT_SCAN_THRESHOLD = 15
TIME_WINDOW_SEC = 10  # janela de tempo (segundos) pra considerar as tentativas "rápidas demais"

# Valores iniciais: ajuste conforme o volume normal da rede.
SYN_FLOOD_THRESHOLD = 100
SYN_FLOOD_TIME_WINDOW_SEC = 10
ICMP_SWEEP_THRESHOLD = 20
ICMP_SWEEP_TIME_WINDOW_SEC = 10
DNS_NAME_LENGTH_THRESHOLD = 50
DNS_QUERY_THRESHOLD = 100
DNS_TIME_WINDOW_SEC = 10


def detect_syn_flood(packets):
    pending = {}
    attempts = []
    mask = 0xFFFFFFFF

    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            continue
        ip, tcp = pkt[IP], pkt[TCP]
        flags = int(tcp.flags)
        connection = (ip.src, ip.dst, tcp.sport, tcp.dport)

        if flags & 0x02 and not flags & (0x10 | 0x04):
            key = connection + (int(tcp.seq),)
            attempt = {"ts": float(pkt.time), "src": ip.src, "done": False}
            attempts.append(attempt)
            state = pending.setdefault(key, {"attempts": [], "server_seqs": set()})
            # Retransmissões também consomem recursos e contam como pacotes SYN.
            state["attempts"].append(attempt)
        elif flags & 0x12 == 0x12 and not flags & 0x04:
            reverse = (ip.dst, ip.src, tcp.dport, tcp.sport)
            key = reverse + ((int(tcp.ack) - 1) & mask,)
            if key in pending:
                pending[key]["server_seqs"].add(int(tcp.seq))
        elif flags & 0x10 and not flags & (0x02 | 0x04):
            key = connection + ((int(tcp.seq) - 1) & mask,)
            state = pending.get(key)
            # Um ACK qualquer não comprova que este handshake terminou.
            if state and ((int(tcp.ack) - 1) & mask) in state["server_seqs"]:
                for attempt in state["attempts"]:
                    attempt["done"] = True
                del pending[key]

    windows = defaultdict(deque)
    alerted = set()
    alerts = []
    # A captura completa evita acusar SYNs cujo ACK chega mais tarde.
    for attempt in attempts:
        if attempt["done"]:
            continue
        src, ts = attempt["src"], attempt["ts"]
        window = windows[src]
        window.append(ts)
        while window and ts - window[0] > SYN_FLOOD_TIME_WINDOW_SEC:
            window.popleft()
        if len(window) >= SYN_FLOOD_THRESHOLD and src not in alerted:
            alerts.append({"type": "SYN_FLOOD", "src": src,
                           "syns": len(window), "timespan": round(ts - window[0], 2)})
            alerted.add(src)
    return alerts


def detect_icmp_sweep(packets):
    windows = defaultdict(deque)
    destinations = defaultdict(lambda: defaultdict(int))
    alerted = set()
    alerts = []
    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(ICMP)) or pkt[ICMP].type != 8:
            continue
        src, dst, ts = pkt[IP].src, pkt[IP].dst, float(pkt.time)
        window, counts = windows[src], destinations[src]
        window.append((ts, dst))
        counts[dst] += 1
        while window and ts - window[0][0] > ICMP_SWEEP_TIME_WINDOW_SEC:
            _, old_dst = window.popleft()
            counts[old_dst] -= 1
            if counts[old_dst] == 0:
                del counts[old_dst]
        # Pings repetidos para um único host não caracterizam uma varredura.
        if len(counts) >= ICMP_SWEEP_THRESHOLD and src not in alerted:
            alerts.append({"type": "ICMP_SWEEP", "src": src,
                           "destinations": len(counts),
                           "timespan": round(ts - window[0][0], 2)})
            alerted.add(src)
    return alerts


def detect_dns_tunneling(packets):
    windows = defaultdict(deque)
    alerted = set()
    alerts = []
    for pkt in packets:
        if not (pkt.haslayer(IP) and pkt.haslayer(DNS)) or pkt[DNS].qr != 0:
            continue
        questions = [question for question in pkt[DNS].qd if isinstance(question, DNSQR)]
        if not questions:
            continue
        src, ts = pkt[IP].src, float(pkt.time)
        window = windows[src]
        window.append(ts)
        while window and ts - window[0] > DNS_TIME_WINDOW_SEC:
            window.popleft()
        # O ponto final representa a raiz DNS e não faz parte do nome medido.
        name = max((q.qname.rstrip(b".") for q in questions), key=len)
        if len(name) > DNS_NAME_LENGTH_THRESHOLD and (src, "long_name") not in alerted:
            alerts.append({"type": "DNS_TUNNELING", "src": src, "reason": "long_name",
                           "name": name.decode("ascii", errors="backslashreplace"),
                           "length": len(name)})
            alerted.add((src, "long_name"))
        if len(window) >= DNS_QUERY_THRESHOLD and (src, "high_volume") not in alerted:
            alerts.append({"type": "DNS_TUNNELING", "src": src, "reason": "high_volume",
                           "queries": len(window), "timespan": round(ts - window[0], 2)})
            alerted.add((src, "high_volume"))
    return alerts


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

# Ordenação só nas novas regras preserva o comportamento original do port scan.
ordered_packets = sorted(packets, key=lambda pkt: float(pkt.time))
anomalies.extend(detect_syn_flood(ordered_packets))
anomalies.extend(detect_icmp_sweep(ordered_packets))
anomalies.extend(detect_dns_tunneling(ordered_packets))

# resultado final
if not anomalies:
    print(Fore.GREEN + "[OK] Nenhuma anomalia detectada.")
else:
    print(Fore.RED + f"[!] {len(anomalies)} anomalia(s) detectada(s):\n")
    for a in anomalies:
        if a["type"] == "PORT_SCAN":
            detail = f"{a['ports']} portas em {a['timespan']}s"
        elif a["type"] == "SYN_FLOOD":
            detail = f"{a['syns']} SYNs sem handshake completo em {a['timespan']}s"
        elif a["type"] == "ICMP_SWEEP":
            detail = f"{a['destinations']} destinos de ping em {a['timespan']}s"
        elif a["reason"] == "long_name":
            detail = f"nome DNS com {a['length']} caracteres: {a['name']!r}"
        else:
            detail = f"{a['queries']} queries DNS em {a['timespan']}s"
        print(
            Fore.YELLOW + f"  [{a['type']}] "
            + Style.RESET_ALL
            + f"IP {a['src']} → {detail}"
        )

# resumo geral do trafego, independente de ter dado alerta ou nao
print(f"\n[*] IPs únicos vistos: {len(ip_ports)}")
top5 = sorted(ip_ports.items(), key=lambda x: len(x[1]), reverse=True)[:5]
print("[*] Top 5 IPs por número de portas acessadas:")
for ip, ports in top5:
    print(f"    {ip:20s} → {len(ports)} porta(s)")