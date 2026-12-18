import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from collections import Counter

import detect

from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, wrpcap


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def detect(self, rule, packets):
        return getattr(detect, rule)(sorted(packets, key=lambda p: float(p.time)))

    def packet(self, payload, ts=0, dst='10.0.0.2', src='10.0.0.1'):
        packet = IP(src=src, dst=dst) / payload
        packet.time = ts
        return packet

    def syns(self, count=100, spacing=0.01):
        return [self.packet(TCP(sport=1000+i, dport=80, flags='S', seq=i), i*spacing)
                for i in range(count)]

    def port_packets(self, count, start=0, src='10.0.0.1'):
        return [self.packet(TCP(dport=1000+i, flags='S'), start+i/10, src=src)
                for i in range(count)]

    def test_port_scan_14_distinct_ports(self):
        self.assertFalse(self.detect('detect_port_scan', self.port_packets(14)))

    def test_port_scan_15_distinct_ports(self):
        alerts = self.detect('detect_port_scan', self.port_packets(15))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['ports'], 15)
        self.assertEqual(alerts[0]['timespan'], 1.4)

    def test_port_scan_repeated_ports_count_once(self):
        packets = self.port_packets(14)
        packets += [self.packet(TCP(dport=1000), 2+i/100) for i in range(100)]
        self.assertFalse(self.detect('detect_port_scan', packets))
        packets.append(self.packet(UDP(dport=1014), 4))
        self.assertEqual(self.detect('detect_port_scan', packets)[0]['ports'], 15)

    def test_port_scan_later_sliding_burst(self):
        packets = [self.packet(TCP(dport=80), 0), self.packet(ICMP(), 1)]
        packets += self.port_packets(15, start=20)
        alerts = self.detect('detect_port_scan', packets)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['ports'], 15)
        self.assertEqual(alerts[0]['timespan'], 1.4)

    def test_port_scan_window_boundary_and_expiration(self):
        packets = self.port_packets(15)
        packets[-1].time = 10
        self.assertEqual(len(self.detect('detect_port_scan', packets)), 1)
        packets[-1].time = 10.000001
        self.assertFalse(self.detect('detect_port_scan', packets))
        for i, packet in enumerate(packets):
            packet.time = i*11
        self.assertFalse(self.detect('detect_port_scan', packets))

    def test_port_scan_expiration_keeps_recent_repeat(self):
        packets = [self.packet(TCP(dport=1000), 0), self.packet(TCP(dport=1000), 9)]
        packets += [self.packet(TCP(dport=1001+i), 11) for i in range(14)]
        alerts = self.detect('detect_port_scan', packets)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]['ports'], 15)
        self.assertEqual(alerts[0]['timespan'], 2)

    def test_port_scan_alerted_sources_are_not_repeated(self):
        packets = self.port_packets(15)
        packets += self.port_packets(15, start=2, src='10.0.0.3')
        packets += [self.packet(TCP(dport=2000), 4)]
        packets += self.port_packets(15, start=30)
        alerts = self.detect('detect_port_scan', packets)
        self.assertEqual([a['src'] for a in alerts], ['10.0.0.1', '10.0.0.3'])

    def test_port_scan_sources_do_not_share_counts(self):
        packets = self.port_packets(14)
        packets += [self.packet(TCP(dport=2000), 2, src='10.0.0.3')]
        self.assertFalse(self.detect('detect_port_scan', packets))

    def test_port_scan_protocols_and_destinations_share_port_numbers(self):
        packets = [self.packet(UDP(dport=1000+i), i/10, dst=f'10.0.1.{i+1}')
                   for i in range(14)]
        packets += [self.packet(TCP(dport=1000), 2), self.packet(ICMP(), 3)]
        self.assertFalse(self.detect('detect_port_scan', packets))
        packets.append(self.packet(TCP(dport=1014), 4))
        self.assertEqual(self.detect('detect_port_scan', packets)[0]['ports'], 15)

    def test_syn_threshold_and_window(self):
        self.assertEqual(len(self.detect('detect_syn_flood', self.syns())), 1)
        self.assertFalse(self.detect('detect_syn_flood', self.syns(99)))
        self.assertFalse(self.detect('detect_syn_flood', self.syns(spacing=1)))

    def test_complete_handshakes_and_unrelated_ack(self):
        packets = self.syns()
        for i in range(100):
            packets.append(self.packet(TCP(sport=80, dport=1000+i, flags='SA',
                                           seq=500, ack=i+1), 2,
                                       src='10.0.0.2', dst='10.0.0.1'))
            packets.append(self.packet(TCP(sport=1000+i, dport=80, flags='A',
                                           seq=i+1, ack=501), 3))
        self.assertFalse(self.detect('detect_syn_flood', packets))
        for packet in packets:
            if packet[TCP].flags == 'A':
                packet[TCP].ack = 900
        self.assertEqual(len(self.detect('detect_syn_flood', packets)), 1)

    def test_retransmissions_and_sequence_wrap(self):
        packets = [self.packet(TCP(sport=1000, dport=80, flags='S', seq=0xFFFFFFFF), i/100)
                   for i in range(100)]
        self.assertEqual(len(self.detect('detect_syn_flood', packets)), 1)
        packets += [self.packet(TCP(sport=80, dport=1000, flags='SA', seq=0xFFFFFFFF, ack=0),
                                2, src='10.0.0.2', dst='10.0.0.1'),
                    self.packet(TCP(sport=1000, dport=80, flags='A', seq=0, ack=0), 3)]
        self.assertFalse(self.detect('detect_syn_flood', packets))

    def test_icmp_distinct_destinations(self):
        packets = [self.packet(ICMP(type=8), i/10, dst=f'10.0.0.{i+2}') for i in range(20)]
        self.assertEqual(len(self.detect('detect_icmp_sweep', packets)), 1)
        self.assertFalse(self.detect('detect_icmp_sweep', packets[:19]))
        self.assertFalse(self.detect('detect_icmp_sweep', [self.packet(ICMP(type=8))]*100))
        for packet in packets:
            packet[ICMP].type = 0
        self.assertFalse(self.detect('detect_icmp_sweep', packets))

    def test_icmp_expiration_keeps_repeated_destination(self):
        packets = [self.packet(ICMP(), 0), self.packet(ICMP(), 9)]
        packets += [self.packet(ICMP(), 11, dst=f'10.0.0.{i+3}') for i in range(19)]
        self.assertEqual(len(self.detect('detect_icmp_sweep', packets)), 1)
        for i, packet in enumerate(packets):
            packet.time = i*11
        self.assertFalse(self.detect('detect_icmp_sweep', packets))

    def dns(self, name='example.org', ts=0, qr=0):
        return self.packet(UDP(dport=53)/DNS(qr=qr, qd=DNSQR(qname=name)), ts)

    def test_dns_length_and_response_filter(self):
        self.assertFalse(self.detect('detect_dns_tunneling', [self.dns('a'*46+'.org.')]))
        alerts = self.detect('detect_dns_tunneling', [self.dns('a'*47+'.org.')])
        self.assertEqual(alerts[0]['length'], 51)
        self.assertFalse(self.detect('detect_dns_tunneling', [self.dns('a'*47+'.org', qr=1)]))

    def test_dns_volume_and_separate_reasons(self):
        packets = [self.dns(ts=i/10) for i in range(100)]
        self.assertFalse(self.detect('detect_dns_tunneling', packets[:99]))
        self.assertEqual(self.detect('detect_dns_tunneling', packets)[0]['reason'], 'high_volume')
        packets.append(self.dns('a'*47+'.org', ts=10))
        self.assertEqual(len(self.detect('detect_dns_tunneling', packets)), 2)
        for i, packet in enumerate(packets[:-1]):
            packet.time = i*11
        self.assertFalse(self.detect('detect_dns_tunneling', packets[:-1]))

    def test_sources_do_not_share_counts(self):
        packets = self.syns()
        for packet in packets[50:]:
            packet[IP].src = '10.0.0.3'
        self.assertFalse(self.detect('detect_syn_flood', packets))

    def test_cli_port_scan_and_new_alerts(self):
        packets = [self.packet(TCP(dport=port, flags='S'), port/100) for port in range(1, 16)]
        packets += [self.dns('a'*47+'.org', ts=1)]
        path = Path(self.directory.name) / 'mixed.pcap'
        # Inverte a ordem da captura para verificar a ordenação na CLI.
        for packet in packets:
            packet.time += 20
        packets.insert(0, self.packet(TCP(dport=999), 0))
        wrpcap(str(path), list(reversed(packets)))
        resultado = self.cli(str(path))
        self.assertEqual(resultado.returncode, 0, resultado.stderr)
        self.assertEqual(resultado.stdout.count("[PORT_SCAN]"), 1)
        self.assertIn("15 portas", resultado.stdout)
        self.assertIn("[DNS_TUNNELING]", resultado.stdout)
        self.assertIn("Top 5 IPs", resultado.stdout)

    def cli(self, *args):
        script = Path(__file__).resolve().with_name("detect.py")
        return subprocess.run([sys.executable, "-B", str(script), *args],
                              capture_output=True, text=True, check=False)

    def test_cli_sem_argumento(self):
        resultado = self.cli()
        self.assertEqual(resultado.returncode, 2)
        self.assertEqual(resultado.stdout.strip(), "Uso: python detect.py <arquivo.pcap>")
        self.assertEqual(resultado.stderr, "")

    def test_importacao_nao_executa_cli(self):
        resultado = subprocess.run(
            [sys.executable, "-B", "-c", "import detect"],
            cwd=Path(__file__).resolve().parent, capture_output=True, text=True,
        )
        self.assertEqual((resultado.returncode, resultado.stdout, resultado.stderr), (0, "", ""))

    def test_captura_sintetica_sem_alertas(self):
        amostra = Path(__file__).resolve().parent / "samples" / "clean.pcap"
        resultado = self.cli(str(amostra))
        self.assertEqual(resultado.returncode, 0, resultado.stderr)
        self.assertIn("[OK] Nenhuma anomalia detectada.", resultado.stdout)
        self.assertNotIn("[!]", resultado.stdout)

    def test_captura_sintetica_com_indicadores(self):
        amostra = Path(__file__).resolve().parent / "samples" / "attack.pcap"
        resultado = self.cli(str(amostra))
        self.assertEqual(resultado.returncode, 0, resultado.stderr)
        alertas = re.findall(r"^  \[([A-Z_]+)\] IP (\S+) →",
                             resultado.stdout, flags=re.MULTILINE)
        self.assertIn("5 anomalia(s)", resultado.stdout)
        self.assertEqual(Counter(alertas), {
            ("PORT_SCAN", "192.0.2.31"): 1,
            ("SYN_FLOOD", "192.0.2.32"): 1,
            ("ICMP_SWEEP", "192.0.2.33"): 1,
            ("DNS_TUNNELING", "192.0.2.34"): 2,
        })
        self.assertIn("nome DNS", resultado.stdout)
        self.assertIn("queries DNS", resultado.stdout)


if __name__ == '__main__':
    unittest.main()
