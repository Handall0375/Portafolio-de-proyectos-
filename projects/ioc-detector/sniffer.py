from scapy.all import sniff, IP
from detector import analizar_ioc


def analyze(pkt):
    if IP in pkt:
        src = pkt[IP].src
        dst = pkt[IP].dst

        print(f"[IP] {src} -> {dst}")

        analizar_ioc(src)
        analizar_ioc(dst)


def start_sniffer():
    print("[INFO] Capturando tráfico IP...")

    sniff(
        filter="icmp",
        prn=analyze,
        store=False
    )


if __name__ == "__main__":
    start_sniffer()
