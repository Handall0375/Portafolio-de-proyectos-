from scapy.all import sniff, IP, ICMP

traffic = []

def analyze(pkt):
    if IP in pkt and ICMP in pkt:
        traffic.append({
            "src": pkt[IP].src,
            "dst": pkt[IP].dst,
            "type": pkt[ICMP].type
        })
        
def start_sniffer():
    sniff(filter="icmp", prn=analyze, store=False)