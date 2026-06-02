from flask import Flask, jsonify, render_template
from scapy.all import sniff, IP, ICMP
import threading
traffic = {"status": "ok", "data": []}
app = Flask(__name__)
def analyze(pkt):
    if IP in pkt and ICMP in pkt:
        info = {
            "src": pkt[IP].src,
            "dst": pkt[IP].dst,
            "type": pkt[ICMP].type
        }
        traffic["data"].append(info)
        print(info)
def start_sniffer():
    sniff(filter="icmp", prn=analyze, store=False)
@app.route("/")
def home():
    return render_template("index.html")
@app.route("/traffic")
def get_traffic():
    return jsonify(traffic)
threading.Thread(target=start_sniffer, daemon=True).start()
app.run(host='0.0.0.0', port=5000)