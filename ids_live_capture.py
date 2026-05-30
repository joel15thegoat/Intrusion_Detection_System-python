#nids_live_capture v2 
"""Live IDS capture with rule file and report export.
- Load detection rules from JSON/YAML file (trusted IPs, signatures)."""
import argparse
import json
import logging
import os
import queue
import socket
import threading
import time
from collections import defaultdict
from datetime import datetime

try:
    import yaml
except ImportError:
    yaml = None

try:
    from scapy.all import ARP, IP, TCP, sniff, conf
    SCAPY_AVAILABLE = True
except Exception:
    ARP = IP = TCP = None
    sniff = None
    conf = None
    SCAPY_AVAILABLE = False

try:
    import tkinter as tk
    from tkinter.scrolledtext import ScrolledText
except ImportError:
    tk = None
    ScrolledText = None


DEFAULT_RULES = {
    "trusted_ips": ["127.0.0.1"],
    "signatures": [
        {
            "name": "TCP SYN port scan",
            "protocol": "TCP",
            "field": "flags",
            "value": "S",
            "description": "Detect excessive SYN packets from same source.",
            "type": "port_scan",
            "threshold": 10,
            "window_seconds": 5
        }
    ]
}

LOG_FORMAT = "%(asctime)s %(levelname)s %(message)s"


class RuleLoader:
    def __init__(self, path=None):
        self.path = path
        self.rules = DEFAULT_RULES.copy()
        self.load()

    def load(self):
        if not self.path:
            return
        if not os.path.exists(self.path):
            raise FileNotFoundError(f"Rule file not found: {self.path}")
        with open(self.path, "r", encoding="utf-8") as f:
            raw = f.read()
        if self.path.lower().endswith(('.yaml', '.yml')):
            if yaml is None:
                raise RuntimeError("PyYAML is required to load YAML rule files. Install with pip install pyyaml")
            data = yaml.safe_load(raw)
        else:
            data = json.loads(raw)
        self.rules = self._merge_defaults(data)

    @staticmethod
    def _merge_defaults(data):
        merged = DEFAULT_RULES.copy()
        merged.update({k: v for k, v in data.items() if k in merged})
        return merged


class Alert:
    def __init__(self, message, src_ip=None, dst_ip=None, alert_type=None):
        self.timestamp = datetime.utcnow()
        self.message = message
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.alert_type = alert_type or "generic"

    def to_syslog(self):
        ts = self.timestamp.strftime("%b %d %H:%M:%S")
        host = socket.gethostname()
        return f"{ts} {host} ids-live: [{self.alert_type}] {self.message}"

    def to_html_row(self):
        time_str = self.timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
        return f"<tr><td>{time_str}</td><td>{self.src_ip or ''}</td><td>{self.dst_ip or ''}</td><td>{self.alert_type}</td><td>{self.message}</td></tr>\n"


class Detector:
    def __init__(self, rules):
        self.trusted_ips = set(rules.get("trusted_ips", []))
        self.signatures = rules.get("signatures", [])
        self.syn_tracker = defaultdict(list)
        self.arp_mapping = {}

    def is_trusted(self, src_ip):
        return src_ip in self.trusted_ips

    def detect(self, pkt):
        alerts = []
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            if self.is_trusted(src_ip):
                return []
            if pkt.haslayer(TCP):
                alerts.extend(self._check_tcp(pkt, src_ip, dst_ip))
            alerts.extend(self._signature_scan(pkt, src_ip, dst_ip))
        if pkt.haslayer(ARP):
            alerts.extend(self._check_arp(pkt))
        return alerts

    def _check_tcp(self, pkt, src_ip, dst_ip):
        alerts = []
        flags = pkt[TCP].flags
        if flags == 0x02:  # SYN only
            alerts.extend(self._track_syn(src_ip, dst_ip))
        return alerts

    def _track_syn(self, src_ip, dst_ip):
        alerts = []
        now = time.time()
        signature = next((s for s in self.signatures if s.get("type") == "port_scan"), None)
        if signature is None:
            return alerts
        threshold = int(signature.get("threshold", 10))
        window = float(signature.get("window_seconds", 5))
        self.syn_tracker[src_ip].append(now)
        self.syn_tracker[src_ip] = [t for t in self.syn_tracker[src_ip] if now - t < window]
        if len(self.syn_tracker[src_ip]) > threshold:
            alerts.append(Alert(
                message=f"Port scan detected from {src_ip} to {dst_ip} ({len(self.syn_tracker[src_ip])} SYNs in {window}s)",
                src_ip=src_ip,
                dst_ip=dst_ip,
                alert_type="port_scan"
            ))
        return alerts

    def _check_arp(self, pkt):
        alerts = []
        if pkt.haslayer(ARP) and pkt[ARP].op == 2:
            ip_addr = pkt[ARP].psrc
            mac_addr = pkt[ARP].hwsrc
            previous_mac = self.arp_mapping.get(ip_addr)
            self.arp_mapping[ip_addr] = mac_addr
            if previous_mac and previous_mac != mac_addr:
                alerts.append(Alert(
                    message=f"Possible ARP spoofing: {ip_addr} mapped to {mac_addr} (was {previous_mac})",
                    src_ip=ip_addr,
                    alert_type="arp_spoof"
                ))
        return alerts

    def _signature_scan(self, pkt, src_ip, dst_ip):
        alerts = []
        for sig in self.signatures:
            if sig.get("type") in ("port_scan", "arp_spoof"):
                continue
            proto = sig.get("protocol", "TCP").upper()
            field = sig.get("field")
            value = sig.get("value")
            if proto == "TCP" and pkt.haslayer(TCP):
                layer = pkt[TCP]
            elif proto == "IP" and pkt.haslayer(IP):
                layer = pkt[IP]
            elif proto == "ARP" and pkt.haslayer(ARP):
                layer = pkt[ARP]
            else:
                continue
            if not hasattr(layer, field):
                continue
            actual = getattr(layer, field)
            if isinstance(actual, bytes):
                actual = actual.decode(errors="ignore")
            if str(actual) == str(value):
                alerts.append(Alert(
                    message=f"Signature matched: {sig.get('name')} from {src_ip} to {dst_ip}",
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    alert_type=sig.get("name")
                ))
        return alerts


class AlertWriter:
    def __init__(self, html_path=None, syslog_path=None):
        self.html_path = html_path
        self.syslog_path = syslog_path
        if self.syslog_path:
            logging.basicConfig(filename=self.syslog_path, level=logging.INFO, format=LOG_FORMAT)
        if self.html_path:
            self._initialize_html()

    def _initialize_html(self):
        header = (
            "<html><head><meta charset=\"UTF-8\"><title>IDS Alerts</title>"
            "<style>table{border-collapse:collapse;width:100%;}th,td{border:1px solid #ddd;padding:8px;}"
            "th{background:#222;color:#fff;}</style></head><body>"
            "<h1>IDS Alert Report</h1><table><thead><tr><th>Timestamp</th><th>Source</th><th>Destination</th><th>Type</th><th>Message</th></tr></thead><tbody>\n"
        )
        with open(self.html_path, "w", encoding="utf-8") as f:
            f.write(header)

    def write(self, alert: Alert):
        if self.syslog_path:
            logging.info(alert.to_syslog())
        if self.html_path:
            with open(self.html_path, "a", encoding="utf-8") as f:
                f.write(alert.to_html_row())

    def close(self):
        if self.html_path:
            with open(self.html_path, "a", encoding="utf-8") as f:
                f.write("</tbody></table></body></html>\n")


class SnifferThread(threading.Thread):
    def __init__(self, detector, alert_queue, iface=None, bpf_filter=None):
        super().__init__(daemon=True)
        self.detector = detector
        self.alert_queue = alert_queue
        self.iface = iface
        self.bpf_filter = bpf_filter
        self.running = threading.Event()
        self.packet_count = 0

    def run(self):
        self.running.set()
        self.packet_count = 0
        try:
            logging.info(f"Starting packet capture on iface={self.iface}, filter={self.bpf_filter}")
            sniff(iface=self.iface, filter=self.bpf_filter, prn=self._process_packet, store=False, stop_filter=self._stop_filter)
        except RuntimeError as e:
            msg = str(e).lower()
            if ('winpcap' in msg) or ('pcap' in msg) or ('layer 2' in msg):
                logging.warning("WinPcap/Npcap not available: falling back to layer-3 capture. Install Npcap for full L2 support.")
                if conf is not None and hasattr(conf, 'L3socket'):
                    try:
                        conf.use_pcap = False
                        # Force Scapy to use an L3 socket implementation for L2 operations
                        conf.L2socket = conf.L3socket
                        sniff(iface=self.iface, filter=self.bpf_filter, prn=self._process_packet, store=False, stop_filter=self._stop_filter)
                        logging.info(f"Packet capture stopped. Total packets: {self.packet_count}")
                        return
                    except Exception:
                        logging.exception("Layer-3 fallback sniff failed")
            # re-raise if we couldn't handle it
            raise

    def _process_packet(self, pkt):
        if not self.running.is_set():
            return
        self.packet_count += 1
        alerts = self.detector.detect(pkt)
        if alerts:
            logging.info(f"[Packet #{self.packet_count}] {len(alerts)} alert(s) generated")
            for alert in alerts:
                self.alert_queue.put(alert)
        elif self.packet_count % 100 == 0:
            # Log every 100 packets to show activity
            logging.debug(f"Captured {self.packet_count} packets, no alerts yet")

    def _stop_filter(self, pkt):
        return not self.running.is_set()

    def stop(self):
        logging.info(f"Stopping capture. Total packets captured: {self.packet_count}")
        self.running.clear()


def parse_args():
    parser = argparse.ArgumentParser(description="Live IDS capture with rule file and report export.")
    parser.add_argument("--rules", help="JSON or YAML rule file with signatures and trusted IPs.")
    parser.add_argument("--iface", help="Network interface to capture on.")
    parser.add_argument("--bpf", help="BPF filter string for live capture.")
    parser.add_argument("--html", help="Path to HTML output report file.")
    parser.add_argument("--syslog", help="Path to syslog-style log file.")
    parser.add_argument("--nogui", action="store_true", help="Run without GUI, printing alerts to console.")
    return parser.parse_args()


def run_console_mode(detector, writer, iface=None, bpf_filter=None):
    alert_queue = queue.Queue()
    sniffer = SnifferThread(detector, alert_queue, iface=iface, bpf_filter=bpf_filter)
    sniffer.start()
    print("Starting live capture. Press Ctrl+C to stop.")
    try:
        while True:
            try:
                alert = alert_queue.get(timeout=1)
            except queue.Empty:
                continue
            print(f"[{alert.timestamp.isoformat()}] {alert.message}")
            writer.write(alert)
    except KeyboardInterrupt:
        print("Stopping capture...")
        sniffer.stop()
        sniffer.join(timeout=2)
        writer.close()


class IDSApp:
    def __init__(self, detector, writer, iface=None, bpf_filter=None):
        if tk is None or ScrolledText is None:
            raise RuntimeError("Tkinter is not installed; use --nogui instead.")
        self.detector = detector
        self.writer = writer
        self.iface = iface
        self.bpf_filter = bpf_filter
        self.alert_queue = queue.Queue()
        self.sniffer = None

        self.root = tk.Tk()
        self.root.title("Live IDS Capture")
        self.root.geometry("800x500")
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

        frame = tk.Frame(self.root)
        frame.pack(fill=tk.X, padx=8, pady=6)

        tk.Button(frame, text="Start Capture", command=self.start_capture).pack(side=tk.LEFT, padx=4)
        tk.Button(frame, text="Stop Capture", command=self.stop_capture).pack(side=tk.LEFT, padx=4)
        self.status_label = tk.Label(frame, text="Idle", anchor="w")
        self.status_label.pack(side=tk.LEFT, padx=10)

        self.alert_view = ScrolledText(self.root, state="disabled", wrap=tk.WORD)
        self.alert_view.pack(fill=tk.BOTH, expand=True, padx=8, pady=6)

        self.root.after(200, self.poll_alerts)

    def start_capture(self):
        if self.sniffer and self.sniffer.is_alive():
            return
        self.sniffer = SnifferThread(self.detector, self.alert_queue, iface=self.iface, bpf_filter=self.bpf_filter)
        self.sniffer.start()
        self.status_label.config(text="Capturing")
        self.write_status("Capture started")

    def stop_capture(self):
        if self.sniffer:
            self.sniffer.stop()
            self.sniffer.join(timeout=2)
            self.status_label.config(text="Stopped")
            self.write_status("Capture stopped")
            self.sniffer = None

    def poll_alerts(self):
        # Drain all available alerts from the queue without raising exceptions
        while not self.alert_queue.empty():
            try:
                alert = self.alert_queue.get_nowait()
                self.write_alert(alert)
                self.writer.write(alert)
            except queue.Empty:
                # Should not happen due to empty() check, but catch it just in case
                break
            except Exception:
                logging.exception("Error processing alert")
        
        # Update packet count if sniffer is running
        if self.sniffer and self.sniffer.is_alive():
            self.status_label.config(text=f"Capturing ({self.sniffer.packet_count} packets)")
        
        # Always reschedule the next poll
        self.root.after(200, self.poll_alerts)

    def write_alert(self, alert):
        self.alert_view.configure(state="normal")
        self.alert_view.insert(tk.END, f"[{alert.timestamp.isoformat()}] {alert.alert_type}: {alert.message}\n")
        self.alert_view.see(tk.END)
        self.alert_view.configure(state="disabled")

    def write_status(self, text):
        self.alert_view.configure(state="normal")
        self.alert_view.insert(tk.END, f"[STATUS] {text}\n")
        self.alert_view.configure(state="disabled")
        self.alert_view.see(tk.END)

    def on_close(self):
        self.stop_capture()
        self.writer.close()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


def main():
    args = parse_args()
    
    # Set up logging to console for debugging
    logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)
    
    rules = RuleLoader(args.rules).rules
    detector = Detector(rules)
    writer = AlertWriter(html_path=args.html, syslog_path=args.syslog)

    if not SCAPY_AVAILABLE:
        print("Scapy is required for packet capture. Install with: pip install scapy")
        return

    if args.nogui or tk is None or ScrolledText is None:
        if not args.nogui and (tk is None or ScrolledText is None):
            print("Tkinter not available; falling back to --nogui mode.")
        run_console_mode(detector, writer, iface=args.iface, bpf_filter=args.bpf)
    else:
        app = IDSApp(detector, writer, iface=args.iface, bpf_filter=args.bpf)
        app.run()


if __name__ == "__main__":
    main()
