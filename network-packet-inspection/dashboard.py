
import ipaddress
import queue
import shutil
import subprocess
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QSplitter, QTreeWidget, QTreeWidgetItem, QTableWidget, QTableWidgetItem,
    QLabel, QPushButton, QLineEdit, QComboBox, QCheckBox, QHeaderView,
    QGroupBox, QSpinBox
)

import firewall
from capture import CaptureWorker, Flow
from config import (
    BASELINE_JSON, DEFAULT_INTERFACE, DEVICE_SUBNET, INFRASTRUCTURE_IPS,
    SIM_ATTACK_START, SIM_ATTACKER, WINDOW_SEC,
)
from detector import Detector


def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


STATUS_COLORS = {
    "Compromised": "#ff6b6b",
    "Suspicious": "#ffb347",
    "Normal": "#7bd88f",
    "BLOCKED": "#b0b0b0",
}


class MainWindow(QMainWindow):
    # Process packets in batches to keep the GUI responsive.
    BATCH_SIZE = 500
    MAX_PACKETS = 5000
    MAX_FLOWS = 500
    MAX_VISIBLE_FLOWS = 150
    MAX_ALERTS = 200
    # A device silent for PROBE_AFTER seconds is actively checked (ARP/ping).
    # If it does not answer, it is removed immediately.
    PROBE_AFTER = 4.0
    # Fallback: remove after this many seconds without traffic sent by the
    # device, even if probing is unavailable.
    DEVICE_TIMEOUT = 15.0

    def __init__(self):
        super().__init__()
        self.setWindowTitle("DPI Dashboard — Compromised PC Detector")
        self.resize(1500, 900)

        self.packet_queue = queue.Queue(maxsize=20000)
        self.worker = None

        self.flows = {}
        self.device_packets = defaultdict(int)
        self.device_bytes = defaultdict(int)
        self.device_down = defaultdict(int)
        self.device_last_seen = {}
        self.total_packets = 0
        self.total_bytes = 0
        self.selected_device = None
        self.paused = False
        self.blocked = set()
        # Private-LAN sources that the device filter rejected: ip -> [count, last_seen]
        # They are shown in the list (greyed) so nothing is silently hidden.
        self.ignored_sources = {}
        self.probing = set()                 # IPs currently being probed
        self.probe_results = queue.Queue()   # (ip, probe_started, alive)
        self.arping_path = shutil.which("arping")
        # Devices behind the Tenda are on 10.42.0.0/24.
        # Exclude the PC gateway and Tenda router from the device list.
        self.device_subnet = DEVICE_SUBNET
        self.infrastructure_ips = set(INFRASTRUCTURE_IPS)

        self.engine = Detector(self.device_subnet, self.infrastructure_ips)
        loaded = self.engine.load_baseline()

        self.build_ui()
        if loaded:
            self.status_label.setText(f"Loaded saved baseline for {loaded} device(s).")

        self.process_timer = QTimer(self)
        self.process_timer.timeout.connect(self.process_packet_batch)
        self.process_timer.start(100)

        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self.refresh_ui)
        self.refresh_timer.start(1000)

        self.window_timer = QTimer(self)
        self.window_timer.timeout.connect(self.close_feature_window)
        self.window_timer.start(WINDOW_SEC * 1000)

    def build_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)

        title = QLabel("Deep Packet Inspection Dashboard")
        title.setStyleSheet("font-size: 24px; font-weight: bold;")
        layout.addWidget(title)

        controls = QHBoxLayout()

        controls.addWidget(QLabel("Interface:"))
        self.interface_edit = QLineEdit(DEFAULT_INTERFACE)
        self.interface_edit.setMinimumWidth(180)
        controls.addWidget(self.interface_edit)

        controls.addWidget(QLabel("Source:"))
        self.source_combo = QComboBox()
        self.source_combo.addItems(
            ["Live capture", "Simulation", "Simulation (with attack)"]
        )
        controls.addWidget(self.source_combo)

        self.start_btn = QPushButton("Start Capture")
        self.start_btn.clicked.connect(self.start_capture)
        controls.addWidget(self.start_btn)

        self.stop_btn = QPushButton("Stop")
        self.stop_btn.clicked.connect(self.stop_capture)
        controls.addWidget(self.stop_btn)

        self.clear_btn = QPushButton("Clear")
        self.clear_btn.clicked.connect(self.clear_data)
        controls.addWidget(self.clear_btn)

        self.pause_box = QCheckBox("Pause UI")
        self.pause_box.stateChanged.connect(self.set_pause)
        controls.addWidget(self.pause_box)
        controls.addStretch()

        layout.addLayout(controls)

        detect_row = QHBoxLayout()
        detect_row.addWidget(QLabel("Mode:"))
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["Learn baseline", "Detect"])
        self.mode_combo.currentTextChanged.connect(self.mode_changed)
        detect_row.addWidget(self.mode_combo)

        detect_row.addWidget(QLabel("Window:"))
        self.window_spin = QSpinBox()
        self.window_spin.setRange(5, 120)
        self.window_spin.setValue(WINDOW_SEC)
        self.window_spin.setSuffix(" s")
        self.window_spin.valueChanged.connect(self.window_changed)
        detect_row.addWidget(self.window_spin)

        self.ml_box = QCheckBox("Use ML models")
        self.ml_box.stateChanged.connect(self.toggle_ml)
        detect_row.addWidget(self.ml_box)

        self.autoblock_box = QCheckBox("Auto-block Compromised")
        detect_row.addWidget(self.autoblock_box)

        self.block_btn = QPushButton("Block selected")
        self.block_btn.clicked.connect(self.block_selected)
        detect_row.addWidget(self.block_btn)

        self.unblock_btn = QPushButton("Unblock selected")
        self.unblock_btn.clicked.connect(self.unblock_selected)
        detect_row.addWidget(self.unblock_btn)

        self.reset_btn = QPushButton("Reset baseline")
        self.reset_btn.clicked.connect(self.reset_baseline)
        detect_row.addWidget(self.reset_btn)
        detect_row.addStretch()
        layout.addLayout(detect_row)

        stats = QHBoxLayout()
        self.stat_packets = self.make_stat(stats, "Packets", "0")
        self.stat_devices = self.make_stat(stats, "Devices / IPs", "0")
        self.stat_flows = self.make_stat(stats, "Flows", "0")
        self.stat_tcp = self.make_stat(stats, "TCP", "0")
        self.stat_udp = self.make_stat(stats, "UDP", "0")
        self.stat_alerts = self.make_stat(stats, "Flagged devices", "0")
        layout.addLayout(stats)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        layout.addWidget(splitter, 1)

        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.addWidget(QLabel("Devices (10.42.0.x)"))

        self.device_tree = QTreeWidget()
        self.device_tree.setColumnCount(5)
        self.device_tree.setHeaderLabels(
            ["IP / Device", "Packets", "Upload", "Download", "Status"]
        )
        self.device_tree.itemSelectionChanged.connect(self.device_selected)
        left_layout.addWidget(self.device_tree)
        splitter.addWidget(left)

        right = QWidget()
        right_layout = QVBoxLayout(right)

        filter_row = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search IP, port, or protocol...")
        self.search.textChanged.connect(self.refresh_ui)
        filter_row.addWidget(self.search)

        self.protocol_combo = QComboBox()
        self.protocol_combo.addItems(["ALL", "TCP", "UDP", "ICMP", "IP"])
        self.protocol_combo.currentTextChanged.connect(self.refresh_ui)
        filter_row.addWidget(self.protocol_combo)
        right_layout.addLayout(filter_row)

        self.flow_table = QTableWidget(0, 6)
        self.flow_table.setHorizontalHeaderLabels([
            "Source IP", "Src Port", "Destination IP",
            "Dst Port", "Protocol", "Packets"
        ])
        self.flow_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.flow_table.itemSelectionChanged.connect(self.show_flow_detail)
        self.flow_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self.flow_table.horizontalHeader().setStretchLastSection(True)
        right_layout.addWidget(self.flow_table, 1)

        detail_group = QGroupBox("Selected Flow — Five-Tuple")
        detail_layout = QVBoxLayout(detail_group)
        self.detail = QLabel("Select a flow to view its Five-Tuple.")
        self.detail.setWordWrap(True)
        detail_layout.addWidget(self.detail)
        right_layout.addWidget(detail_group)

        alert_group = QGroupBox("Alerts (why a device was flagged)")
        alert_layout = QVBoxLayout(alert_group)
        self.alert_table = QTableWidget(0, 4)
        self.alert_table.setHorizontalHeaderLabels(
            ["Time", "Device", "Status (score)", "Reasons"]
        )
        self.alert_table.horizontalHeader().setSectionResizeMode(
            QHeaderView.ResizeMode.ResizeToContents
        )
        self.alert_table.horizontalHeader().setStretchLastSection(True)
        self.alert_table.setMaximumHeight(200)
        alert_layout.addWidget(self.alert_table)
        right_layout.addWidget(alert_group)

        splitter.addWidget(right)
        splitter.setSizes([480, 1020])

        self.status_label = QLabel("Ready.")
        layout.addWidget(self.status_label)

    def make_stat(self, layout, name, value):
        box = QGroupBox(name)
        v = QVBoxLayout(box)
        label = QLabel(value)
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        label.setStyleSheet("font-size: 18px; font-weight: bold;")
        v.addWidget(label)
        layout.addWidget(box)
        return label

    def set_pause(self, state):
        self.paused = state == Qt.CheckState.Checked.value

    # ---- detection controls
    def mode_changed(self, text):
        self.engine.mode = "Learn" if text.startswith("Learn") else "Detect"
        if self.engine.mode == "Detect":
            self.engine.save_baseline()
            self.status_label.setText(
                "Detect mode: windows are now scored. Only clean windows extend the baseline."
            )
        else:
            self.status_label.setText(
                "Learn mode: use CLEAN traffic only. Windows are saved to data/features.csv."
            )

    def window_changed(self, value):
        self.window_timer.start(value * 1000)
        self.status_label.setText(
            f"Window set to {value}s. Retrain ML models if you change it after training."
        )

    def toggle_ml(self, state):
        if state == Qt.CheckState.Checked.value:
            import ml_model   # imported only when ML is switched on
            scorer, msg = ml_model.load_scorer()
            self.engine.ml = scorer
            if scorer is None:
                self.ml_box.blockSignals(True)
                self.ml_box.setChecked(False)
                self.ml_box.blockSignals(False)
            self.status_label.setText(msg)
        else:
            self.engine.ml = None
            self.status_label.setText("ML voting off (rules only).")

    def reset_baseline(self):
        self.engine.reset_all()
        try:
            BASELINE_JSON.unlink()
        except OSError:
            pass
        self.status_label.setText("Baseline reset. Switch to Learn baseline and collect clean traffic.")

    def close_feature_window(self):
        if self.paused:
            return
        alerts = self.engine.close_window()
        stamp = datetime.now().strftime("%H:%M:%S")
        for ip, status, score, why in alerts:
            self.alert_table.insertRow(0)
            for col, value in enumerate(
                [stamp, ip, f"{status} ({score})", "; ".join(why)]
            ):
                self.alert_table.setItem(0, col, QTableWidgetItem(value))
            if status == "Compromised" and self.autoblock_box.isChecked() \
                    and ip not in self.blocked:
                self.do_block(ip)
        while self.alert_table.rowCount() > self.MAX_ALERTS:
            self.alert_table.removeRow(self.alert_table.rowCount() - 1)

    def do_block(self, ip):
        if ip in self.infrastructure_ips:
            self.status_label.setText("Refusing to block gateway/router.")
            return
        ok, err = firewall.block(ip)
        if ok:
            self.blocked.add(ip)
            self.status_label.setText(f"Blocked {ip} (ipset 'blocked').")
        else:
            self.status_label.setText(f"Block failed for {ip}: {err}")

    def block_selected(self):
        if self.selected_device:
            self.do_block(self.selected_device)

    def unblock_selected(self):
        ip = self.selected_device
        if not ip:
            return
        ok, err = firewall.unblock(ip)
        if ok:
            self.blocked.discard(ip)
            self.status_label.setText(f"Unblocked {ip}.")
        else:
            self.status_label.setText(f"Unblock failed for {ip}: {err}")

    # ---- capture control
    def start_capture(self):
        self.stop_capture()
        self.clear_data()

        interface = self.interface_edit.text().strip() or DEFAULT_INTERFACE
        source = self.source_combo.currentText()
        simulated = source.startswith("Simulation")
        sim_attack = source == "Simulation (with attack)"

        self.worker = CaptureWorker(
            self.packet_queue, interface, simulated, sim_attack
        )
        self.worker.start()

        if sim_attack:
            self.status_label.setText(
                f"Simulation started. Learn the baseline first; device {SIM_ATTACKER} "
                f"starts beaconing after {SIM_ATTACK_START}s. Tip: window 5s, then switch to Detect."
            )
        elif simulated:
            self.status_label.setText("Simulation started.")
        else:
            self.status_label.setText(
                f"Live capture started on {interface}."
            )

    def stop_capture(self):
        if self.worker:
            self.worker.stop()
            self.worker = None
        self.status_label.setText("Capture stopped.")

    def process_packet_batch(self):
        if self.paused:
            return

        processed = 0

        while processed < self.BATCH_SIZE:
            try:
                packet = self.packet_queue.get_nowait()
            except queue.Empty:
                break
            processed += 1

            # Feature extraction sees both directions (upload and download).
            self.engine.on_packet(packet)

            # Count download bytes, but do NOT mark the device as online here:
            # a disconnected device's IP can keep receiving traffic for a while.
            if self.engine.is_device(packet.dst_ip) and not self.engine.is_lan(packet.src_ip):
                self.device_down[packet.dst_ip] += packet.length

            # Only treat actual downstream devices as devices.
            # Ignore the PC gateway, Tenda router and Internet/IPv6 addresses.
            is_device_source = (
                packet.src_ip.startswith(self.device_subnet)
                and packet.src_ip not in self.infrastructure_ips
            )

            if not is_device_source:
                self.note_ignored(packet.src_ip)
                continue

            self.total_packets += 1
            self.total_bytes += packet.length

            self.device_packets[packet.src_ip] += 1
            self.device_bytes[packet.src_ip] += packet.length
            # Only packets SENT by the device prove it is still connected.
            self.device_last_seen[packet.src_ip] = time.monotonic()

            key = (
                packet.src_ip, packet.src_port,
                packet.dst_ip, packet.dst_port,
                packet.protocol
            )

            if key not in self.flows:
                self.flows[key] = Flow(key)

            self.flows[key].update(packet)

        # Bound memory use.
        if len(self.flows) > self.MAX_FLOWS:
            # Remove oldest-ish entries based on insertion order.
            for key in list(self.flows.keys())[:len(self.flows) - self.MAX_FLOWS]:
                del self.flows[key]

        if self.worker and self.worker.error:
            self.status_label.setText(self.worker.error)
            self.worker = None

    def note_ignored(self, ip):
        """Remember private-LAN sources that are not counted as devices."""
        entry = self.ignored_sources.get(ip)
        if entry is None:
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                return
            if (not a.is_private or a.is_loopback or a.is_multicast
                    or a.is_link_local or a.is_unspecified
                    or len(self.ignored_sources) >= 50):
                return
            entry = self.ignored_sources[ip] = [0, 0.0]
        entry[0] += 1
        entry[1] = time.monotonic()

    def ignored_reason(self, ip):
        if ip in self.infrastructure_ips:
            return "Ignored: gateway/router IP"
        return f"Ignored: not in {self.device_subnet}x"

    def _probe_device(self, ip, started):
        """Background thread: is the device still answering on the LAN?
        ARP is tried first (every LAN device must answer ARP), then ping."""
        alive = False
        try:
            if self.arping_path:
                iface = self.interface_edit.text().strip() or DEFAULT_INTERFACE
                r = subprocess.run(
                    [self.arping_path, "-c", "2", "-w", "1", "-I", iface, ip],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=4,
                )
                alive = r.returncode == 0
            if not alive:
                r = subprocess.run(
                    ["ping", "-c", "2", "-W", "1", ip],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=4,
                )
                alive = r.returncode == 0
        except Exception:
            alive = True   # probing failed: don't remove, hard timeout still applies
        self.probe_results.put((ip, started, alive))

    def remove_inactive_devices(self):
        """Remove devices and their recent flows after prolonged inactivity."""
        # Drop download counters for IPs that never became listed devices
        # (receive-only entries would otherwise accumulate forever).
        for ip in list(self.device_down):
            if ip not in self.device_packets:
                self.device_down.pop(ip, None)

        now = time.monotonic()

        # Forget ignored sources that have gone quiet.
        for ip in [i for i, (_, t) in self.ignored_sources.items()
                   if now - t > self.DEVICE_TIMEOUT]:
            del self.ignored_sources[ip]

        # 1) Collect probe answers from background threads.
        dead = set()
        while True:
            try:
                ip, started, alive = self.probe_results.get_nowait()
            except queue.Empty:
                break
            self.probing.discard(ip)
            last = self.device_last_seen.get(ip)
            if last is None:
                continue
            if alive:
                # Connected but quiet: reset the quiet timer.
                self.device_last_seen[ip] = time.monotonic()
            elif last <= started:
                # No answer and no packet from it since the probe began.
                dead.add(ip)

        # 2) Start probes for devices that have gone quiet (live capture only).
        live = self.worker is not None and not getattr(self.worker, "simulated", False)
        if live:
            for ip, last_seen in self.device_last_seen.items():
                if (ip in self.device_packets and ip not in self.probing
                        and now - last_seen > self.PROBE_AFTER):
                    self.probing.add(ip)
                    threading.Thread(
                        target=self._probe_device, args=(ip, now), daemon=True
                    ).start()

        # 3) Anything dead, or silent past the hard timeout, is removed.
        inactive = [
            ip for ip, last_seen in self.device_last_seen.items()
            if ip in dead or now - last_seen > self.DEVICE_TIMEOUT
        ]

        if not inactive:
            return

        inactive_set = set(inactive)

        for ip in inactive:
            self.device_last_seen.pop(ip, None)
            self.device_packets.pop(ip, None)
            self.device_bytes.pop(ip, None)
            self.device_down.pop(ip, None)
            if self.selected_device == ip:
                self.selected_device = None

        # Remove flows belonging to devices that are no longer active
        # (as source or destination).
        for key in list(self.flows):
            if key[0] in inactive_set or key[2] in inactive_set:
                del self.flows[key]

    def refresh_ui(self):
        if self.paused:
            return

        # Keep the dashboard focused on currently active devices and recent traffic.
        self.remove_inactive_devices()

        self.stat_packets.setText(f"{self.total_packets:,}")
        self.stat_devices.setText(str(len(self.device_packets)))
        self.stat_flows.setText(str(len(self.flows)))
        self.stat_tcp.setText(
            str(sum(1 for f in self.flows.values() if f.key[4] == "TCP"))
        )
        self.stat_udp.setText(
            str(sum(1 for f in self.flows.values() if f.key[4] == "UDP"))
        )
        flagged = sum(
            1 for ip in self.device_packets
            if ip in self.engine.devices
            and self.engine.devices[ip].status in ("Suspicious", "Compromised")
        )
        self.stat_alerts.setText(str(flagged))

        # Rebuild the device list but keep the user's selection.
        self.device_tree.blockSignals(True)
        self.device_tree.clear()
        reselect = None
        for ip in sorted(self.device_packets):
            st = self.engine.devices.get(ip)
            status = "BLOCKED" if ip in self.blocked else (st.status if st else "-")
            item = QTreeWidgetItem([
                ip,
                str(self.device_packets[ip]),
                fmt_bytes(self.device_bytes[ip]),
                fmt_bytes(self.device_down[ip]),
                status,
            ])
            color = STATUS_COLORS.get(status)
            if color:
                item.setBackground(4, QBrush(QColor(color)))
                item.setForeground(4, QBrush(QColor("#000000")))
            if st and st.reasons:
                item.setToolTip(4, "\n".join(st.reasons))
            self.device_tree.addTopLevelItem(item)
            if ip == self.selected_device:
                reselect = item

        # Sources the device filter rejected: show them greyed, with the reason.
        grey = QBrush(QColor("#888888"))
        for ip in sorted(self.ignored_sources):
            if ip in self.device_packets:
                continue
            count = self.ignored_sources[ip][0]
            item = QTreeWidgetItem([ip, str(count), "-", "-", self.ignored_reason(ip)])
            for col in range(5):
                item.setForeground(col, grey)
            self.device_tree.addTopLevelItem(item)
            if ip == self.selected_device:
                reselect = item
        if reselect is not None:
            reselect.setSelected(True)
        self.device_tree.blockSignals(False)

        query = self.search.text().strip().lower()
        protocol = self.protocol_combo.currentText()

        visible = []
        for flow in self.flows.values():
            src, sport, dst, dport, proto = flow.key

            if protocol != "ALL" and proto != protocol:
                continue

            searchable = f"{src} {sport} {dst} {dport} {proto}".lower()
            if query and query not in searchable:
                continue

            if self.selected_device and self.selected_device not in (src, dst):
                continue

            visible.append(flow)

        # Most recently active flow appears at the top.
        # If the same flow receives a new packet, it moves back to the top.
        visible.sort(key=lambda f: f.last_seen, reverse=True)
        visible = visible[:self.MAX_VISIBLE_FLOWS]

        self.flow_table.setRowCount(len(visible))

        for row, flow in enumerate(visible):
            src, sport, dst, dport, proto = flow.key
            values = [
                src, str(sport), dst, str(dport),
                proto, str(flow.packets)
            ]
            for col, value in enumerate(values):
                self.flow_table.setItem(
                    row, col, QTableWidgetItem(value)
                )

    def device_selected(self):
        items = self.device_tree.selectedItems()
        if items:
            self.selected_device = items[0].text(0)
        else:
            self.selected_device = None
        self.refresh_ui()

    def show_flow_detail(self):
        rows = self.flow_table.selectionModel().selectedRows()
        if not rows:
            self.detail.setText("Select a flow to view its Five-Tuple.")
            return

        row = rows[0].row()
        vals = [
            self.flow_table.item(row, c).text()
            for c in range(6)
        ]

        self.detail.setText(
            f"<b>Five-Tuple</b><br>"
            f"Source: {vals[0]}:{vals[1]}<br>"
            f"Destination: {vals[2]}:{vals[3]}<br>"
            f"Protocol: {vals[4]}<br>"
            f"Packets: {vals[5]}"
        )

    def clear_data(self):
        while True:
            try:
                self.packet_queue.get_nowait()
            except queue.Empty:
                break

        self.flows.clear()
        self.device_packets.clear()
        self.device_bytes.clear()
        self.device_down.clear()
        self.device_last_seen.clear()
        self.ignored_sources.clear()
        self.total_packets = 0
        self.total_bytes = 0
        self.selected_device = None
        self.engine.reset_live()        # keeps the learned baselines
        self.refresh_ui()
        self.detail.setText("Select a flow to view its Five-Tuple.")

    def closeEvent(self, event):
        self.stop_capture()
        self.engine.save_baseline()
        event.accept()


def run():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    run()
