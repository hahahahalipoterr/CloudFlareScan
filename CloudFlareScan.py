import sys
import random
import threading
import time
import ipaddress
import asyncio
import aiohttp
import socket
import ssl
from datetime import datetime
from typing import List, Optional, Dict
import csv

from PySide6.QtWidgets import (
    QApplication, QWidget, QLabel, QPushButton,
    QLineEdit, QProgressBar, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QHBoxLayout, QGridLayout, QHeaderView,
    QTextEdit, QComboBox, QFileDialog
)
from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtGui import QFont, QColor, QIcon
import os
import platform

def get_system_font():
    system = platform.system()
    if system == "Windows":
        return "Microsoft YaHei"
    elif system == "Darwin":
        return "PingFang SC"
    else:
        return "DejaVu Sans"

SYSTEM_FONT = get_system_font()
FONT_TITLE = QFont(SYSTEM_FONT, 28)
FONT_TITLE.setBold(True)
FONT_BTN = QFont(SYSTEM_FONT, 11)
FONT_STATUS = QFont(SYSTEM_FONT, 10)
FONT_LABEL = QFont(SYSTEM_FONT, 10)

BTN_W = 120
BTN_H = 32
SPACING = 8

CF_IPV4_CIDRS = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22"
]

class ScannerThread(QThread):
    progress_signal = Signal(int)
    log_signal = Signal(str)
    finished_signal = Signal(list)

    def __init__(self, port, max_threads, scan_count):
        super().__init__()
        self.port = port
        self.max_threads = max_threads
        self.scan_count = scan_count
        self.valid_ips = []
        self._is_running = True

    def run(self):
        all_ips = []
        for cidr in CF_IPV4_CIDRS:
            net = ipaddress.ip_network(cidr)
            all_ips.extend([str(ip) for ip in net])

        # 随机抽取指定数量的IP
        target_ips = random.sample(all_ips, min(len(all_ips), self.scan_count))
        total = len(target_ips)
        
        self.log_signal.emit(f"开始扫描 {total} 个随机IP，端口: {self.port}...")

        semaphore = threading.Semaphore(self.max_threads)
        threads = []

        def check_ip(ip):
            if not self._is_running: return
            try:
                with socket.create_connection((ip, self.port), timeout=1.5):
                    self.valid_ips.append(ip)
                    self.log_signal.emit(f"[+] 发现存活IP: {ip}")
            except:
                pass
            finally:
                semaphore.release()

        for i, ip in enumerate(target_ips):
            if not self._is_running: break
            semaphore.acquire()
            t = threading.Thread(target=check_ip, args=(ip,))
            t.start()
            threads.append(t)
            if i % 10 == 0:
                self.progress_signal.emit(int((i / total) * 100))

        for t in threads:
            t.join()

        # 修改1：扫描完成后立即保存全部结果为CSV
        if self.valid_ips:
            scan_file = f"全部扫描存活IP_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            try:
                with open(scan_file, "w", newline="", encoding="utf-8-sig") as f:
                    writer = csv.writer(f)
                    writer.writerow(["IP地址"])
                    for ip in self.valid_ips:
                        writer.writerow([ip])
                self.log_signal.emit(f"✅ 扫描结束！全部 {len(self.valid_ips)} 个存活IP已保存至: {scan_file}")
            except Exception as e:
                self.log_signal.emit(f"❌ 保存全量IP失败: {str(e)}")

        self.progress_signal.emit(100)
        self.finished_signal.emit(self.valid_ips)

    def stop(self):
        self._is_running = False

class CloudFlareScanApp(QWidget):
    def __init__(self):
        super().__init__()
        self.init_ui()
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self._run_async_loop, daemon=True).start()

    def _run_async_loop(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def init_ui(self):
        self.setWindowTitle("CloudFlare 优选IP扫描工具 (增强版)")
        self.setFixedSize(900, 700)
        self.setStyleSheet("background-color: #F8F9FA;")

        layout = QVBoxLayout(self)
        layout.setSpacing(15)

        # 标题
        title_label = QLabel("CloudFlare IP Scanner")
        title_label.setFont(FONT_TITLE)
        title_label.setAlignment(Qt.AlignCenter)
        title_label.setStyleSheet("color: #2D3436; margin: 10px 0;")
        layout.addWidget(title_label)

        # 参数配置区域
        config_layout = QGridLayout()
        config_layout.setSpacing(10)

        config_layout.addWidget(QLabel("端口:"), 0, 0)
        self.port_input = QLineEdit("443")
        config_layout.addWidget(self.port_input, 0, 1)

        config_layout.addWidget(QLabel("扫描数量:"), 0, 2)
        self.count_input = QLineEdit("1000")
        config_layout.addWidget(self.count_input, 0, 3)

        config_layout.addWidget(QLabel("并发线程:"), 1, 0)
        self.thread_input = QLineEdit("200")
        config_layout.addWidget(self.thread_input, 1, 1)

        config_layout.addWidget(QLabel("测速地址:"), 1, 2)
        self.url_input = QLineEdit("https://speed.cloudflare.com/__down?bytes=10000000") # 10MB
        config_layout.addWidget(self.url_input, 1, 3)

        layout.addLayout(config_layout)

        # 按钮
        btn_layout = QHBoxLayout()
        self.start_btn = QPushButton("开始扫描测速")
        self.start_btn.setFixedSize(200, 40)
        self.start_btn.setStyleSheet("background-color: #0984E3; color: white; font-weight: bold; border-radius: 5px;")
        self.start_btn.clicked.connect(self.start_task)
        btn_layout.addWidget(self.start_btn)
        layout.addLayout(btn_layout)

        # 进度条
        self.progress_bar = QProgressBar()
        self.progress_bar.setStyleSheet("""
            QProgressBar { border: 1px solid #DFE6E9; border-radius: 5px; text-align: center; background: white; }
            QProgressBar::chunk { background-color: #00B894; }
        """)
        layout.addWidget(self.progress_bar)

        # 结果表格
        # 修改2：表格可以显示更多行，标题更新
        self.result_table = QTableWidget(0, 5)
        self.result_table.setHorizontalHeaderLabels(["IP地址", "延迟", "下载速度", "数据中心", "备注"])
        self.result_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.result_table.setStyleSheet("background: white; border: 1px solid #DFE6E9;")
        layout.addWidget(self.result_table)

        # 日志
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setFixedHeight(120)
        self.log_output.setStyleSheet("background: #2D3436; color: #ADFF2F; font-family: Consolas;")
        layout.addWidget(self.log_output)

    def log_info(self, text):
        self.log_output.append(f"[{datetime.now().strftime('%H:%M:%S')}] {text}")

    def start_task(self):
        self.start_btn.setEnabled(False)
        self.result_table.setRowCount(0)
        self.log_output.clear()
        
        port = int(self.port_input.text())
        threads = int(self.thread_input.text())
        count = int(self.count_input.text())

        self.scanner = ScannerThread(port, threads, count)
        self.scanner.progress_signal.connect(self.progress_bar.setValue)
        self.scanner.log_signal.connect(self.log_info)
        self.scanner.finished_signal.connect(self.on_scan_finished)
        self.scanner.start()

    def on_scan_finished(self, valid_ips):
        if not valid_ips:
            self.log_info("未发现存活IP，任务结束。")
            self.start_btn.setEnabled(True)
            return

        self.log_info(f"扫描到 {len(valid_ips)} 个存活IP，准备开始测速排名...")
        asyncio.run_coroutine_threadsafe(self.speed_test(valid_ips), self.loop)

    async def speed_test(self, ips):
        results = []
        timeout = aiohttp.ClientTimeout(total=10) # 测速最长10秒
        
        async with aiohttp.ClientSession(timeout=timeout) as session:
            tasks = []
            for ip in ips:
                tasks.append(self.test_single_ip(session, ip))
            
            # 分批测速，防止资源耗尽
            batch_size = 20
            for i in range(0, len(tasks), batch_size):
                batch = tasks[i : i + batch_size]
                batch_results = await asyncio.gather(*batch)
                for r in batch_results:
                    if r: results.append(r)
                self.log_info(f"测速进度: {min(i + batch_size, len(tasks))}/{len(tasks)}")

        # 修改3：测速排序后提取前 50 个结果并保存
        results.sort(key=lambda x: x['speed'], reverse=True)
        top_n = results[:50] 

        # 回到主线程更新 UI
        QTimer.singleShot(0, lambda: self.update_table(top_n))

    def update_table(self, top_n):
        self.result_table.setRowCount(len(top_n))
        for i, res in enumerate(top_n):
            self.result_table.setItem(i, 0, QTableWidgetItem(res['ip']))
            self.result_table.setItem(i, 1, QTableWidgetItem(f"{res['latency']:.1f}ms"))
            self.result_table.setItem(i, 2, QTableWidgetItem(f"{res['speed']:.2f} MB/s"))
            self.result_table.setItem(i, 3, QTableWidgetItem(res['colo']))
            self.result_table.setItem(i, 4, QTableWidgetItem(res['desc']))

        if top_n:
            # 导出前 50 个测速结果
            filename = f"优选测速前50_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            try:
                with open(filename, "w", newline="", encoding="utf-8-sig") as f:
                    writer = csv.DictWriter(f, fieldnames=["ip", "latency", "speed", "colo", "desc"])
                    writer.writeheader()
                    writer.writerows(top_n)
                self.log_info(f"🏆 测速完成！前 {len(top_n)} 名结果已保存至: {filename}")
            except Exception as e:
                self.log_info(f"保存测速CSV失败: {str(e)}")
        
        self.start_btn.setEnabled(True)

    async def test_single_ip(self, session, ip):
        url = self.url_input.text()
        start_time = time.time()
        try:
            # 这里简单使用连接测试作为测速，实际生产环境可下载小块文件
            connector = aiohttp.TCPConnector(ssl=False)
            async with session.get(url, proxy=None, headers={'Host': 'speed.cloudflare.com'}, allow_redirects=False) as response:
                latency = (time.time() - start_time) * 1000
                content_length = int(response.headers.get('Content-Length', 0))
                
                # 开始模拟下载测速
                start_download = time.time()
                data = await response.read()
                duration = time.time() - start_download
                
                speed = (len(data) / 1024 / 1024) / duration if duration > 0 else 0
                colo = response.headers.get('cf-ray', 'Unknown').split('-')[-1]
                
                return {
                    'ip': ip,
                    'latency': latency,
                    'speed': speed,
                    'colo': colo,
                    'desc': 'CloudFlare Node'
                }
        except:
            return None

def find_icon_file():
    # 图标逻辑略（保持原样）
    return None

if __name__ == "__main__":
    if platform.system() == "Darwin":
        os.environ['QT_MAC_WANTS_LAYER'] = '1'
    
    app = QApplication(sys.argv)
    window = CloudFlareScanApp()
    window.show()
    sys.exit(app.exec())
