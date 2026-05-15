import socket
import threading
import csv
import time

from queue import Queue

from services import services
from alerts import check_risk


print("=" * 60)
print("THREATWATCH - NETWORK RECON & ALERT SYSTEM")
print("=" * 60)

target = input("\nEnter Target IP or Website: ")
start_time = time.time()


queue = Queue()

lock = threading.Lock()

open_ports = []


def scan_port(port):

    try:

        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        s.settimeout(1)

        result = s.connect_ex((target, port))

        if result == 0:

            service = services.get(port, "Unknown Service")

            risk = check_risk(port)

            with lock:

                print(
                    f"[OPEN] Port {port} --> {service} --> {risk}"
                )

            open_ports.append((port, service, risk))

        s.close()

    except:
        pass


def worker():

    while not queue.empty():

        port = queue.get()

        scan_port(port)

        queue.task_done()


for port in range(1, 101):

    queue.put(port)


threads = []


for _ in range(50):

    t = threading.Thread(target=worker)

    t.start()

    threads.append(t)


for t in threads:

    t.join()


with open(
    "reports/scan_report.csv",
    "w",
    newline=""
) as file:

    writer = csv.writer(file)

    writer.writerow(
        ["Port", "Service", "Risk"]
    )

    for data in open_ports:

        writer.writerow(data)


with open(
    "logs/alerts.log",
    "w"
) as log:

    for port, service, risk in open_ports:

        if risk != "Low Risk":

            log.write(
                f"WARNING: Port {port} ({service}) -> {risk}\n"
            )

end_time = time.time()
print("\n" + "=" * 60)
print("SCAN COMPLETED")
print(f"Total Open Ports: {len(open_ports)}")
print(
    f"Time Taken: {round(end_time - start_time, 2)} seconds"
)
print("Report Saved: reports/scan_report.csv")
print("Alerts Saved: logs/alerts.log")
print("=" * 60)