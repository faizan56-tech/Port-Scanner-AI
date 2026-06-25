# =============================================================================
# FILE: core/scanner.py
# PURPOSE: Core TCP port scanning logic.
#          This file is completely independent of the GUI.
#          It handles: socket connections, threading, stop signals, callbacks.
# AUTHOR: Port Scanner Project — BSAI Term Project
# =============================================================================

import socket
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed


# -----------------------------------------------------------------------------
# CONSTANTS
# -----------------------------------------------------------------------------

# Maximum number of worker threads running simultaneously.
# Too high = OS resource exhaustion. 100 is a safe, fast balance.
MAX_THREADS = 100

# How long (in seconds) to wait for a port to respond before giving up.
# 0.5s is aggressive but acceptable for local/fast networks.
# Increase to 1.0–2.0 for scanning over the internet.
SOCKET_TIMEOUT = 0.5


# -----------------------------------------------------------------------------
# COMMON PORTS DICTIONARY
# Maps well-known port numbers → service names.
# This lives in scanner.py so the core is self-contained.
# The GUI will simply display whatever string this returns.
# -----------------------------------------------------------------------------

COMMON_SERVICES = {
    20:   "FTP (Data Transfer)",
    21:   "FTP (Control)",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP (Email Sending)",
    53:   "DNS",
    67:   "DHCP (Server)",
    68:   "DHCP (Client)",
    69:   "TFTP",
    80:   "HTTP",
    110:  "POP3 (Email Retrieval)",
    119:  "NNTP",
    123:  "NTP (Network Time)",
    135:  "Microsoft RPC",
    139:  "NetBIOS",
    143:  "IMAP (Email)",
    161:  "SNMP",
    194:  "IRC",
    389:  "LDAP",
    443:  "HTTPS",
    445:  "Microsoft SMB / Active Directory",
    465:  "SMTPS (Secure Email)",
    514:  "Syslog",
    587:  "SMTP (Email Submission)",
    631:  "IPP (Internet Printing)",
    993:  "IMAPS (Secure Email)",
    995:  "POP3S (Secure Email)",
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    2082: "cPanel HTTP",
    2083: "cPanel HTTPS",
    2181: "Apache ZooKeeper",
    3000: "Node.js / Grafana (Dev Server)",
    3306: "MySQL / MariaDB",
    3389: "RDP (Remote Desktop)",
    4200: "Angular Dev Server",
    5000: "Flask Dev Server",
    5432: "PostgreSQL",
    5900: "VNC (Remote Desktop)",
    5984: "CouchDB",
    6379: "Redis",
    6443: "Kubernetes API",
    7001: "WebLogic Server",
    8000: "HTTP Alternate / Django Dev",
    8080: "HTTP Proxy / Tomcat",
    8443: "HTTPS Alternate",
    8888: "Jupyter Notebook",
    9000: "PHP-FPM / SonarQube",
    9090: "Prometheus",
    9200: "Elasticsearch HTTP",
    9300: "Elasticsearch Transport",
    27017: "MongoDB",
    27018: "MongoDB Shard",
    50000: "IBM DB2",
}

# Port ranges for the GUI's "preset" dropdown
PORT_PRESETS = {
    "Common Ports (Top 40)": list(COMMON_SERVICES.keys()),
    "Well-Known (1–1023)":   list(range(1, 1024)),
    "Registered (1024–49151)": list(range(1024, 49152)),
    "All Ports (1–65535)":   list(range(1, 65536)),
}


# -----------------------------------------------------------------------------
# HELPER FUNCTION: get_service_name
# -----------------------------------------------------------------------------

def get_service_name(port: int) -> str:
    """
    Returns a human-readable service name for a given port number.

    First checks our COMMON_SERVICES dictionary.
    Falls back to Python's built-in socket.getservbyport() for other ports.
    Returns 'Unknown Service' if nothing is found.

    Args:
        port (int): The port number to look up.

    Returns:
        str: Service name (e.g., "HTTP", "SSH", "Unknown Service")
    """
    # Check our own detailed dictionary first
    if port in COMMON_SERVICES:
        return COMMON_SERVICES[port]

    # Fallback: ask Python's socket library
    try:
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Unknown Service"


# -----------------------------------------------------------------------------
# CORE FUNCTION: scan_port
# This is the atomic unit of work — scans exactly ONE port.
# -----------------------------------------------------------------------------

def scan_port(host: str, port: int, timeout: float = SOCKET_TIMEOUT) -> dict:
    """
    Attempts a TCP connect to a single (host, port) pair.

    This performs the TCP 3-way handshake (SYN → SYN-ACK → ACK).
    If the handshake completes → port is OPEN.
    If the connection is refused → port is CLOSED.
    If no response within timeout → port is FILTERED (firewall likely).

    Args:
        host    (str):   Target IP address or hostname.
        port    (int):   Port number to scan (1–65535).
        timeout (float): Seconds to wait before declaring FILTERED.

    Returns:
        dict: {
            "port":    int,   — port number
            "status":  str,   — "open", "closed", or "filtered"
            "service": str,   — human-readable service name
            "error":   str    — error message (only if something unexpected happened)
        }
    """
    result = {
        "port":    port,
        "status":  "closed",
        "service": get_service_name(port),
        "error":   None
    }

    try:
        # AF_INET  = IPv4
        # SOCK_STREAM = TCP (connection-oriented)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        # Set how long we wait for a response
        sock.settimeout(timeout)

        # connect_ex() returns:
        #   0          → connection SUCCESS (port is OPEN)
        #   Non-zero   → connection FAILED (OS error code)
        connect_result = sock.connect_ex((host, port))

        if connect_result == 0:
            result["status"] = "open"
        else:
            result["status"] = "closed"

    except socket.timeout:
        # No response received within the timeout window.
        # Could mean the port is silently dropped by a firewall.
        result["status"] = "filtered"

    except socket.gaierror:
        # getaddrinfo error — the hostname could not be resolved to an IP.
        result["status"] = "error"
        result["error"] = f"Could not resolve hostname: '{host}'"

    except socket.error as e:
        # Catch-all for other socket-level errors (network unreachable, etc.)
        result["status"] = "error"
        result["error"] = f"Socket error on port {port}: {str(e)}"

    finally:
        # ALWAYS close the socket — whether it succeeded or failed.
        # Not closing sockets leaks file descriptors and crashes the OS eventually.
        sock.close()

    return result


# =============================================================================
# MAIN CLASS: PortScanner
# Manages the full scanning lifecycle: start, run, stop, report.
# =============================================================================

class PortScanner:
    """
    Orchestrates a multi-threaded TCP port scan against a single target host.

    Usage (the GUI will call it like this):
        scanner = PortScanner()
        scanner.start_scan(
            host        = "192.168.1.1",
            ports       = range(1, 1025),
            on_result   = my_callback_function,
            on_complete = my_done_function
        )
        # Later, if the user clicks Stop:
        scanner.stop_scan()
    """

    def __init__(self):
        # threading.Event acts as a "stop signal flag"
        # When set → workers check it and stop themselves gracefully
        self._stop_event = threading.Event()

        # Keeps a reference to the background thread so we can join/check it
        self._scan_thread = None

    # -------------------------------------------------------------------------
    # PUBLIC METHOD: start_scan
    # -------------------------------------------------------------------------

    def start_scan(
        self,
        host: str,
        ports: list,
        on_result: callable,
        on_complete: callable,
        on_error: callable = None,
        max_threads: int = MAX_THREADS
    ):
        """
        Begins scanning in a background thread so the GUI stays responsive.

        Args:
            host        (str):      Target IP or hostname.
            ports       (list):     List of port numbers to scan.
            on_result   (callable): Called for every OPEN port found.
                                    Signature: on_result(result: dict)
            on_complete (callable): Called once when the scan finishes or is stopped.
                                    Signature: on_complete(total_open: int, was_stopped: bool)
            on_error    (callable): Called if a fatal error occurs before scanning starts.
                                    Signature: on_error(message: str)
            max_threads (int):      Number of parallel worker threads.
        """

        # Clear any leftover stop signal from a previous scan
        self._stop_event.clear()

        # Run the actual scan in a daemon thread.
        # "daemon=True" means: if the user closes the app, this thread dies too.
        # Without daemon=True, the app would hang waiting for threads to finish.
        self._scan_thread = threading.Thread(
            target=self._scan_worker,
            args=(host, ports, on_result, on_complete, on_error, max_threads),
            daemon=True
        )
        self._scan_thread.start()

    # -------------------------------------------------------------------------
    # PUBLIC METHOD: stop_scan
    # -------------------------------------------------------------------------

    def stop_scan(self):
        """
        Signals all worker threads to stop after finishing their current port.
        This is a graceful stop — it does NOT kill threads forcefully.
        """
        self._stop_event.set()

    # -------------------------------------------------------------------------
    # PUBLIC METHOD: is_scanning
    # -------------------------------------------------------------------------

    def is_scanning(self) -> bool:
        """
        Returns True if a scan is currently in progress, False otherwise.
        The GUI uses this to update button states.
        """
        return self._scan_thread is not None and self._scan_thread.is_alive()

    # -------------------------------------------------------------------------
    # PRIVATE METHOD: _scan_worker  (runs inside the background thread)
    # -------------------------------------------------------------------------

    def _scan_worker(
        self,
        host: str,
        ports: list,
        on_result: callable,
        on_complete: callable,
        on_error: callable,
        max_threads: int
    ):
        """
        The actual scanning engine. Runs inside a background thread.

        Uses ThreadPoolExecutor to manage a pool of worker threads.
        Each worker calls scan_port() for one port, then reports back.

        This method:
          1. Validates the host first (fail fast).
          2. Submits all port scan tasks to the thread pool.
          3. Collects results as they complete (not in order — fastest first).
          4. Checks the stop flag between results.
          5. Calls on_complete() when done.
        """

        # --- STEP 1: Validate host BEFORE starting the full scan ---
        try:
            # This resolves a hostname to IP, or validates that the IP is well-formed.
            # Raises socket.gaierror if invalid.
            resolved_ip = socket.gethostbyname(host)
        except socket.gaierror:
            # Host is invalid — report error to GUI and exit immediately
            if on_error:
                on_error(f"Invalid host or hostname could not be resolved: '{host}'")
            return

        # --- STEP 2: Start scanning ---
        open_count = 0
        was_stopped = False

        # ThreadPoolExecutor manages a pool of MAX_THREADS worker threads.
        # It queues tasks and assigns them to free threads automatically.
        with ThreadPoolExecutor(max_workers=max_threads) as executor:

            # Submit ALL port scan jobs to the pool at once.
            # executor.submit() returns a Future object — a "promise" of a result.
            # We store a dict: { future_object → port_number }
            futures = {
                executor.submit(scan_port, resolved_ip, port): port
                for port in ports
            }

            # as_completed() yields futures ONE BY ONE as they finish.
            # This is key: we get results immediately, not after all ports are done.
            for future in as_completed(futures):

                # Check stop flag — if set, break out of the loop cleanly.
                if self._stop_event.is_set():
                    was_stopped = True
                    # Cancel all pending (not yet started) futures
                    for f in futures:
                        f.cancel()
                    break

                try:
                    # Get the result from the completed future.
                    # .result() re-raises any exception that happened inside scan_port.
                    result = future.result()

                    # Only report OPEN ports to the GUI (no need to list closed ports)
                    if result["status"] == "open":
                        open_count += 1
                        on_result(result)  # ← GUI callback fires here for each open port

                except Exception as e:
                    # An unexpected error in a single port scan — log it but continue.
                    # We don't want one bad port to crash the entire scan.
                    pass

        # --- STEP 3: Notify GUI that scanning is finished ---
        on_complete(open_count, was_stopped)
