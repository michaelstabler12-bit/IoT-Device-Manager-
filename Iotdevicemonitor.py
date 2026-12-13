
import os
import json
import time
import hmac
import uuid
import socket
import random
import hashlib
import threading
import unittest

from datetime import datetime
from collections import Counter

# ==========================================
# IOT DEVICE MONITOR
# Developer: Michael Stabler
# Version: 7.0
# Advanced IoT Cybersecurity Lab
# ==========================================

APP_NAME = "IoT Device Monitor"
VERSION = "7.0"

MAX_TEMPERATURE = 35
MAX_HUMIDITY = 70

MAX_LOGIN_ATTEMPTS = 3
LOCKOUT_SECONDS = 300

MAX_NETWORK_FAILURES = 5
NETWORK_BLOCK_SECONDS = 300

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 5050

MAX_MESSAGE_SIZE = 8192
MAX_NONCES = 2000
MESSAGE_TIME_WINDOW = 60

DATA_FILE = "iot_data.json"
SECURITY_FILE = "security_events.json"
STATE_FILE = "security_state.json"
NONCE_FILE = "seen_nonces.json"
REPORT_FILE = "security_report.json"

DATA_LOCK = threading.RLock()
NONCE_LOCK = threading.RLock()
STATE_LOCK = threading.RLock()

server_ready = threading.Event()
server_stop = threading.Event()

network_server_running = False
authenticated_devices = set()

DEVICES = {
    "IOT-001": {
        "name": "Living Room Sensor",
        "key": "ROOM-1234"
    },
    "IOT-002": {
        "name": "Bedroom Sensor",
        "key": "BED-5678"
    },
    "IOT-003": {
        "name": "Garage Sensor",
        "key": "GARAGE-9012"
    }
}


# ==========================================
# DATA STORAGE AND SECURITY LOGGING
# ==========================================

def save_json(filename, data):
    """Save information to a JSON file."""
    try:
        with open(filename, "w", encoding="utf-8") as file:
            json.dump(data, file, indent=4)
        return True
    except (OSError, TypeError) as error:
        print("Storage error:", error)
        return False


def load_json(filename, default):
    """Load JSON data or return a default value."""
    try:
        with open(filename, "r", encoding="utf-8") as file:
            return json.load(file)
    except (OSError, json.JSONDecodeError):
        return default


def load_security_state():
    """Load saved login and network security records."""
    default_state = {
        "login_failures": {},
        "login_lockouts": {},
        "network_failures": {},
        "network_blocks": {}
    }

    saved_state = load_json(STATE_FILE, default_state)

    if not isinstance(saved_state, dict):
        saved_state = default_state.copy()

    for key in default_state:
        if not isinstance(saved_state.get(key), dict):
            saved_state[key] = {}

    return saved_state


security_state = load_security_state()


def save_security_state():
    """Persist security records safely."""
    with STATE_LOCK:
        save_json(STATE_FILE, security_state)


def load_security_events():
    """Load previously recorded security events."""
    events = load_json(SECURITY_FILE, [])

    if not isinstance(events, list):
        return []

    return events


security_events = load_security_events()


def log_event(event_type, message, severity="INFO", source="SYSTEM"):
    """Record an event with a timestamp and severity."""
    event = {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "event": str(event_type),
        "message": str(message),
        "severity": str(severity).upper(),
        "source": str(source)
    }

    with DATA_LOCK:
        security_events.append(event)

        # Keep the newest 2,000 events.
        if len(security_events) > 2000:
            del security_events[:-2000]

        save_json(SECURITY_FILE, security_events)

    print(
        "[" + event["severity"] + "]",
        event["event"] + ":",
        event["message"]
    )


def load_sensor_data():
    """Load saved sensor readings."""
    data = load_json(DATA_FILE, [])

    if not isinstance(data, list):
        return []

    return data


sensor_history = load_sensor_data()


def save_sensor_data():
    """Save sensor readings."""
    with DATA_LOCK:
        save_json(DATA_FILE, sensor_history)


def load_seen_nonces():
    """Load previously used network message IDs."""
    nonces = load_json(NONCE_FILE, [])

    if not isinstance(nonces, list):
        return []

    return nonces[-MAX_NONCES:]


seen_nonces = load_seen_nonces()


def save_seen_nonces():
    """Persist replay-protection records."""
    with NONCE_LOCK:
        save_json(NONCE_FILE, seen_nonces)



# ==========================================
#DEVICE AUTHENTICATION AND SENSORS
# ==========================================

def is_device_locked(device_id):
    """Check whether a device is temporarily locked."""
    with STATE_LOCK:
        lockout_until = security_state["login_lockouts"].get(
            device_id, 0
        )

    if time.time() < lockout_until:
        return True

    return False


def authenticate_device(device_id, supplied_key):
    """Authenticate a device using its assigned key."""
    if device_id not in DEVICES:
        log_event(
            "UNKNOWN_DEVICE",
            "Unknown device attempted authentication.",
            "WARNING",
            device_id
        )
        return False

    if is_device_locked(device_id):
        log_event(
            "DEVICE_LOCKED",
            "Authentication blocked by temporary lockout.",
            "WARNING",
            device_id
        )
        return False

    correct_key = DEVICES[device_id]["key"]

    if hmac.compare_digest(str(supplied_key), correct_key):
        with STATE_LOCK:
            security_state["login_failures"].pop(device_id, None)
            security_state["login_lockouts"].pop(device_id, None)

        save_security_state()
        authenticated_devices.add(device_id)

        log_event(
            "LOGIN_SUCCESS",
            "Device authenticated successfully.",
            "INFO",
            device_id
        )
        return True

    with STATE_LOCK:
        failures = security_state["login_failures"].get(
            device_id, 0
        ) + 1

        security_state["login_failures"][device_id] = failures

        if failures >= MAX_LOGIN_ATTEMPTS:
            security_state["login_lockouts"][device_id] = (
                time.time() + LOCKOUT_SECONDS
            )

    save_security_state()

    log_event(
        "LOGIN_FAILURE",
        "Invalid device credentials. Attempts: " + str(failures),
        "CRITICAL" if failures >= MAX_LOGIN_ATTEMPTS else "WARNING",
        device_id
    )

    return False


def generate_sensor_reading(device_id):
    """Generate simulated temperature and humidity readings."""
    if device_id not in DEVICES:
        return None

    return {
        "device_id": device_id,
        "device_name": DEVICES[device_id]["name"],
        "temperature": round(random.uniform(18, 40), 2),
        "humidity": round(random.uniform(30, 85), 2),
        "timestamp": datetime.now().isoformat(timespec="seconds")
    }


def check_sensor_alerts(reading):
    """Identify sensor readings outside configured limits."""
    if reading is None:
        return

    device_id = reading["device_id"]
    temperature = reading["temperature"]
    humidity = reading["humidity"]

    if temperature > MAX_TEMPERATURE:
        log_event(
            "HIGH_TEMPERATURE",
            "Temperature reached " + str(temperature),
            "WARNING",
            device_id
        )

    if humidity > MAX_HUMIDITY:
        log_event(
            "HIGH_HUMIDITY",
            "Humidity reached " + str(humidity),
            "WARNING",
            device_id
        )


def record_sensor_reading(reading):
    """Store a reading and check for environmental alerts."""
    if reading is None:
        return False

    with DATA_LOCK:
        sensor_history.append(reading)

        if len(sensor_history) > 5000:
            del sensor_history[:-5000]

        save_json(DATA_FILE, sensor_history)

    check_sensor_alerts(reading)
    return True


def monitor_device(device_id):
    """Authenticate and collect one sensor reading."""
    if device_id not in DEVICES:
        print("Device not found.")
        return False

    if device_id not in authenticated_devices:
        print("Device authentication required.")

        supplied_key = input("Enter device key: ")

        if not authenticate_device(device_id, supplied_key):
            print("Authentication failed.")
            return False

    reading = generate_sensor_reading(device_id)
    record_sensor_reading(reading)

    print("\nSensor reading:")
    print(json.dumps(reading, indent=4))

    return True


# ==========================================
#MESSAGE INTEGRITY AND REPLAY DEFENSE
# ==========================================

def canonical_message(message):
    """Convert message data into consistent JSON bytes."""
    unsigned_message = {
        key: value
        for key, value in message.items()
        if key != "signature"
    }

    return json.dumps(
        unsigned_message,
        sort_keys=True,
        separators=(",", ":")
    ).encode("utf-8")


def create_message_signature(message, secret_key):
    """Create an HMAC-SHA256 signature."""
    message_bytes = canonical_message(message)

    return hmac.new(
        secret_key.encode("utf-8"),
        message_bytes,
        hashlib.sha256
    ).hexdigest()


def create_secure_message(device_id, reading):
    """Build a signed sensor message."""
    if device_id not in DEVICES:
        return None

    message = {
        "device_id": device_id,
        "timestamp": time.time(),
        "nonce": str(uuid.uuid4()),
        "reading": reading
    }

    message["signature"] = create_message_signature(
        message,
        DEVICES[device_id]["key"]
    )

    return message


def validate_message_structure(message):
    """Check that a received message has required fields."""
    if not isinstance(message, dict):
        return False

    required_fields = {
        "device_id",
        "timestamp",
        "nonce",
        "reading",
        "signature"
    }

    if not required_fields.issubset(message.keys()):
        return False

    if not isinstance(message["device_id"], str):
        return False

    if not isinstance(message["timestamp"], (int, float)):
        return False

    if isinstance(message["timestamp"], bool):
        return False

    if not isinstance(message["nonce"], str):
        return False

    if not isinstance(message["reading"], dict):
        return False

    if not isinstance(message["signature"], str):
        return False

    if len(message["nonce"]) > 100:
        return False

    if len(message["signature"]) != 64:
        return False

    return True


def verify_network_message(message):
    """Verify credentials, signature, timestamp, and nonce."""
    if not validate_message_structure(message):
        log_event(
            "INVALID_MESSAGE",
            "Received malformed network message.",
            "WARNING"
        )
        return False

    device_id = message["device_id"]

    if device_id not in DEVICES:
        log_event(
            "UNKNOWN_NETWORK_DEVICE",
            "Message came from an unknown device.",
            "CRITICAL",
            device_id
        )
        return False

    expected_signature = create_message_signature(
        message,
        DEVICES[device_id]["key"]
    )

    if not hmac.compare_digest(
        message["signature"],
        expected_signature
    ):
        log_event(
            "MESSAGE_TAMPERING",
            "Message signature verification failed.",
            "CRITICAL",
            device_id
        )
        return False

    message_age = abs(time.time() - message["timestamp"])

    if message_age > MESSAGE_TIME_WINDOW:
        log_event(
            "EXPIRED_MESSAGE",
            "Message timestamp is outside the allowed window.",
            "WARNING",
            device_id
        )
        return False

    nonce = message["nonce"]

    with NONCE_LOCK:
        if nonce in seen_nonces:
            log_event(
                "REPLAY_DETECTED",
                "Previously received message was sent again.",
                "CRITICAL",
                device_id
            )
            return False

        seen_nonces.append(nonce)

        if len(seen_nonces) > MAX_NONCES:
            del seen_nonces[:-MAX_NONCES]

        save_json(NONCE_FILE, seen_nonces)

    return True


def accept_secure_reading(message):
    """Verify a message before accepting its sensor reading."""
    if not verify_network_message(message):
        return False

    reading = message["reading"]

    if reading.get("device_id") != message["device_id"]:
        log_event(
            "DEVICE_ID_MISMATCH",
            "Message device ID does not match its reading.",
            "CRITICAL",
            message["device_id"]
        )
        return False

    if not isinstance(reading.get("temperature"), (int, float)):
        return False

    if not isinstance(reading.get("humidity"), (int, float)):
        return False

    record_sensor_reading(reading)

    log_event(
        "SECURE_MESSAGE_ACCEPTED",
        "Authenticated sensor message accepted.",
        "INFO",
        message["device_id"]
    )

    return True


# ==========================================
#NETWORK SECURITY AND TCP SERVER
# ==========================================

def is_network_blocked(source_ip):
    """Check whether a network source is temporarily blocked."""
    with STATE_LOCK:
        blocked_until = security_state["network_blocks"].get(
            source_ip, 0
        )

    return time.time() < blocked_until


def record_network_failure(source_ip):
    """Track suspicious network activity."""
    with STATE_LOCK:
        failures = security_state["network_failures"].get(
            source_ip, 0
        ) + 1

        security_state["network_failures"][source_ip] = failures

        if failures >= MAX_NETWORK_FAILURES:
            security_state["network_blocks"][source_ip] = (
                time.time() + NETWORK_BLOCK_SECONDS
            )

    save_security_state()

    severity = "CRITICAL" if failures >= MAX_NETWORK_FAILURES else "WARNING"

    log_event(
        "NETWORK_FAILURE",
        "Rejected network message. Failure count: " + str(failures),
        severity,
        source_ip
    )


def record_network_success(source_ip):
    """Reset the failure count after a valid message."""
    with STATE_LOCK:
        security_state["network_failures"].pop(source_ip, None)
        security_state["network_blocks"].pop(source_ip, None)

    save_security_state()


def receive_line(connection):
    """Receive one bounded newline-delimited JSON message."""
    data = bytearray()

    while len(data) <= MAX_MESSAGE_SIZE:
        chunk = connection.recv(1)

        if not chunk:
            break

        if chunk == b"\n":
            return bytes(data)

        data.extend(chunk)

    if len(data) > MAX_MESSAGE_SIZE:
        raise ValueError("Message exceeds maximum size.")

    return bytes(data)


def handle_client(connection, address):
    """Process one incoming network connection."""
    source_ip = address[0]

    try:
        connection.settimeout(5)

        if is_network_blocked(source_ip):
            log_event(
                "BLOCKED_CONNECTION",
                "Blocked source attempted to connect.",
                "WARNING",
                source_ip
            )
            return

        raw_data = receive_line(connection)

        if not raw_data:
            record_network_failure(source_ip)
            return

        try:
            message = json.loads(raw_data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            record_network_failure(source_ip)
            return

        if accept_secure_reading(message):
            record_network_success(source_ip)
            response = {"status": "accepted"}
        else:
            record_network_failure(source_ip)
            response = {"status": "rejected"}

        connection.sendall(
            (json.dumps(response) + "\n").encode("utf-8")
        )

    except (OSError, ValueError) as error:
        log_event(
            "CONNECTION_ERROR",
            str(error),
            "WARNING",
            source_ip
        )

    finally:
        try:
            connection.close()
        except OSError:
            pass


def network_server():
    """Run the local TCP receiver."""
    global network_server_running

    server_socket = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    try:
        server_socket.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_REUSEADDR,
            1
        )

        server_socket.bind((SERVER_HOST, SERVER_PORT))
        server_socket.listen(5)
        server_socket.settimeout(1)

        network_server_running = True
        server_ready.set()

        log_event(
            "SERVER_STARTED",
            "Local network receiver started on port " + str(SERVER_PORT),
            "INFO"
        )

        while not server_stop.is_set():
            try:
                connection, address = server_socket.accept()

                thread = threading.Thread(
                    target=handle_client,
                    args=(connection, address),
                    daemon=True
                )
                thread.start()

            except socket.timeout:
                continue

    except OSError as error:
        log_event(
            "SERVER_ERROR",
            str(error),
            "CRITICAL"
        )

        server_ready.set()

    finally:
        network_server_running = False
        server_socket.close()

        log_event(
            "SERVER_STOPPED",
            "Local network receiver stopped.",
            "INFO"
        )

# ==========================================
#  SERVER CONTROLS AND TRANSMISSION
# ==========================================

def start_network_server():
    """Start the TCP server in a background thread."""
    global network_server_running

    if network_server_running:
        print("Network server is already running.")
        return False

    server_stop.clear()
    server_ready.clear()

    server_thread = threading.Thread(
        target=network_server,
        daemon=True
    )
    server_thread.start()

    if not server_ready.wait(timeout=5):
        print("Server startup timed out.")
        return False

    if not network_server_running:
        print("Server could not start. Check the security log.")
        return False

    print("Network server started successfully.")
    return True


def stop_network_server():
    """Request the TCP server to stop."""
    if not network_server_running:
        print("Network server is not running.")
        return False

    server_stop.set()
    print("Server shutdown requested.")
    return True


def send_secure_reading(device_id, reading):
    """Send a signed sensor reading to the local TCP server."""
    if device_id not in DEVICES:
        print("Unknown device.")
        return False

    if not network_server_running:
        print("Start the network server first.")
        return False

    message = create_secure_message(device_id, reading)

    if message is None:
        return False

    try:
        with socket.create_connection(
            (SERVER_HOST, SERVER_PORT),
            timeout=5
        ) as connection:

            connection.settimeout(5)

            connection.sendall(
                (json.dumps(message) + "\n").encode("utf-8")
            )

            response_data = receive_line(connection)

            if not response_data:
                print("No response received.")
                return False

            response = json.loads(response_data.decode("utf-8"))

            if response.get("status") == "accepted":
                print("Secure transmission accepted.")
                return True

            print("Secure transmission rejected.")
            return False

    except (OSError, ValueError, json.JSONDecodeError) as error:
        log_event(
            "TRANSMISSION_ERROR",
            str(error),
            "WARNING",
            device_id
        )
        print("Transmission failed:", error)
        return False


def scan_all_devices():
    """Generate readings for all registered devices."""
    print("\nScanning registered devices...")

    for device_id in DEVICES:
        if device_id not in authenticated_devices:
            print("\nAuthentication required for", device_id)
            supplied_key = input("Enter device key: ")

            if not authenticate_device(device_id, supplied_key):
                print("Skipping device.")
                continue

        reading = generate_sensor_reading(device_id)
        record_sensor_reading(reading)

        print("\n", DEVICES[device_id]["name"])
        print("Temperature:", reading["temperature"])
        print("Humidity:", reading["humidity"])

    print("\nDevice scan complete.")


def transmit_device_reading(device_id):
    """Generate and securely transmit one device reading."""
    if device_id not in DEVICES:
        print("Device not found.")
        return False

    if device_id not in authenticated_devices:
        print("Authenticate this device first.")
        return False

    reading = generate_sensor_reading(device_id)

    print("\nGenerated reading:")
    print(json.dumps(reading, indent=4))

    return send_secure_reading(device_id, reading)
    
    
    
# ==========================================
#  SECURITY DASHBOARD AND REPORTING
# ==========================================

def show_device_status():
    """Display all registered IoT devices."""
    print("\n========== DEVICE STATUS ==========")

    for device_id, details in DEVICES.items():
        status = (
            "AUTHENTICATED"
            if device_id in authenticated_devices
            else "NOT AUTHENTICATED"
        )

        locked = is_device_locked(device_id)

        if locked:
            status = "LOCKED"

        print("\nDevice ID:", device_id)
        print("Name:", details["name"])
        print("Status:", status)

    print("\n===================================")


def show_security_events(limit=15):
    """Display the most recent security events."""
    print("\n========== SECURITY EVENTS ==========")

    with DATA_LOCK:
        recent_events = list(security_events[-limit:])

    if not recent_events:
        print("No security events recorded.")
        return

    for event in reversed(recent_events):
        print("\nTime:", event["timestamp"])
        print("Type:", event["event"])
        print("Severity:", event["severity"])
        print("Source:", event["source"])
        print("Message:", event["message"])

    print("\n=====================================")


def show_sensor_history(limit=15):
    """Display recent sensor readings."""
    print("\n========== SENSOR HISTORY ==========")

    with DATA_LOCK:
        readings = list(sensor_history[-limit:])

    if not readings:
        print("No sensor readings available.")
        return

    for reading in reversed(readings):
        print("\nDevice:", reading.get("device_id", "Unknown"))
        print("Temperature:", reading.get("temperature", "N/A"))
        print("Humidity:", reading.get("humidity", "N/A"))
        print("Timestamp:", reading.get("timestamp", "Unknown"))

    print("\n====================================")


def show_security_dashboard():
    """Display an overview of system security."""
    with DATA_LOCK:
        events = list(security_events)
        readings = list(sensor_history)

    severity_counts = Counter(
        event.get("severity", "UNKNOWN")
        for event in events
    )

    print("\n===================================")
    print("       IOT SECURITY DASHBOARD")
    print("===================================")

    print("Registered devices:", len(DEVICES))
    print("Authenticated devices:", len(authenticated_devices))
    print("Sensor readings:", len(readings))
    print("Security events:", len(events))

    print("\nEvent severity:")
    print("INFO:", severity_counts.get("INFO", 0))
    print("WARNING:", severity_counts.get("WARNING", 0))
    print("CRITICAL:", severity_counts.get("CRITICAL", 0))

    print("\nNetwork server:")
    print(
        "RUNNING"
        if network_server_running
        else "STOPPED"
    )

    print("\nRecent security activity:")

    for event in reversed(events[-5:]):
        print(
            event.get("severity"),
            "-",
            event.get("event")
        )

    print("\n===================================")


def generate_security_report():
    """Generate a JSON security summary."""
    with DATA_LOCK:
        events = list(security_events)
        readings = list(sensor_history)

    severity_counts = Counter(
        event.get("severity", "UNKNOWN")
        for event in events
    )

    report = {
        "application": APP_NAME,
        "version": VERSION,
        "generated_at": datetime.now().isoformat(
            timespec="seconds"
        ),
        "registered_devices": len(DEVICES),
        "authenticated_devices": len(authenticated_devices),
        "sensor_readings": len(readings),
        "total_security_events": len(events),
        "event_severity": dict(severity_counts),
        "network_server_running": network_server_running,
        "recent_events": events[-20:]
    }

    if save_json(REPORT_FILE, report):
        log_event(
            "REPORT_GENERATED",
            "Security report saved to " + REPORT_FILE,
            "INFO"
        )
        print("\nSecurity report generated successfully.")
        print("File:", REPORT_FILE)
        return True

    print("Could not generate security report.")
    return False



# ================================================================] SELF-TESTS AND MAIN MENU
# ==========================================

def run_self_tests():
    """Run basic tests on important security functions."""

    class SecurityTests(unittest.TestCase):

        def setUp(self):
            self.message = {
                "device_id": "IOT-001",
                "timestamp": time.time(),
                "nonce": "test-nonce-123",
                "reading": {
                    "device_id": "IOT-001",
                    "temperature": 25.5,
                    "humidity": 45.0
                }
            }

        def test_message_signature(self):
            signature = create_message_signature(
                self.message,
                DEVICES["IOT-001"]["key"]
            )
            self.assertEqual(len(signature), 64)

        def test_signature_changes_when_data_changes(self):
            original = create_message_signature(
                self.message,
                DEVICES["IOT-001"]["key"]
            )

            changed = dict(self.message)
            changed["timestamp"] += 1

            new_signature = create_message_signature(
                changed,
                DEVICES["IOT-001"]["key"]
            )

            self.assertNotEqual(original, new_signature)

        def test_valid_message_structure(self):
            signed_message = dict(self.message)
            signed_message["signature"] = create_message_signature(
                signed_message,
                DEVICES["IOT-001"]["key"]
            )

            self.assertTrue(
                validate_message_structure(signed_message)
            )

        def test_invalid_message_structure(self):
            self.assertFalse(
                validate_message_structure({"device_id": "IOT-001"})
            )

        def test_signature_is_deterministic(self):
            first = create_message_signature(
                self.message,
                DEVICES["IOT-001"]["key"]
            )

            second = create_message_signature(
                self.message,
                DEVICES["IOT-001"]["key"]
            )

            self.assertEqual(first, second)

    print("\nRunning IoT security self-tests...\n")

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(
        SecurityTests
    )

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    print("\nTests passed:", result.testsRun - len(result.failures) - len(result.errors))
    print("Tests failed:", len(result.failures) + len(result.errors))

    return result.wasSuccessful()


def show_menu():
    """Display the main application menu."""
    print("\n")
    print("========================================")
    print("         IOT DEVICE MONITOR")
    print("              VERSION 7.0")
    print("========================================")
    print("1. Show security dashboard")
    print("2. Show registered devices")
    print("3. Monitor individual device")
    print("4. Securely transmit sensor reading")
    print("5. Scan all devices")
    print("6. Start network server")
    print("7. Stop network server")
    print("8. Show sensor history")
    print("9. Show security events")
    print("10. Generate security report")
    print("11. Run automated self-tests")
    print("0. Exit")
    print("========================================")


def main():
    """Start the IoT Device Monitor application."""
    log_event(
        "APPLICATION_STARTED",
        APP_NAME + " version " + VERSION + " started.",
        "INFO"
    )

    while True:
        show_menu()

        choice = input("\nSelect an option: ").strip()

        if choice == "1":
            show_security_dashboard()

        elif choice == "2":
            show_device_status()

        elif choice == "3":
            device_id = input(
                "Enter device ID (IOT-001, IOT-002, IOT-003): "
            ).strip().upper()

            monitor_device(device_id)

        elif choice == "4":
            device_id = input(
                "Enter device ID: "
            ).strip().upper()

            transmit_device_reading(device_id)

        elif choice == "5":
            scan_all_devices()

        elif choice == "6":
            start_network_server()

        elif choice == "7":
            stop_network_server()

        elif choice == "8":
            show_sensor_history()

        elif choice == "9":
            show_security_events()

        elif choice == "10":
            generate_security_report()

        elif choice == "11":
            run_self_tests()

        elif choice == "0":
            print("\nShutting down IoT Device Monitor...")

            stop_network_server()

            save_security_state()
            save_sensor_data()

            log_event(
                "APPLICATION_STOPPED",
                "Application shut down normally.",
                "INFO"
            )

            print("Application closed.")
            break

        else:
            print("Invalid option. Please try again.")


if __name__ == "__main__":
    main()
