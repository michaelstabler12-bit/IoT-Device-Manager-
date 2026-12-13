IoT Service Manager

Version 7.0 | Python Cybersecurity Project

Developer: Michael Stabler

Project Overview

IoT Service Manager is a Python-based educational project designed to simulate IoT device monitoring and demonstrate fundamental cybersecurity concepts.

The application provides simulated IoT devices, sensor monitoring, device authentication, secure message transmission, and security event reporting.

This project was developed as a hands-on programming and cybersecurity learning experience with AI-assisted coding.

Features

- Multiple simulated IoT devices
- Temperature and humidity monitoring
- Device authentication
- Failed-login tracking and temporary lockouts
- HMAC-SHA256 message authentication
- Message tampering detection
- Replay attack detection
- TCP network communication
- Suspicious connection tracking
- Automated security event logging
- Security dashboard
- JSON data storage and reporting
- Automated self-tests

Technologies

- Python 3
- JSON
- TCP/IP networking
- Socket programming
- Threading
- HMAC-SHA256
- Hashing
- Unit testing

Running the Application

Run the Python file:

"Iotdevicemanager.py"

The application displays an interactive menu with monitoring, authentication, reporting, networking, and testing functions.

Select option 11 to run the automated self-tests.

Testing

The current version includes five automated self-tests covering:

- Message signature generation
- Signature changes when message data changes
- Message structure validation
- Invalid message rejection
- Deterministic signature generation

All five self-tests passed during initial testing.

Security and Limitations

This is an educational cybersecurity simulation, not a production-ready IoT security platform.

- Device credentials are demonstration credentials.
- The TCP server listens on localhost only.
- Sensor readings are simulated.
- Security testing is limited to the included self-tests.
- Additional testing and security hardening are required before real-world deployment.

Development Disclosure

This project was developed by Michael Stabler with AI-assisted coding.

AI assistance was used during development. The developer is actively learning, reviewing, testing, and improving the Python code to understand its functionality and cybersecurity concepts.

Future Development

Potential improvements include:

- External configuration for device credentials
- Improved network security testing
- Expanded automated test coverage
- Device communication over a local network
- More advanced threat detection
- Improved dashboard functionality

---

Project: IoT Service Manager
Developer: Michael Stabler
Version: 7.0