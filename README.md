# Secure E-Voting System

A cryptographic e-voting system built with Python using RSA encryption,
digital signatures, and a TCP Client-Server architecture.

## Features
- RSA encryption implemented from scratch (no external libraries)
- SHA-256 digital signatures
- Anti-double-vote protection
- tkinter GUI for voter and server dashboard
- JSON persistence (survives server restart)

## How to Run

1. Generate keys (run once before the election):
   python keygen.py

2. Start the server:
   python gui_server.py

3. Start the client (new terminal):
   python gui_client.py

## Files
| File | Description |
|------|-------------|
| rsa_utils.py | RSA algorithm from scratch |
| keygen.py | Key pair generator for all voters |
| signature.py | SHA-256 hashing + digital signature |
| voting_server.py | Terminal voting server |
| voter_client.py | Terminal voter client |
| gui_client.py | tkinter voter GUI (Bonus) |
| gui_server.py | tkinter server dashboard (Bonus) |

## Requirements
Python 3.x — no external libraries needed

## Screenshots

### Server Dashboard
![Server Dashboard](screenshots/server_dashboard.png)

### Voter Client
![Voter Client](screenshots/client_voting.png)

## Academic Context
3rd Year Engineering — Introduction to Computer Security
Academic Year 2025-2026