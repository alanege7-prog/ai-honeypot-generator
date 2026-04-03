 ai-honeypot-generator
An SSH honeypot that tricks attackers into a fake Ubuntu server and logs everything they do.



What it does
Someone connects on port 2222. They get a password prompt — any password works. Then they're in a fake shell with real-looking users in /etc/passwd, a .aws/credentials file with plausible keys, running processes in ps aux. It looks like a real box. It isn't. Every command they run gets written to SQLite.


<img width="1086" height="620" alt="api server logs screenshot" src="https://github.com/user-attachments/assets/a7683be4-f790-404d-b2a9-dffec7ece9b8" />


<img width="993" height="610" alt="ssh demo session screenshot" src="https://github.com/user-attachments/assets/ca04274e-c4df-48b4-a47a-38824bfe2418" />






Two processes keep it running: the SSH server on port 2222 and a FastAPI dashboard on port 8000 for querying what happened. The fake filesystem regenerates each run using Markov chains. Credentials come from Faker. The logger uses WAL mode and asyncio.Lock so nothing gets dropped under concurrent sessions.

Quick start
bashpip install -e ".[dev]"
cp .env.example .env
# open .env and set API_KEY

# terminal 1
python -m src.honeypot.server

# terminal 2
python -m src.dashboard.main
bashssh -p 2222 root@localhost
# enter anything as the password

API
All endpoints except /health require X-API-Key in the request header.
MethodEndpointWhat it returnsGET/healthhealth checkGET/sessions/all sessionsGET/sessions/statsattacker stats by IPGET/sessions/{id}one sessionGET/commands/topmost-used commandsGET/commands/{session_id}commands from a session
On Windows PowerShell:
powershellInvoke-WebRequest -Uri "http://127.0.0.1:8000/commands/top" `
  -Headers @{"X-API-Key"="your-key"} -UseBasicParsing | Select-Object -ExpandProperty Content

Tests
bashpytest -v
# 80 tests: 67 unit, 4 SSH integration, 9 dashboard integration
```

---

## Structure
```
src/
├── honeypot/
│   ├── server.py       # asyncssh SSH server
│   ├── shell.py        # fake shell dispatcher
│   ├── session.py      # session handling
│   ├── filesystem.py   # Markov-generated filesystem
│   └── datagen.py      # Faker-generated credentials
├── dashboard/
│   ├── main.py         # FastAPI app
│   └── routers/        # health, sessions, commands
├── logger/
│   ├── writer.py       # async event writer
│   ├── reader.py       # query layer
│   └── models.py       # data models
└── config.py

Stack
asyncssh · FastAPI · SQLite · Faker · pytest

