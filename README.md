Always store HMAC-SHA256 (text).
Store a short preview (80 chars) only from after redaction text and never for blocked requests.
Never store the full prompt or reply.



\## Limitations



Giskard scan hit a library crash: I set up '.venv-giskard' and tried running 'redteam/giskard\_scan.py' on Python 3.12, but it crashed on import inside 'giskard.check' and 'pydantic' with TypeError: unhashable type: 'list'. Even after trying to pin 'pydantic', it kept failing, and no Giskard HTML report or dynamic scan results came out of it. I moved forward with 'generate\_variants.py' (`redteam/generated.json`) alongside 'fixtures.json' so the test suite stayed solid and honest about what actually ran.

