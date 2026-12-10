# BYTECITY_AI_Hackathon

Team BrainForge · RUET CSE Fest 2K27

Night Watch is a FastAPI service for the Mission 01 simulated banking stream. It keeps an independent in-memory ledger and event queue per session.

## Setup

With Python 3.11 or later, install the dependencies and run the service:

```sh
python -m pip install -r requirements.txt
python -m uvicorn night_watch.api:app --host 0.0.0.0 --port 8000
```

Run one process and one replica. Each process owns its sessions, and a restart clears them. For public hosting, route HTTPS traffic to the Uvicorn service.

`GET /health` returns `{"status":"ok"}`. Send one event object per `POST /decide` request.

## Rule compilation

The deployed service uses a local English parser without an API key. It recognizes the published history feature families, comparisons, quoted literals, and grouped conditions. New phrasing can still fail to compile or be interpreted incorrectly. To handle the wider range of English in the rule-language specification, set these environment variables for an OpenAI-compatible chat completions endpoint:

| Variable | Purpose |
| --- | --- |
| `NIGHT_WATCH_RULE_MODEL` | Model name. Setting it enables model-based compilation. |
| `NIGHT_WATCH_RULE_API_KEY` | Bearer token if the endpoint requires one. |
| `NIGHT_WATCH_RULE_API_URL` | Chat completions URL. Defaults to `https://api.openai.com/v1/chat/completions`. |

Keep the supplied rule-language PDF in its original problem directory for model-based compilation. Only rule text and its language reference are sent to the compiler. The API evaluates compiled rules locally. An untranslatable ruleset gets the specified `422 COMPILATION_FAILED` response.

The supplied documents specify rule order and stop behavior but leave the winning decision for conflicting matches implicit. This implementation uses `DECLINE` over `HOLD` over `APPROVE` and returns matched reasons and rule IDs in evaluation order.

## Public fixture

With the server running, replay Night 0, including the concurrent out-of-order wave:

```sh
python tests/night_0.py
```

The replay checks HTTP statuses and response fields. Explanations are checked for nonempty text, as the problem allows free wording.

## Credits

The RUET CSE Fest organizers supplied the problem statement, rule-language reference, and Night 0 data. The implementation uses FastAPI, Uvicorn, and pypdf. OpenAI Codex assisted with implementation and testing. The runtime model is configurable, and the public fixture can run using the local parser alone.

## Deployment and submission

For a container host, build the included Dockerfile and expose the host-assigned `PORT`. The Render Free deployment uses one replica and one worker. Idle spin-down and restarts clear active session state. Keep the same deployment running until 14 December 2026 at 10:00 PM Bangladesh time, the longer window stated in the official rulebook.

Before submission, replay the public fixture against the deployed HTTPS URL and verify the lightweight contract checks locally:

```sh
python tests/night_0.py --base-url https://night-watch-brainforge.onrender.com
python tests/contract.py
python -m unittest discover -s tests -v
```

The team leader submits the Team ID, public HTTPS base URL, GitHub repository URL, deployed commit hash, and explanation video by 10 December 2026 at 10:00 PM Bangladesh time. The repository must be public or shared with the organizers after the deadline.
