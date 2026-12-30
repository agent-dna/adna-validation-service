# ADNA Gateway

A Service is an MCP or API gateway, or a standalone MCP or API server, registered with the ADNA Gateway. Services like Kong, Azure APIM, Apigee or AWS API Gateway can't run AgentDNA themselves. The ADNA Gateway is a standalone server that runs the AgentDNA checks for them: the Service calls its API around every call that carries a signed workflow, and does what it says.

```text
Alice ──▶ Assistant ──signed HTTP call──▶ Service ──plain call──▶ App
                                            │  ▲
                              before / after│  │allowed? signed answer
                                            ▼  │
                                  ADNA Gateway
                                  checks the call, signs the app's answer
```

Agents sign their calls with [AgentDNA](https://github.com/agent-dna/agentdna)'s `SignedClient` (see "REST calls: Signed HTTP" in its README). The ADNA Gateway checks those calls, and signs the apps' answers, with its own AgentDNA identity.

## Run it

```sh
pip install git+https://github.com/agent-dna/adna-validation-service
cp .env.sample .env                # then fill it in
docker compose up -d               # Postgres, for local development
python scripts/register_service.py "Support Kong"   # once per Service: prints its key
adna-gateway
```

Every setting comes from the `.env` file in the current directory, and only from it: without the file the server doesn't start. [.env.sample](.env.sample) lists them:

| Setting | |
|---|---|
| `ADMIN_SERVICE_KEY`, `PROVENANCE_LAYER_URL` | Required. The ADNA Gateway registers with the provenance layer as an admin service (`admin:gateway`) using this key, and sends it with every safelist check. |
| `ADNA_GATEWAY_IDENTITY` | Required. The name of the ADNA Gateway's AgentDNA identity. |
| `DATABASE_URL` | Required. Postgres, with the registered Services. [docker-compose.yml](docker-compose.yml) runs one locally. The ADNA Gateway creates its tables at start if they're missing, and doesn't start if it can't reach the database. |
| `HOST`, `PORT` | Where the server listens. Default `127.0.0.1`, `8810`. |
| `CBAC_URL`, `CBAC_ENABLED` | The CBAC service, and whether to ask it (`POST /cbac/v2/authorize`). Default `https://cbac-service.agentdna.io`, `true`. |
| `CBAC_KEY` | Required while CBAC is on. Sent to CBAC as `X-CBAC-Key`. |

At start the server prints its AgentDNA ID: safelist it on the provenance layer. Run it next to the Service, reachable only by it.

### Registering Services

Each Service is registered once: `python scripts/register_service.py <name>` (from a clone of this repository) makes a new key, stores only its SHA3-256 in the `services` table (`name`, `key_hash`; created if missing), and prints the key once. The Service sends it on every `/check` and `/mcp/check`, in the `X-ADNA-Gateway-Key` header. Without a registered key the ADNA Gateway answers 401, and checks nothing. The Service's name and key hash go on the credential row, as `res_info`.

A Service that is sent sealed credentials (a person's credential locked to the Service's public key) also registers that public key, so the ADNA Gateway can check a sealed credential was sealed to the Service asking. Only the public key is stored, in the `service_public_keys` table (`kid`, `name`, `thumbprint`, `public_key_jwk`; created if missing):

- `--public-key FILE`: the Service already has a key pair. `FILE` is its public key, an EC P-256 JWK. A private key is refused.
- `--generate-key`: the Service has no key pair yet. One is made, its public key is registered, and its private key is printed once, for the Service's settings only. It is never stored.

The `kid` is the key's own `kid` if it has one, so a key already in use keeps the name IBS and the SDK seal with, and otherwise its RFC 7638 thumbprint. A `kid`, or a key, belongs to one Service only. Registering the same name again with a new public key adds it, so a Service can move to a new key.

## What the Service calls

1. **Before forwarding:** `POST /adna-gateway/v1/check {"path", "body", "headers"}`. The ADNA Gateway runs the safelist (everyone who signed the workflow), GRADE and CBAC checks. On a yes, it returns the plain call to forward (`method`, `path`, `content_type`, `body`) and the person's `run_id` and `signer_did` (who signed the workflow's first step), so the Service can get the person's key for the app from IBS, which checks the signer is that run's person. On a no, it returns the status and reason, and the refusal is recorded.
2. **After the app answers:** `POST /adna-gateway/v1/answered {"workflow", "status", "content_type", "body"}`. The ADNA Gateway signs the app's answer, or records the error. The Service sends back what it returns.

Calls without a workflow aren't AgentDNA's: the Service handles them as it would without AgentDNA. If the ADNA Gateway can't be reached, calls with a workflow are refused. The full request and answer formats are in [adna_gateway/validator.py](adna_gateway/validator.py). `GET /health` answers `{"status": "ok"}` while the ADNA Gateway is up.

With `AGENTDNA_AUTH_EVIDENCE` on, the ADNA Gateway also writes credential rows. On `/check` and `/mcp/check`, as `server_in`: the key that reached the Service, with what each check found (`checks`) and which registered Service asked (`res_info`). On `/answered` and `/mcp/answered`, as `server_out`: the key the Service sent to the app. An MCP server running the AgentDNA SDK also sends `backend_calls` on `/mcp/answered`: the calls its tool made to its own backends (`headers`, `destination`, `status`). Each is written as `server_out`, under the agent's call.

### MCP gateways

A Service in front of MCP servers calls the same pair, under `/mcp`, for a JSON-RPC `tools/call` that carries a signed workflow in `params._meta.agentdna`:

1. **Before forwarding:** `POST /adna-gateway/v1/mcp/check {"body", "headers", "description"}`, with `body` the raw JSON-RPC request, and `description` (optional) accepted but unused: CBAC takes tool descriptions from its own policies. The same checks as `/check`: GRADE, the safelist and CBAC. On a yes, it returns the `tools/call` to forward (without the signed workflow). On a no, the status and reason, as on `/check`.
2. **After the MCP server answers:** `POST /adna-gateway/v1/mcp/answered {"workflow", "status", "body"}`. The ADNA Gateway signs the result, with the tool's output, onto the agent's call, where the agent's AgentDNA relay expects it, and returns the JSON-RPC answer to send back. An HTTP or JSON-RPC error is recorded and passed through.

Other MCP messages (`initialize`, `tools/list`, ...) aren't AgentDNA's: the Service passes them through. The MCP server may answer with JSON or as an event stream; `/mcp/answered` always gives JSON back.

## Example

[examples/support_refund_agent](examples/support_refund_agent) does all of this with Kong: a support agent refunding a payment in Stripe and logging a ticket in Jira. Its `start.sh` starts the ADNA Gateway, and its `kong/` folder has the two Kong plugins: `agentdna-gateway`, which calls the ADNA Gateway's API, and `env-key`, which adds the app's key only to calls the ADNA Gateway allowed.

## Development

```sh
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e . --group dev
ruff format --check adna_gateway tests && ruff check adna_gateway tests && pyright && pytest
```
