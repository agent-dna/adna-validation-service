# ADNA gateway

API gateways like Kong, Azure APIM, Apigee or AWS API Gateway can't run AgentDNA themselves. The ADNA gateway is a standalone server that runs the AgentDNA checks for them: the resource gateway calls its API around every call that carries a signed workflow, and does what it says.

```text
Alice ──▶ Assistant ──signed HTTP call──▶ Resource gateway ──plain call──▶ App
                                            │  ▲
                              before / after│  │allowed? signed answer
                                            ▼  │
                                  ADNA gateway
                                  checks the call, signs the app's answer
```

Agents sign their calls with [AgentDNA](https://github.com/agent-dna/agentdna)'s `SignedClient` (see "REST calls: Signed HTTP" in its README). The ADNA gateway checks those calls, and signs the apps' answers, with its own AgentDNA identity.

## Run it

```sh
pip install git+https://github.com/agent-dna/adna-validation-service
cp .env.sample .env                # then fill it in
docker compose up -d               # Postgres, for local development
python scripts/register_resource_gateway.py "Support Kong"   # once per resource gateway: prints its key
adna-gateway
```

Every setting comes from the `.env` file in the current directory, and only from it: without the file the server doesn't start. [.env.sample](.env.sample) lists them:

| Setting | |
|---|---|
| `AGENTDNA_API_KEY`, `PROVENANCE_LAYER_URL` | Required. |
| `ADNA_GATEWAY_IDENTITY` | Required. The name of the service's AgentDNA identity. |
| `DATABASE_URL` | Required. Postgres, with the registered resource gateways. [docker-compose.yml](docker-compose.yml) runs one locally. |
| `HOST`, `PORT` | Where the server listens. Default `127.0.0.1`, `8810`. |
| `CBAC_URL`, `CBAC_ENABLED` | The CBAC service, and whether to ask it (`POST /cbac/v2/authorize`). Default `https://cbac-service.agentdna.io`, `true`. |
| `CBAC_KEY` | Required while CBAC is on. Sent to CBAC as `X-CBAC-Key`. |

At start the server prints its AgentDNA ID: safelist it on the admin server. Run it next to the resource gateway, reachable only by it.

### Registering resource gateways

Each resource gateway (an API or MCP gateway or server) is registered once: `python scripts/register_resource_gateway.py <name>` (from a clone of this repository) makes a new key, stores only its SHA3-256 in the `services` table (`name`, `key_hash`; created if missing), and prints the key once. The resource gateway sends it on every `/check` and `/mcp/check`, in the `X-ADNA-Gateway-Key` header. Without a registered key the service answers 401, and checks nothing. The resource gateway's name and key hash go on the credential row, as `res_info`.

A resource gateway that is sent sealed credentials (a person's credential locked to the resource gateway's public key) also registers that public key, so the service can check a sealed credential was sealed to the resource gateway asking. Only the public key is stored, in the `resource_gateway_public_keys` table (`kid`, `name`, `thumbprint`, `public_key_jwk`; created if missing):

- `--public-key FILE`: the resource gateway already has a key pair. `FILE` is its public key, an EC P-256 JWK. A private key is refused.
- `--generate-key`: the resource gateway has no key pair yet. One is made, its public key is registered, and its private key is printed once, for the resource gateway's settings only. It is never stored.

The `kid` is the key's own `kid` if it has one, so a key already in use keeps the name IBS and the SDK seal with, and otherwise its RFC 7638 thumbprint. A `kid`, or a key, belongs to one resource gateway only. Registering the same name again with a new public key adds it, so a resource gateway can move to a new key.

## What the resource gateway calls

1. **Before forwarding:** `POST /adna-gateway/v1/check {"path", "body", "headers"}`. The service runs the safelist (everyone who signed the workflow), GRADE and CBAC checks. On a yes, it returns the plain call to forward (`method`, `path`, `content_type`, `body`) and the person's `run_id` and `signer_did` (who signed the workflow's first step), so the resource gateway can get the person's key for the app from IBS, which checks the signer is that run's person. On a no, it returns the status and reason, and the refusal is recorded.
2. **After the app answers:** `POST /adna-gateway/v1/answered {"workflow", "status", "content_type", "body"}`. The service signs the app's answer, or records the error. The resource gateway sends back what it returns.

Calls without a workflow aren't AgentDNA's: the resource gateway handles them as it would without AgentDNA. If the service can't be reached, calls with a workflow are refused. The full request and answer formats are in [adna_gateway/validator.py](adna_gateway/validator.py). `GET /health` answers `{"status": "ok"}` while the service is up.

With `AGENTDNA_AUTH_EVIDENCE` on, the service also writes credential rows, both as `server_out`: on `/check` and `/mcp/check`, the key that reached the resource gateway, with what each check found (`checks`) and which registered resource gateway asked (`res_info`); on `/answered` and `/mcp/answered`, the key the resource gateway sent to the app.

### MCP gateways

A resource gateway in front of MCP servers calls the same pair, under `/mcp`, for a JSON-RPC `tools/call` that carries a signed workflow in `params._meta.agentdna`:

1. **Before forwarding:** `POST /adna-gateway/v1/mcp/check {"body", "headers", "description"}`, with `body` the raw JSON-RPC request, and `description` (optional) accepted but unused: CBAC takes tool descriptions from its own policies. The same checks as `/check`: GRADE, the safelist and CBAC. On a yes, it returns the `tools/call` to forward (without the signed workflow). On a no, the status and reason, as on `/check`.
2. **After the MCP server answers:** `POST /adna-gateway/v1/mcp/answered {"workflow", "status", "body"}`. The service signs the result, with the tool's output, onto the agent's call, where the agent's AgentDNA relay expects it, and returns the JSON-RPC answer to send back. An HTTP or JSON-RPC error is recorded and passed through.

Other MCP messages (`initialize`, `tools/list`, ...) aren't AgentDNA's: the resource gateway passes them through. The MCP server may answer with JSON or as an event stream; `/mcp/answered` always gives JSON back.

## Example

[examples/support_refund_agent](examples/support_refund_agent) does all of this with Kong: a support agent refunding a payment in Stripe and logging a ticket in Jira. Its `start.sh` starts the ADNA gateway, and its `kong/` folder has the two Kong plugins: `agentdna-gateway`, which calls the service's API, and `env-key`, which adds the app's key only to calls the service allowed.

## Development

```sh
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e . --group dev
ruff format --check adna_gateway tests && ruff check adna_gateway tests && pyright && pytest
```
