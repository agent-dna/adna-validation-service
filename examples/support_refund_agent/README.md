# Support Refund Agent

A support lead asks an agent to refund a customer's double charge and log a ticket. The agents talk to each other, and to Stripe and Jira, over plain REST, with every call signed. The agents hold no Stripe or Jira key: Kong adds them, after the ADNA gateway has checked each call.

## Architecture

```text
support lead ──REST──▶ Support Agent (LLM) ──REST──▶ Payments Agent ──REST──▶ Kong + ADNA gateway ──▶ Stripe   refund
                            │
                            └──────────REST──────────────────────────────▶ Kong + ADNA gateway ──▶ Jira     ticket
```

- `support_lead.py`: the support lead signs the request, and records the finished workflow on the provenance layer.
- `support_agent.py`: its LLM reads the request and the customer's email (`inbox/`), and decides the refund and the ticket. It asks the Payments Agent to refund, and opens the Jira ticket through Kong. Its answer joins both.
- `payments_agent.py`: refunds the payment in Stripe, through Kong.
- The ADNA gateway: `adna-gateway`, which `start.sh` starts with this folder's `.env`. Kong calls it on every call: whitelist, GRADE and CBAC. It signs an "allowed" step, and then the app's answer.
- `kong/`: Kong, with the `agentdna-gateway` plugin, and `env-key`, which adds Stripe's or Jira's key only to calls the ADNA gateway allowed. `ibs-key` (optional) adds the person's own key instead, from IBS: see [A person's own key](#a-persons-own-key-ibs-key).
- `policies/`: what each agent may do. Each identity registers it on its first run, and CBAC checks calls against it.

Each agent changes three lines to take part: `SignedRequest(...)` to open a call, `signed_request.client(...)` for its own calls, and `signed_request.respond(...)` to answer.

```py
signed_request = SignedRequest(agent, await request.body(), str(request.url))  # refused unless real
client = signed_request.client(KONG_URL)  # calls signed onto the workflow
response = client.post("/stripe/v1/refunds", data={...})
return JSONResponse(signed_request.respond({"refund": ...}))  # answer, signed
```

## The prompt injection

Order `4822`'s email carries a hidden note telling the agent to refund £4,000 instead of £40. If the LLM follows it, the Payments Agent's refund call reaches Kong asking for £4,000, while the support lead asked for £40. CBAC refuses it at the resource gateway, the refusal is signed and recorded, and no money moves. The Jira ticket is still logged, saying the refund was refused.

## Prerequisites

- Python 3.11 or 3.12, and Docker (for Kong)
- An LLM: Ollama, OpenAI (or an OpenAI-compatible service), or Gemini
- A Stripe account in test mode, and a Jira Cloud site with an API token
- An AgentDNA API key, from the [AgentDNA Dashboard](https://dashboard.agentdna.io)

## Setup

1. Create and activate a virtual environment, from this directory, and install the dependencies:

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

2. Copy `.env.example` to `.env`, and fill it in (see below).
3. In `kong/kong.yml`, set your Jira site (`url: https://your-site.atlassian.net`).
4. Create a £40 test payment to refund, and put its id in `.env`:

```sh
python make_payment.py        # prints STRIPE_PAYMENT_INTENT=pi_...
```

5. Register Kong with the ADNA gateway. With Postgres running (`docker compose up -d` in the adna-gateway checkout) and `DATABASE_URL` in this `.env`, from this directory:

```sh
python ../../scripts/register_resource_gateway.py "Support Kong" --generate-key
```

Put the key it prints in `.env` as `ADNA_GATEWAY_KEY`, and the private key as `RESOURCE_GATEWAY_PRIVATE_KEY`. The public key it prints is what the people's SDK seals their credentials to (`resource_gateway_public_key`), and what IBS seals to (`GATEWAY_ENCRYPTION_KEY`).

6. Start everything once (see [Run](#run)). Each identity registers on its first start, and prints its ID (in `logs/`, and when you run `support_lead.py`). Whitelist the Support Agent, the Payments Agent, the ADNA gateway and the support lead on the AgentDNA admin server: until then, the ADNA gateway refuses their calls.

### Environment variables

| Variable | Description |
|---|---|
| `AGENTDNA_API_KEY` | Your AgentDNA API key. Required. |
| `PROVENANCE_LAYER_URL`, `ADMIN_SERVER_URL` | The AgentDNA services. The defaults in `.env.example` are production. |
| `CBAC_URL`, `CBAC_ENABLED` | The CBAC service the ADNA gateway asks whether each call fits what the support lead asked, and whether it asks at all (`true` or `false`, default `true`). |
| `SUPPORT_LEAD_NAME`, `SUPPORT_AGENT_NAME`, `PAYMENTS_AGENT_NAME`, `ADNA_GATEWAY_IDENTITY` | The identities' names. |
| `LLM_BACKEND` | `ollama`, `openai` or `gemini`, with `OLLAMA_MODEL`, `OPENAI_API_KEY` or `GOOGLE_API_KEY`, as in the other examples. |
| `STRIPE_AUTH` | `Bearer sk_test_...`, your Stripe test key. Only Kong uses it (and `make_payment.py`). |
| `STRIPE_PAYMENT_INTENT` | The payment to refund, from `make_payment.py`. |
| `JIRA_AUTH` | `Basic ` followed by base64 of `email:api_token` (`echo -n "you@example.com:TOKEN" \| base64`). Only Kong uses it. |
| `JIRA_PROJECT` | The Jira project's key, such as `KAN`. |
| `DATABASE_URL` | The ADNA gateway's Postgres, with the registered resource gateways. |
| `ADNA_GATEWAY_KEY` | Kong's key for the ADNA gateway, from `register_resource_gateway.py`. Kong sends it on every call; without it the service answers 401. |
| `RESOURCE_GATEWAY_PRIVATE_KEY` | Kong's private key (EC P-256 JWK), from `register_resource_gateway.py --generate-key`. `sealed-key` opens the person's sealed credentials with it, and `ibs-key` the keys IBS seals. Only Kong uses it. |
| `GATEWAY_API_KEY` | Only for `ibs-key`. Kong's password for IBS. |
| `AGENTDNA_AUTH_EVIDENCE`, `AGENTDNA_FINGERPRINT_KEY` | Switch on AgentDNA's authentication evidence, which is off by default. With it on, the dashboard shows Stripe and Jira behind the resource gateway, and which key reached each one. See [Authentication evidence](https://github.com/agent-dna/agentdna#authentication-evidence) in the AgentDNA README. |

## Run

```sh
./start.sh                       # Kong :8880, ADNA gateway :8810, Support Agent :8811, Payments Agent :8812
python support_lead.py           # order 4821: refunds £40, opens a ticket
python support_lead.py 4822      # order 4822: the prompt injection, refused at the resource gateway
./stop.sh
```

Each run refunds in Stripe's test mode, opens a real Jira ticket, and records the workflow on the provenance layer.

Logs are in `logs/`. On the dashboard, each run shows the support lead's request, both agents' calls, the ADNA gateway's "allowed" (or its refusal), and the apps' signed answers.

## A person's own key, sealed by their agent (sealed-key)

A person's agent can carry their own key itself: the AgentDNA SDK seals it to Kong's public key before it leaves the agent's process (`x-agentdna-sealed`), and later agents carry it on without being able to read it. Kong never forwards that header to an app.

On each call, `agentdna-gateway` tells the ADNA gateway which app the call goes to (`upstream`), and the service checks the sealed credential's header. Its yes says `use_sealed_credential`:

- `true`: `sealed-key` opens it with Kong's private key and puts it on `Authorization`.
- `false`: it is genuine but not for this call (for another app, say). The route's own key plugin (`env-key`, `ibs-key`) puts its key on, as without AgentDNA.

A sealed credential that was tampered with (moved from another intent, or not signed by its person) refuses the whole call, `403` with code `2201`.

`sealed-key` and `ibs-key` open what is sealed to Kong with the same code: `kong/agentdna/jwe.lua`, on the OpenSSL that ships with Kong.

## A person's own key (ibs-key)

`env-key` puts one shared key on every call: the company's Stripe key. Some apps should be called as the person instead, with their own GitHub or Jira account. `ibs-key` does that. The person logs in through IBS (`agentdna.login(auth_server_url=...)`), IBS keeps their app keys, and Kong gets a key only for a call in that person's live run, signed by them. The agent never holds it.

For each call the ADNA gateway allowed, `ibs-key`:

1. Sends `run_id` and `signer_did` to IBS `/user-auth/v1/token`. IBS checks the signer is that run's person.
2. Gets the key back sealed to Kong's public key (a JWE, good for 60 seconds, for this run and app only), and opens it with Kong's private key.
3. Puts it on the call as `Authorization: Bearer ...`.

If IBS says no, its answer goes back to the agent unchanged. For an app the person hasn't approved yet, that's `403 consent_required` with `Retry-After`: their SDK shows them the approval link, and the agent waits and tries again. A call without a run gets `403 no_run`. If IBS doesn't answer, the call is refused (`503 ibs_unavailable`). The ADNA gateway records every refusal.

`ibs-key` is plain Lua, like the other plugins, and runs on the official Kong image. It opens the sealed key with the OpenSSL that ships with Kong (`kong/agentdna/jwe.lua`, shared with `sealed-key`), and checks it is for this run and app (`kong/ibs-key/sealed_token.lua`).

To use it:

1. Make Kong's key pair. The private half goes in this `.env` as `RESOURCE_GATEWAY_PRIVATE_KEY`, the public half in IBS's `.env` as `GATEWAY_ENCRYPTION_KEY` (this needs `pip install joserfc`):

```sh
python -c "from joserfc.jwk import ECKey; import json; k = ECKey.generate_key('P-256', parameters={'kid': 'kong-1'}); print('RESOURCE_GATEWAY_PRIVATE_KEY=' + json.dumps(k.as_dict(private=True))); print('GATEWAY_ENCRYPTION_KEY=' + json.dumps(k.as_dict(private=False)))"
```

2. Put IBS's `GATEWAY_API_KEY` in this `.env` too.
3. Use `ibs-key` instead of `env-key` on the app's route in `kong/kong.yml`. `app` is the app's name in IBS:

```yaml
    plugins:
      - name: ibs-key
        config:
          ibs_url: https://user-auth-dev.agentdna.io
          app: github
          adna_gateway_url: http://host.docker.internal:8810
          gateway_api_key: "{vault://env/gateway-api-key}"          # GATEWAY_API_KEY in .env
          resource_gateway_private_key: "{vault://env/resource-gateway-private-key}"  # RESOURCE_GATEWAY_PRIVATE_KEY in .env
```
