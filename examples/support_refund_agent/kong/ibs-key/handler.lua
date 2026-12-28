-- ibs-key: puts the person's own key for an app on the call, after the AgentDNA
-- validation service said yes. Runs right after agentdna-validation (900).
--
--   1. The validation service said yes, for a run (run_id), signed by someone (signer_did)
--   2. IBS /token: is the signer this run's person? Then the person's key, sealed to Kong
--   3. Open the sealed key with Kong's private key (sealed_token.lua): this run and app only
--   4. Put the key on the call to the app
--
-- IBS says no: its answer goes back to the caller unchanged (status, body and
-- Retry-After), so an agent waiting for the person to approve the app
-- (consent_required) knows to wait and try again. The validation service records
-- every refusal. IBS doesn't answer: the call is refused (fail closed).

local http = require "resty.http"
local cjson = require "cjson.safe"
local sealed_token = require "kong.plugins.ibs-key.sealed_token"

local IbsKey = { PRIORITY = 850, VERSION = "0.2.0" }  -- right after agentdna-validation (900)

local function post(url, timeout, data, headers)
  headers = headers or {}
  headers["Content-Type"] = "application/json"
  local client = http.new()
  client:set_timeout(timeout)
  return client:request_uri(url, { method = "POST", body = cjson.encode(data), headers = headers })
end

-- A refusal in IBS's own shape, so a caller reads every refusal the same way
local function deny_body(reason)
  return cjson.encode({ status = false, data = { decision = "deny", reason = reason } })
end

-- Record the refusal with the validation service, then answer the caller
local function refuse(conf, allowed, status, body, reason, retry_after)
  local recorded = post(conf.validation_url .. "/validation/v1/answered", conf.timeout,
                        { workflow = allowed.workflow, status = status, reason = "IBS: " .. reason })
  if not recorded or recorded.status ~= 200 then
    kong.log.err("ibs-key: could not record the refusal: ", reason)
  end
  return kong.response.exit(status, body,
                            { ["Content-Type"] = "application/json", ["Retry-After"] = retry_after })
end

local function text(value)
  return type(value) == "string" and value or ""  -- missing or JSON null: ""
end

function IbsKey:access(conf)
  -- 1. Only calls the validation service said yes to. Others get no key, so the app refuses them.
  local allowed = kong.ctx.shared.agentdna
  if not allowed then
    return
  end
  if allowed.has_key then
    return  -- sealed-key already put the person's own key on, from their sealed credential
  end
  local run_id = text(allowed.run_id)
  local signer_did = text(allowed.signer_did)
  if run_id == "" then
    -- No person logged in for this call, so there is no one's key to use
    return refuse(conf, allowed, 403, deny_body("no_run"), "no_run")
  end

  -- 2. The person's key, from IBS. IBS checks the signer is this run's person.
  local reply = post(conf.ibs_url .. "/user-auth/v1/token", conf.timeout,
                     { run_id = run_id, signer_did = signer_did, app = conf.app },
                     { ["X-API-Key"] = conf.gateway_api_key })
  if reply and reply.status == 403 then
    -- IBS said no: pass its answer on unchanged, Retry-After too
    local answer = cjson.decode(reply.body)
    local reason = "refused"
    if type(answer) == "table" and type(answer.data) == "table" and text(answer.data.reason) ~= "" then
      reason = answer.data.reason
    end
    return refuse(conf, allowed, 403, reply.body, reason, reply.headers["Retry-After"])
  end
  if not reply or reply.status ~= 200 then
    -- IBS is down, or doesn't accept Kong (wrong password, no gateway key): fail closed
    kong.log.err("ibs-key: IBS /token answered ", reply and reply.status or "nothing")
    return refuse(conf, allowed, 503, deny_body("ibs_unavailable"), "ibs_unavailable")
  end

  -- 3. Open the sealed key: only Kong can, and it must be for this run and app
  local answer = cjson.decode(reply.body)
  local sealed = type(answer) == "table" and type(answer.data) == "table" and answer.data.sealed_access_token
  local access_token, why = sealed_token.open(sealed, conf.gateway_private_key, run_id, conf.app)
  if not access_token then
    kong.log.err("ibs-key: could not use IBS's sealed key: ", why)
    return refuse(conf, allowed, 503, deny_body("sealed_key_refused"), "sealed_key_refused")
  end

  -- 4. Put it on the call. Only Kong and the app ever see it.
  kong.service.request.set_header("Authorization", "Bearer " .. access_token)
end

return IbsKey
