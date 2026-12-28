-- sealed-key: puts the person's own credential on the call, from the sealed
-- credential their agent carried (x-agentdna-sealed), when the AgentDNA
-- validation service said to. Runs after agentdna-validation (900), before the
-- route's own key plugin (env-key, ibs-key: 850).
--
--   1. The validation service said yes, and "use_sealed_credential": true
--   2. Open the sealed credential with Kong's private key (sealed_credential.lua).
--      agentdna-validation hands it over: it has already taken the header off the call
--   3. Put it on the call, on Authorization, and tell the key plugins after it
--      that the call has its key
--
-- "use_sealed_credential": false (the sealed credential is for another app, say):
-- nothing here. The route's own key plugin puts its key on, as without AgentDNA.
-- agentdna-validation never forwards x-agentdna-sealed to the app either way.
--
-- It can't be opened, though the service said to: someone changed its sealed
-- part. The call is refused (code 2201), and the refusal recorded.

local http = require "resty.http"
local cjson = require "cjson.safe"
local sealed_credential = require "kong.plugins.sealed-key.sealed_credential"

local SealedKey = { PRIORITY = 860, VERSION = "0.1.0" }  -- after agentdna-validation, before the key plugins

local SEALED_CREDENTIAL_REFUSED = 2201

-- Record the refusal with the validation service, then answer the caller
local function refuse(conf, allowed, reason)
  local client = http.new()
  client:set_timeout(conf.timeout)
  local recorded = client:request_uri(conf.validation_url .. "/validation/v1/answered", {
    method = "POST",
    body = cjson.encode({ workflow = allowed.workflow, status = 403, reason = reason }),
    headers = { ["Content-Type"] = "application/json" },
  })
  if not recorded or recorded.status ~= 200 then
    kong.log.err("sealed-key: could not record the refusal: ", reason)
  end
  return kong.response.exit(403, { error = reason, code = SEALED_CREDENTIAL_REFUSED })
end

function SealedKey:access(conf)
  -- 1. Only when the validation service said yes, and to use the sealed credential
  local allowed = kong.ctx.shared.agentdna
  if not allowed or allowed.use_sealed_credential ~= true then
    return
  end

  -- 2. Open it: the caller's, as agentdna-validation read it
  local header_value, why = sealed_credential.open(allowed.sealed_credential, conf.gateway_private_key)
  if not header_value then
    kong.log.err("sealed-key: could not open the sealed credential: ", why)
    return refuse(conf, allowed, "sealed credential: " .. why)
  end

  -- 3. On the call. Only Kong and the app ever see it.
  kong.service.request.set_header("Authorization", header_value)
  allowed.has_key = true  -- the key plugins after this one leave it alone
end

return SealedKey
