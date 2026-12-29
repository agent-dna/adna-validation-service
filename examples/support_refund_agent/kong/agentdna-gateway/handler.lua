-- agentdna-gateway: Kong asks the ADNA Gateway about every
-- call that carries a workflow, then does what it says. All AgentDNA work happens
-- in the ADNA Gateway; this only carries the answers in and out. A call
-- with no workflow isn't AgentDNA's: it goes on as it would without this plugin.
-- A body too big to read is refused (413).
--
-- Every call to the ADNA Gateway carries Kong's registered key (X-ADNA-Gateway-Key).
--
-- Before forwarding (/check, with the app the call goes to: upstream):
--   yes -> forward the signed method, content type and body (never the request's own).
--          "use_sealed_credential" goes to the plugins after this one: true, and
--          sealed-key puts the person's sealed credential on the call; false, and
--          the route's own key plugin (env-key, ibs-key) does, as without AgentDNA
--   no  -> answer the caller with the ADNA Gateway's status (the ADNA Gateway already recorded it)
--   service unreachable or broken -> refuse (fail closed)
--
-- A sealed credential (x-agentdna-sealed) is never forwarded to the app, whatever
-- the answer: only the ADNA Gateway reads it, and only sealed-key opens it.
--
-- After the app answers (/answered), whatever the answer:
--   success -> send the caller exactly the body the ADNA Gateway returns: the workflow, with the
--              app's answer signed inside
--   error   -> the ADNA Gateway records it; the app's answer passes through
--   service unreachable -> the app has already done the work, so its answer passes
--              through unsigned. The caller's client refuses it as unsigned, but
--              keeps it on the refusal, so the caller can look before retrying.

local http = require "resty.http"
local cjson = require "cjson.safe"

local AgentDNAGateway = { PRIORITY = 900, VERSION = "0.4.0" }

local SEALED_CREDENTIAL_HEADER = "x-agentdna-sealed"
local ADNA_GATEWAY_KEY_HEADER = "X-ADNA-Gateway-Key"

local function post(conf, path, data)
  local client = http.new()
  client:set_timeout(conf.timeout)
  local reply, err = client:request_uri(conf.adna_gateway_url .. path, {
    method = "POST",
    body = cjson.encode(data),
    headers = { ["Content-Type"] = "application/json", [ADNA_GATEWAY_KEY_HEADER] = conf.adna_gateway_key },
  })
  if not reply or reply.status ~= 200 then
    return nil, err or ("status " .. reply.status)
  end
  return cjson.decode(reply.body)
end

-- The app this route forwards to, as the ADNA Gateway compares it: scheme, host and port
local function upstream_of_route()
  local service = kong.router.get_service()
  if not service or not service.host then
    return nil
  end
  return (service.protocol or "http") .. "://" .. service.host .. ":" .. (service.port or "")
end

function AgentDNAGateway:access(conf)
  -- What the caller sent, read before the sealed credential is taken off: in Kong,
  -- taking a header off the call to the app takes it off the caller's request too
  local caller_headers = kong.request.get_headers()
  local sealed_credential = kong.request.get_header(SEALED_CREDENTIAL_HEADER)

  -- Never to the app: whatever the answer, and on calls that aren't AgentDNA's too
  kong.service.request.clear_header(SEALED_CREDENTIAL_HEADER)

  -- The path exactly as the agent sent (and signed) it, with the query string
  local path = kong.request.get_raw_path()
  local query = kong.request.get_raw_query()
  if query ~= "" then
    path = path .. "?" .. query
  end

  local body, err = kong.request.get_raw_body()
  if not body then  -- bigger than nginx_http_client_body_buffer_size
    return kong.response.exit(413, { error = "the call is too big for the Service: " .. (err or "") })
  end

  local data = cjson.decode(body)
  if type(data) ~= "table" or type(data.agentdna) ~= "table" then
    return  -- no workflow: not an AgentDNA call, so the route's own settings decide
  end

  local verdict = post(conf, "/adna-gateway/v1/check", {
    path = path,
    body = body,
    headers = caller_headers,              -- what the caller sent: for the credential row, and its sealed credential
    upstream = upstream_of_route(),        -- the app the call goes to, for a sealed credential
  })
  if not verdict then
    return kong.response.exit(503, { error = "the ADNA Gateway did not answer" })
  end
  if verdict.allowed ~= true then
    return kong.response.exit(verdict.status, { error = verdict.reason, code = verdict.code })
  end

  kong.ctx.plugin.workflow = verdict.workflow
  -- For plugins after this one. run_id and signer_did go to IBS together, so it can
  -- check the signer is that run's person. use_sealed_credential: sealed-key opens
  -- the person's sealed credential (handed over here: the header is already off);
  -- otherwise the route's own key plugin runs.
  kong.ctx.shared.agentdna = {
    workflow = verdict.workflow,
    run_id = verdict.run_id,
    signer_did = verdict.signer_did,
    use_sealed_credential = verdict.use_sealed_credential == true,
    sealed_credential = sealed_credential,
  }
  kong.service.request.enable_buffering()  -- hold the app's answer, to hand it to the ADNA Gateway
  kong.service.request.clear_header("Accept-Encoding")  -- the ADNA Gateway signs the answer as text: no compression
  kong.service.request.set_method(verdict.method)
  if verdict.encoding == "base64" then  -- a binary body (a PDF): forward the bytes
    kong.service.request.set_raw_body(ngx.decode_base64(verdict.body))
  else
    kong.service.request.set_raw_body(verdict.body)
  end
  if verdict.content_type ~= "" then
    kong.service.request.set_header("Content-Type", verdict.content_type)
  else
    kong.service.request.clear_header("Content-Type")
  end
end

function AgentDNAGateway:response(conf)
  if not kong.ctx.plugin.workflow then
    return
  end

  local result, err = post(conf, "/adna-gateway/v1/answered", {
    workflow = kong.ctx.plugin.workflow,
    status = kong.service.response.get_status(),
    content_type = kong.service.response.get_header("Content-Type") or "",
    body = ngx.encode_base64(kong.service.response.get_raw_body() or ""),  -- base64: binary answers too
    encoding = "base64",
    -- what Kong sent the app, and where: for the credential row (server_out)
    headers = ngx.req.get_headers(),
    destination = ngx.var.upstream_scheme .. "://" .. ngx.var.upstream_host .. ngx.var.upstream_uri,
  })

  if result and result.body then
    return kong.response.exit(kong.service.response.get_status(), cjson.encode(result.body),
                              { ["Content-Type"] = "application/json" })
  elseif not result then
    kong.log.err("agentdna-gateway: /answered failed, the app's answer passes through unsigned: ", err)
  end
end

return AgentDNAGateway
