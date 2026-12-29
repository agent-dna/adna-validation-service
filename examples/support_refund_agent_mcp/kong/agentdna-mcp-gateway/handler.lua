-- agentdna-mcp-gateway: Kong asks the ADNA Gateway about every
-- MCP tools/call that carries a workflow, then does what it says. All AgentDNA work
-- happens in the ADNA Gateway; this only carries the answers in and out.
-- Any other MCP message (initialize, tools/list, ...) and a tools/call with no
-- workflow aren't AgentDNA's: they go on as they would without this plugin.
-- A body too big to read is refused (413).
--
-- For plugins after it, it marks the MCP session's own messages, the ones that
-- run no tool (kong.ctx.shared.mcp_session_message): a GET or DELETE, or one
-- JSON-RPC message that isn't a tools/call. A tools/call never is, signed or not.
--
-- Tool descriptions, for CBAC: it learns them from the MCP server's answers to
-- tools/list as they pass through, per Kong service, in the shared dict
-- agentdna_mcp_tools (nginx_http_lua_shared_dict). They come from the MCP server,
-- never from the caller. A tool not listed yet through Kong goes without one.
--
-- Every call to the ADNA Gateway carries Kong's registered key (X-ADNA-Gateway-Key).
--
-- Before forwarding (/mcp/check, with the tool's description if known, and the
-- MCP server the call goes to: upstream):
--   yes -> forward the tools/call the ADNA Gateway returns (the agent's, without its workflow).
--          "use_sealed_credential" goes to the plugins after this one: true, and
--          sealed-key puts the person's sealed credential on the call; false, and
--          the route's own key plugin (env-key) does, as without AgentDNA
--   no  -> answer the caller with the ADNA Gateway's status (the ADNA Gateway already recorded it)
--   service unreachable or broken -> refuse (fail closed)
--
-- A sealed credential (x-agentdna-sealed) is never forwarded to the MCP server,
-- whatever the answer: only the ADNA Gateway reads it, and only sealed-key opens it.
--
-- After the MCP server answers (/mcp/answered), whatever the answer:
--   result -> send the caller exactly the JSON-RPC answer the ADNA Gateway returns: the
--             tool's result, signed onto the agent's call
--   error  -> the ADNA Gateway records it; the MCP server's answer passes through
--   service unreachable -> the MCP server has already done the work, so its answer
--             passes through unsigned, and the agent's relay refuses it as unsigned.

local http = require "resty.http"
local cjson = require "cjson.safe"

local AgentDNAMCPGateway = { PRIORITY = 900, VERSION = "0.2.0" }

local TOOLS = "agentdna_mcp_tools"  -- the shared dict of tool descriptions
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

-- A tools/call with a signed workflow in params._meta.agentdna
local function signed_tools_call(message)
  return type(message) == "table"
    and message.method == "tools/call"
    and type(message.params) == "table"
    and type(message.params._meta) == "table"
    and type(message.params._meta.agentdna) == "table"
end

-- One of the MCP session's own messages, which run no tool: a GET or DELETE (the
-- session's event stream, its end), or one JSON-RPC message that isn't a tools/call.
-- Not a batch: it could hold a tools/call.
local function session_message(message)
  local method = kong.request.get_method()
  if method == "GET" or method == "DELETE" then
    return true
  end
  return type(message) == "table"
    and message.jsonrpc == "2.0"
    and message[1] == nil
    and message.method ~= "tools/call"
end

-- One JSON-RPC message, not a batch, with this method
local function request(message, method)
  return type(message) == "table" and message[1] == nil and message.method == method
end

-- Where this route's tools are kept: per Kong service, so two MCP servers' tools
-- of the same name don't mix
local function tool_key(name)
  local service = kong.router.get_service()
  return (service and service.id or "") .. "\n" .. name
end

-- The JSON messages in an MCP server's answer: the body itself, or each event's
-- data in an event stream (text/event-stream)
local function messages_in(body)
  local message = cjson.decode(body)
  if type(message) == "table" then
    return { message }
  end
  local messages, data = {}, {}
  for line in (body .. "\n\n"):gmatch("([^\n]*)\n") do
    line = line:gsub("\r$", "")
    if line == "" then  -- a blank line ends an event
      if #data > 0 then
        table.insert(messages, cjson.decode(table.concat(data, "\n")))
        data = {}
      end
    elseif line:sub(1, 5) == "data:" then
      table.insert(data, (line:sub(6):gsub("^ ", "")))
    end
  end
  return messages
end

-- Keep the descriptions from a tools/list answer
local function learn_descriptions(body)
  local tools = ngx.shared[TOOLS]
  if not tools then
    kong.log.warn("agentdna-mcp-gateway: no shared dict ", TOOLS, ", so CBAC gets no tool descriptions")
    return
  end
  for _, message in ipairs(messages_in(body)) do
    local result = type(message) == "table" and message.result
    if type(result) == "table" and type(result.tools) == "table" then
      for _, tool in ipairs(result.tools) do
        if type(tool) == "table" and type(tool.name) == "string" and type(tool.description) == "string" then
          tools:set(tool_key(tool.name), tool.description)
        end
      end
    end
  end
end

-- The MCP server this route forwards to, as the ADNA Gateway compares it: scheme, host and port
local function upstream_of_route()
  local service = kong.router.get_service()
  if not service or not service.host then
    return nil
  end
  return (service.protocol or "http") .. "://" .. service.host .. ":" .. (service.port or "")
end

-- The tool's description, if a tools/list answer gave it
local function description_of(name)
  local tools = ngx.shared[TOOLS]
  if tools and type(name) == "string" then
    return tools:get(tool_key(name))
  end
end

function AgentDNAMCPGateway:access(conf)
  -- What the caller sent, read before the sealed credential is taken off: in Kong,
  -- taking a header off the call to the MCP server takes it off the caller's request too
  local caller_headers = kong.request.get_headers()
  local sealed_credential = kong.request.get_header(SEALED_CREDENTIAL_HEADER)

  -- Never to the MCP server: whatever the answer, and on messages that aren't AgentDNA's too
  kong.service.request.clear_header(SEALED_CREDENTIAL_HEADER)

  local body, err = kong.request.get_raw_body()
  if not body then  -- bigger than nginx_http_client_body_buffer_size
    return kong.response.exit(413, { error = "the call is too big for the Service: " .. (err or "") })
  end

  local message = cjson.decode(body)
  if not signed_tools_call(message) then
    kong.ctx.shared.mcp_session_message = session_message(message)
    if request(message, "tools/list") then  -- read the answer for the tools' descriptions
      kong.ctx.plugin.tools_list = true
      kong.service.request.enable_buffering()
      kong.service.request.clear_header("Accept-Encoding")
    end
    return  -- not AgentDNA's: the route's own settings decide
  end

  local verdict = post(conf, "/adna-gateway/v1/mcp/check", {
    body = body,
    headers = caller_headers,  -- what the caller sent: for the credential row, and its sealed credential
    description = description_of(message.params.name),  -- from the MCP server's tools/list, for CBAC
    upstream = upstream_of_route(),  -- the MCP server the call goes to, for a sealed credential
  })
  if not verdict then
    return kong.response.exit(503, { error = "the ADNA Gateway did not answer" })
  end
  if verdict.allowed ~= true then
    return kong.response.exit(verdict.status, { error = verdict.reason, code = verdict.code })
  end

  kong.ctx.plugin.workflow = verdict.workflow
  -- For plugins after this one. use_sealed_credential: sealed-key opens the person's
  -- sealed credential (handed over here: the header is already off); otherwise the
  -- route's own key plugin runs.
  kong.ctx.shared.agentdna = {
    workflow = verdict.workflow,
    run_id = verdict.run_id,
    use_sealed_credential = verdict.use_sealed_credential == true,
    sealed_credential = sealed_credential,
  }
  kong.service.request.enable_buffering()  -- hold the MCP server's answer, to hand it to the ADNA Gateway
  kong.service.request.clear_header("Accept-Encoding")  -- the ADNA Gateway signs the answer as text: no compression
  kong.service.request.set_raw_body(verdict.body)
end

function AgentDNAMCPGateway:response(conf)
  if kong.ctx.plugin.tools_list then  -- passes through as it came
    if kong.service.response.get_status() == 200 then
      learn_descriptions(kong.service.response.get_raw_body() or "")
    end
    return
  end
  if not kong.ctx.plugin.workflow then
    return
  end

  local status = kong.service.response.get_status()
  local result, err = post(conf, "/adna-gateway/v1/mcp/answered", {
    workflow = kong.ctx.plugin.workflow,
    status = status,
    body = kong.service.response.get_raw_body() or "",
    -- what Kong sent the MCP server, and where: for the credential row (server_out)
    headers = ngx.req.get_headers(),
    destination = ngx.var.upstream_scheme .. "://" .. ngx.var.upstream_host .. ngx.var.upstream_uri,
  })

  if result and result.body then
    return kong.response.exit(status, result.body, { ["Content-Type"] = "application/json" })
  elseif not result then
    kong.log.err("agentdna-mcp-gateway: /mcp/answered failed, the answer passes through unsigned: ", err)
  end
end

return AgentDNAMCPGateway
