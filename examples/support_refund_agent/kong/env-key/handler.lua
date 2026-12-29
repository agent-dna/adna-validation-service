-- env-key: after the ADNA Gateway said yes, put the app's key on the call.
--
-- The key is in an environment variable (kong.yml: key = "{vault://env/...}"),
-- so it never sits in a file, and agents never hold it. A call the ADNA Gateway did
-- not check and allow gets no key, so the app refuses it.

local EnvKey = { PRIORITY = 850, VERSION = "0.1.0" }  -- right after agentdna-gateway (900)

function EnvKey:access(conf)
  local allowed = kong.ctx.shared.agentdna
  if not allowed then
    return  -- the ADNA Gateway did not say yes: no key
  end
  if allowed.has_key then
    return  -- sealed-key already put the person's own key on
  end
  kong.service.request.set_header(conf.header, conf.key)
end

return EnvKey
