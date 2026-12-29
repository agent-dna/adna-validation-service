-- Opens a credential the person's agent sealed to Kong's public key (the
-- x-agentdna-sealed header): the credential's header value exactly as hop 1
-- sent it, e.g. "Bearer eyJ...". The opening is shared with ibs-key (agentdna/jwe.lua).
--
--   1. Open the JWE with Kong's private key (agentdna/jwe.lua)
--   2. Not expired (the validation service checked too: this is the last moment before use)
--   3. One header value: not empty, no line breaks, so it can't add headers of its own
--
-- The validation service already checked the rest before saying "use it": sealed
-- to this gateway, for this intent, signed by its person, for this app.

local jwe = require "agentdna.jwe"

local _M = {}

-- Returns the credential's header value, or nil and why it was refused.
-- now: for tests only; the current time otherwise.
function _M.open(sealed_credential, private_jwk, now)
  -- 1. Open it: only Kong can
  local header_value, protected_header_or_why = jwe.open(sealed_credential, private_jwk)
  if not header_value then
    return nil, protected_header_or_why
  end
  local protected_header = protected_header_or_why

  -- 2. Still good
  if type(protected_header.exp) ~= "number" or protected_header.exp <= (now or ngx.time()) then
    return nil, "expired"
  end

  -- 3. A single header value
  if header_value == "" or header_value:find("[\r\n]") then
    return nil, "not a header value"
  end
  return header_value
end

return _M
