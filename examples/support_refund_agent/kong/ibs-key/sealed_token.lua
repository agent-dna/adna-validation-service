-- Opens the access token IBS sealed to Kong's public key, and checks it is for
-- this run and app. The opening itself is shared with sealed-key (agentdna/jwe.lua):
-- ECDH-ES+A256KW with A256GCM, the only kind IBS makes.
--
--   1. Open the JWE with Kong's private key (agentdna/jwe.lua)
--   2. The claims: an access token
--   3. Not expired, and for this run and this app

local cjson = require "cjson.safe"
local jwe = require "agentdna.jwe"

local _M = {}

-- Returns the access token, or nil and why it was refused.
-- now: for tests only; the current time otherwise.
function _M.open(sealed_access_token, private_jwk, run_id, app, now)
  -- 1. Open it: only Kong can
  local plaintext, why = jwe.open(sealed_access_token, private_jwk)
  if not plaintext then
    return nil, why
  end

  -- 2. The claims
  local claims = cjson.decode(plaintext)
  if type(claims) ~= "table" or type(claims.access_token) ~= "string" then
    return nil, "could not open"
  end

  -- 3. Fresh, and for this run and this app, so it can't be replayed elsewhere
  if type(claims.exp) ~= "number" or claims.exp < (now or ngx.time()) then
    return nil, "expired"
  end
  if claims.run_id ~= run_id or claims.app ~= app then
    return nil, "for another run or app"
  end
  return claims.access_token
end

return _M
