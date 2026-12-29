-- TEST HELPER, run by tests/test_ibs_key.py inside the Kong image: opens each
-- sealed token in /cases/cases.json with the plugin's sealed_token.lua, and
-- prints what happened as one JSON line.
package.path = "/kong/?.lua;" .. package.path

local cjson = require "cjson.safe"
local sealed_token = require "kong.plugins.ibs-key.sealed_token"

local file = assert(io.open("/cases/cases.json"))
local cases = cjson.decode(file:read("*a"))
file:close()

local results = {}
for name, case in pairs(cases) do
  local access_token, why = sealed_token.open(case.token, case.private_jwk, case.run_id, case.app)
  results[name] = { access_token = access_token or cjson.null, why = why or cjson.null }
end
print("RESULTS " .. cjson.encode(results))
