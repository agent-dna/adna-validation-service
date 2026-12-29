-- TEST HELPER, run by tests/test_sealed_key.py inside the Kong image: opens each
-- sealed credential in /cases/cases.json with the sealed-key plugin's
-- sealed_credential.lua, and prints what happened as one JSON line.
package.path = "/kong/?.lua;" .. package.path

local cjson = require "cjson.safe"
local sealed_credential = require "kong.plugins.sealed-key.sealed_credential"

local file = assert(io.open("/cases/cases.json"))
local cases = cjson.decode(file:read("*a"))
file:close()

local results = {}
for name, case in pairs(cases) do
  local header_value, why = sealed_credential.open(case.sealed_credential, case.private_jwk)
  results[name] = { header_value = header_value or cjson.null, why = why or cjson.null }
end
print("RESULTS " .. cjson.encode(results))
