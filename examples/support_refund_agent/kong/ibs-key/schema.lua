local typedefs = require "kong.db.schema.typedefs"

return {
  name = "ibs-key",
  fields = {
    { protocols = typedefs.protocols_http },
    { config = {
        type = "record",
        fields = {
          { ibs_url = { type = "string", required = true } },         -- IBS, e.g. https://user-auth-dev.agentdna.io
          { app = { type = "string", required = true } },             -- the app's name in IBS, e.g. "github"
          { adna_gateway_url = { type = "string", required = true } },  -- the ADNA gateway, to record a refusal
          -- The secrets, as "{vault://env/...}" so they never sit in kong.yml:
          -- Kong's password for IBS, and Kong's private key (EC P-256 JWK)
          { gateway_api_key = { type = "string", required = true, referenceable = true } },
          { resource_gateway_private_key = { type = "string", required = true, referenceable = true } },
          { timeout = { type = "number", default = 10000 } },         -- ms, for each call to IBS
        },
    } },
  },
}
