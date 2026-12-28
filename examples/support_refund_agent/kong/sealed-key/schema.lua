local typedefs = require "kong.db.schema.typedefs"

return {
  name = "sealed-key",
  fields = {
    { protocols = typedefs.protocols_http },
    { config = {
        type = "record",
        fields = {
          -- Kong's private key (EC P-256 JWK), as "{vault://env/...}" so it never sits in kong.yml.
          -- The same key pair ibs-key uses; its public half is registered with the
          -- validation service (scripts/register_service.py).
          { gateway_private_key = { type = "string", required = true, referenceable = true } },
          { validation_url = { type = "string", required = true } },  -- the validation service, to record a refusal
          { timeout = { type = "number", default = 10000 } },         -- ms, to record a refusal
        },
    } },
  },
}
