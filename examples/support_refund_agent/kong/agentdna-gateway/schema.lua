local typedefs = require "kong.db.schema.typedefs"

return {
  name = "agentdna-gateway",
  fields = {
    { protocols = typedefs.protocols_http },
    { config = {
        type = "record",
        fields = {
          { gateway_url = { type = "string", required = true } },   -- the ADNA gateway, e.g. http://host:8810
          { timeout = { type = "number", default = 10000 } },    -- ms; no answer in time = refused
        },
    } },
  },
}
