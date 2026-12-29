-- Opens the access token IBS sealed to Kong's public key: a compact JWE,
-- ECDH-ES+A256KW with A256GCM, the only kind IBS makes. Uses only the OpenSSL
-- that ships with Kong. A mistake in steps 3-6 makes AES-GCM fail (it checks
-- every byte), so a bad token is refused, never let through.
--
--   1. Split the token into its five parts
--   2. Check the header: only ECDH-ES+A256KW with A256GCM, and IBS's one-time P-256 key
--   3. ECDH: Kong's private key + IBS's one-time public key -> a shared secret
--   4. Concat KDF (RFC 7518 4.6.2): the shared secret -> the key-wrapping key
--   5. AES key unwrap (RFC 3394): the wrapping key opens the content key
--   6. AES-256-GCM: the content key opens the claims, and checks nothing was changed
--   7. The claims: not expired, and for this run and this app

local cjson = require "cjson.safe"
local base64 = require "ngx.base64"
local pkey = require "resty.openssl.pkey"
local digest = require "resty.openssl.digest"
local cipher = require "resty.openssl.cipher"

local ALG = "ECDH-ES+A256KW"
local ENC = "A256GCM"
local KEY_WRAP_IV = string.rep("\166", 8)  -- 0xA6 eight times: RFC 3394's fixed starting value

-- A number as 4 bytes, biggest first, as the KDF needs
local function four_bytes(n)
  return string.char(math.floor(n / 16777216) % 256, math.floor(n / 65536) % 256,
                     math.floor(n / 256) % 256, n % 256)
end

-- The KDF's fields: each one's length, then the field
local function with_length(data)
  return four_bytes(#data) .. data
end

local _M = {}

-- Returns the access token, or nil and why it was refused.
-- now: for tests only; the current time otherwise.
function _M.open(sealed_access_token, private_jwk, run_id, app, now)
  -- 1. Five parts: header, wrapped key, IV, ciphertext, tag
  if type(sealed_access_token) ~= "string" then
    return nil, "no sealed token"
  end
  local protected, wrapped_key, iv, ciphertext, tag =
    sealed_access_token:match("^([^.]+)%.([^.]+)%.([^.]+)%.([^.]+)%.([^.]+)$")
  if not protected then
    return nil, "not a sealed token"
  end
  wrapped_key = base64.decode_base64url(wrapped_key)
  iv = base64.decode_base64url(iv)
  ciphertext = base64.decode_base64url(ciphertext)
  tag = base64.decode_base64url(tag)
  local header = cjson.decode(base64.decode_base64url(protected) or "")
  if not (wrapped_key and iv and ciphertext and tag and type(header) == "table") then
    return nil, "not a sealed token"
  end

  -- 2. Only the way IBS seals. IBS's one-time key must be a P-256 public key.
  local one_time = header.epk
  if header.alg ~= ALG or header.enc ~= ENC or type(one_time) ~= "table"
     or one_time.kty ~= "EC" or one_time.crv ~= "P-256" or one_time.d ~= nil then
    return nil, "not sealed the way IBS seals"
  end

  -- 3. ECDH. OpenSSL refuses a point that isn't on the curve.
  local kong_key = pkey.new(private_jwk or "", { format = "JWK" })
  if not kong_key or not kong_key:is_private() then
    return nil, "Kong's private key is missing or not a private key"
  end
  local ibs_one_time_key = pkey.new(cjson.encode(one_time), { format = "JWK" })
  if not ibs_one_time_key then
    return nil, "IBS's one-time key is not a valid P-256 key"
  end
  local shared_secret = kong_key:derive(ibs_one_time_key)
  if not shared_secret then
    return nil, "could not agree a key"
  end

  -- 4. One round of SHA-256 gives the 256-bit wrapping key. apu and apv are
  --    optional names for the two sides; IBS leaves them empty.
  local apu = base64.decode_base64url(header.apu or "")
  local apv = base64.decode_base64url(header.apv or "")
  if not apu or not apv then
    return nil, "not a sealed token"
  end
  local wrapping_key = digest.new("sha256"):final(
    four_bytes(1) .. shared_secret .. with_length(ALG) .. with_length(apu)
    .. with_length(apv) .. four_bytes(256))

  -- 5. The content key
  local content_key = cipher.new("id-aes256-wrap"):decrypt(wrapping_key, KEY_WRAP_IV, wrapped_key, true)
  if not content_key then
    return nil, "could not open"
  end

  -- 6. The claims. The header is checked too (it is the AES-GCM extra data), so it can't be swapped.
  local claims = cjson.decode(
    cipher.new("aes-256-gcm"):decrypt(content_key, iv, ciphertext, false, protected, tag) or "")
  if type(claims) ~= "table" or type(claims.access_token) ~= "string" then
    return nil, "could not open"
  end

  -- 7. Fresh, and for this run and this app, so it can't be replayed elsewhere
  if type(claims.exp) ~= "number" or claims.exp < (now or ngx.time()) then
    return nil, "expired"
  end
  if claims.run_id ~= run_id or claims.app ~= app then
    return nil, "for another run or app"
  end
  return claims.access_token
end

return _M
