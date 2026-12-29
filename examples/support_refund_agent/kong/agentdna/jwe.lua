-- Opens a compact JWE sealed to Kong's public key: ECDH-ES+A256KW with A256GCM,
-- the only kind IBS and the AgentDNA SDK make. Uses only the OpenSSL that ships
-- with Kong. Shared by ibs-key (a key IBS sealed) and sealed-key (a credential
-- the person's agent sealed). A mistake in steps 3-6 makes AES-GCM fail (it
-- checks every byte), so a bad JWE is refused, never let through.
--
--   1. Split the JWE into its five parts
--   2. Check the header: only ECDH-ES+A256KW with A256GCM, and a one-time P-256 public key
--   3. ECDH: Kong's private key + the sealer's one-time public key -> a shared secret
--   4. Concat KDF (RFC 7518 4.6.2): the shared secret -> the key-wrapping key
--   5. AES key unwrap (RFC 3394): the wrapping key opens the content key
--   6. AES-256-GCM: the content key opens the plaintext, and checks nothing was changed,
--      the header included (it is the AES-GCM extra data)
--
-- What's inside, and whether it is still good, is the caller's to check.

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

-- Returns the plaintext and the protected header (a table), or nil and why it was refused.
function _M.open(compact_jwe, private_jwk)
  -- 1. Five parts: header, wrapped key, IV, ciphertext, tag
  if type(compact_jwe) ~= "string" then
    return nil, "no sealed token"
  end
  local protected, wrapped_key, iv, ciphertext, tag =
    compact_jwe:match("^([^.]+)%.([^.]+)%.([^.]+)%.([^.]+)%.([^.]+)$")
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

  -- 2. Only ECDH-ES+A256KW with A256GCM. The one-time key must be a P-256 public key.
  local one_time = header.epk
  if header.alg ~= ALG or header.enc ~= ENC or type(one_time) ~= "table"
     or one_time.kty ~= "EC" or one_time.crv ~= "P-256" or one_time.d ~= nil then
    return nil, "not sealed with " .. ALG .. " and " .. ENC
  end

  -- 3. ECDH. OpenSSL refuses a point that isn't on the curve.
  local kong_key = pkey.new(private_jwk or "", { format = "JWK" })
  if not kong_key or not kong_key:is_private() then
    return nil, "Kong's private key is missing or not a private key"
  end
  local one_time_key = pkey.new(cjson.encode(one_time), { format = "JWK" })
  if not one_time_key then
    return nil, "the one-time key is not a valid P-256 key"
  end
  local shared_secret = kong_key:derive(one_time_key)
  if not shared_secret then
    return nil, "could not agree a key"
  end

  -- 4. One round of SHA-256 gives the 256-bit wrapping key. apu and apv are
  --    optional names for the two sides; IBS and the SDK leave them empty.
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

  -- 6. The plaintext. The header is checked too (it is the AES-GCM extra data), so it can't be swapped.
  local plaintext = cipher.new("aes-256-gcm"):decrypt(content_key, iv, ciphertext, false, protected, tag)
  if not plaintext then
    return nil, "could not open"
  end
  return plaintext, header
end

return _M
