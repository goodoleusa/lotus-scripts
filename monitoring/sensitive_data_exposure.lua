-- Sensitive Data Exposure - Detect leaked credentials, keys, tokens in HTTP responses
-- Usage: lotus scan monitoring/sensitive_data_exposure.lua -o out.json

SCAN_TYPE = 2

local PATTERNS = {
    -- API keys, tokens
    { regex = 'AKIA[0-9A-Z]{16}', name = "AWS Access Key ID" },
    { regex = 'api[_-]?key["\']?\\s*[:=]\\s*["\']?[a-zA-Z0-9_\\-]{20,}', name = "API Key" },
    { regex = 'ghp_[a-zA-Z0-9]{36}', name = "GitHub Personal Access Token" },
    { regex = 'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*', name = "Slack Token" },
    { regex = 'sk_live_[0-9a-zA-Z]{24,}', name = "Stripe Secret Key" },
    -- JWT (structure only; full validation requires crypto)
    { regex = 'eyJ[a-zA-Z0-9_-]*\\.eyJ[a-zA-Z0-9_-]*\\.[a-zA-Z0-9_-]*', name = "JWT Token" },
    -- Private key indicators
    { regex = '-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----', name = "Private Key" },
    { regex = '-----BEGIN PGP PRIVATE KEY BLOCK-----', name = "PGP Private Key" },
    -- Generic secrets
    { regex = 'password["\']?\\s*[:=]\\s*["\']?[^"\'\\s]{8,}', name = "Password in plaintext" },
    { regex = 'secret["\']?\\s*[:=]\\s*["\']?[a-zA-Z0-9_\\-]{16,}', name = "Secret/credential" },
}

function main()
    local status, resp = pcall(function()
        return http:send { url = HttpMessage:url() }
    end)

    if status ~= true then
        return
    end

    local body = resp["body"] or ""
    local found = {}

    for _, p in ipairs(PATTERNS) do
        local ok, match = pcall(function()
            return Matcher:is_match(p.regex, body)
        end)
        if ok and match then
            table.insert(found, p.name)
        end
    end

    if #found > 0 then
        Reports:add {
            name = "[Monitoring] Sensitive Data Exposure",
            url = HttpMessage:url(),
            risk = "critical",
            description = "Response may contain leaked credentials, keys, or tokens",
            matches = found,
        }
    end
end
