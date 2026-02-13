-- Suspicious/Missing Security Headers - Monitoring for misconfigurations
-- Usage: lotus scan monitoring/suspicious_headers.lua -o out.json

SCAN_TYPE = 2

local SECURITY_HEADERS = {
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Strict-Transport-Security",
}

local LEAKY_HEADERS = {
    "X-Powered-By",
    "Server",
    "X-Aspnet-Version",
    "X-Runtime",
    "X-Version",
}

function main()
    local status, resp = pcall(function()
        return http:send { url = HttpMessage:url() }
    end)

    if status ~= true then
        return
    end

    local headers = resp["headers"] or {}
    local missing = {}
    local leaked = {}

    for _, h in ipairs(SECURITY_HEADERS) do
        if not headers[h] then
            table.insert(missing, h)
        end
    end

    for _, h in ipairs(LEAKY_HEADERS) do
        if headers[h] then
            table.insert(leaked, h .. ": " .. tostring(headers[h]))
        end
    end

    if #missing > 0 or #leaked > 0 then
        Reports:add {
            name = "[Monitoring] Security Header Findings",
            url = HttpMessage:url(),
            risk = "low",
            description = "Missing security headers or version-disclosure headers present",
            missing_security_headers = missing,
            version_headers = leaked,
        }
    end
end
