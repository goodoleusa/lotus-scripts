-- Detect potentially malicious User-Agent strings (scanners, bots, known exploits)
-- Usage: lotus scan cti/suspicious_user_agent.lua -o out.json
-- Use with URL input; script checks response for UA reflection or can be extended for outbound checks

SCAN_TYPE = 2

-- Known scanner/exploit framework User-Agent substrings
local SUSPICIOUS_UA = {
    "sqlmap",
    "nikto",
    "nuclei",
    "masscan",
    "nmap",
    "zgrab",
    "acunetix",
    "nessus",
    "qualys",
    "metasploit",
    "havij",
    "patator",
    "hydra",
    "dirbuster",
    "gobuster",
    "wfuzz",
    "ffuf",
    "Burp",
    "ZAP",
    "w3af",
    "OpenVAS",
}

function main()
    -- Request with a benign UA; check if target reflects or logs different UAs
    -- Alternative: iterate SUSPICIOUS_UA and detect blocking/rate-limit (requires multiple requests)
    local status, resp = pcall(function()
        return http:send { url = HttpMessage:url() }
    end)

    if status ~= true then
        return
    end

    local body = resp["body"] or ""

    -- Check if response reflects or mentions any suspicious UA (e.g. in logs, errors)
    for _, ua_sub in ipairs(SUSPICIOUS_UA) do
        if str_contains(body, ua_sub) then
            Reports:add {
                name = "[CTI] Suspicious User-Agent Reference in Response",
                url = HttpMessage:url(),
                risk = "low",
                description = "Response may reflect or log scanner/exploit tool User-Agent",
                matches = ua_sub,
            }
            break
        end
    end
end
