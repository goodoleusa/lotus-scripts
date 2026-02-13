-- IoC Detection - Scan HTTP responses for threat intelligence indicators
-- Usage: lotus scan cti/ioc_detection.lua -o out.json
-- Extend iocs.txt with your own feeds (AlienVault OTX, URLhaus, MISP, etc.)

SCAN_TYPE = 2

local IOC_FILE = "txt/iocs.txt"

local function load_iocs()
    local ok, content = pcall(function()
        return readfile(join_script_dir(IOC_FILE))
    end)
    if ok and content then
        local iocs = {}
        for line in content:gmatch("[^\r\n]+") do
            local trimmed = line:match("^%s*(.-)%s*$")
            if trimmed and #trimmed > 0 and not trimmed:match("^#") then
                table.insert(iocs, trimmed)
            end
        end
        return iocs
    end
    -- Fallback built-in patterns (C2/beacon, suspicious domains, malware signatures)
    return {
        "cmd\.exe",
        "powershell.*-enc",
        "eval\\(base64",
        "\.onion",
        "pastebin\.com/api",
        "discord\.com/api/webhooks",
        "telegram\.org/bot",
        "xsser\.me",
        "c99shell",
        "r57shell",
        "WSO\s*%d",
        "b374k",
    }
end

local IOC_PATTERNS = load_iocs()

function main()
    local status, resp = pcall(function()
        return http:send { url = HttpMessage:url() }
    end)

    if status ~= true then
        return
    end

    local body = resp["body"] or ""
    local matches = {}

    for _, pattern in ipairs(IOC_PATTERNS) do
        local match_ok, found = pcall(function()
            return Matcher:is_match(pattern, body)
        end)
        if match_ok and found then
            table.insert(matches, pattern)
        end
    end

    if #matches > 0 then
        Reports:add {
            name = "[CTI] IoC/Threat Indicator Detected",
            url = resp.url or HttpMessage:url(),
            risk = "medium",
            description = "Response body matches known threat intelligence patterns",
            matches = matches,
        }
    end
end
