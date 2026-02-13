-- Error Disclosure / Stack Trace Detection - Monitoring for info leak in responses
-- Usage: lotus scan monitoring/error_disclosure.lua -o out.json

SCAN_TYPE = 2

local ERROR_PATTERNS = {
    "at\\s+[%w%.]+%([%w%-]+%.java:%d+%)",
    "in\\s+[/%w%.%-]+\\s+on\\s+line\\s+%d+",
    "Traceback\\s+%(%most recent call last%):",
    "File \"[^\"]+\", line %d+",
    "PHP Fatal error",
    "PHP Parse error",
    "Fatal error:",
    "Uncaught Exception",
    "System\\.IO\\.DirectoryNotFoundException",
    "java\\.lang\\.NullPointerException",
    "Microsoft\\.OData\\.ODataException",
    "org\\.springframework",
    "ruby/\\d+\\.\\d+\\.\\d+",
    "ActiveRecord::RecordNotFound",
    "at Object\\.<anonymous>",
    "Error: ENOENT",
    "\\/var\\/www\\/",
    "C:\\\\Users\\\\",
    "\\/home\\/[a-z]+\\/",
    "Internal Server Error",
    "Stack trace:",
    "Exception in thread",
}

function main()
    local status, resp = pcall(function()
        return http:send { url = HttpMessage:url() }
    end)

    if status ~= true then
        return
    end

    local body = resp["body"] or ""
    local matches = {}

    for _, pattern in ipairs(ERROR_PATTERNS) do
        local ok, found = pcall(function()
            return Matcher:is_match(pattern, body)
        end)
        if ok and found then
            table.insert(matches, pattern)
        end
    end

    if #matches > 0 then
        Reports:add {
            name = "[Monitoring] Error/Stack Trace Disclosure",
            url = HttpMessage:url(),
            risk = "medium",
            description = "Response may expose stack traces, paths, or internal errors",
            matches = matches,
        }
    end
end
