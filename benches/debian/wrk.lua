-- Validate every response, including responses to connections reopened by wrk.
local workers = {}
local expected = string.rep("x", 1024)
invalid = 0
seen = 0

function setup(thread)
    table.insert(workers, thread)
end

function response(status, headers, body)
    seen = seen + 1
    if status ~= 200 or body ~= expected then
        invalid = invalid + 1
    end
end

function done(summary, latency, requests)
    local bad, checked = 0, 0
    for _, thread in ipairs(workers) do
        bad = bad + thread:get("invalid")
        checked = checked + thread:get("seen")
    end
    local e = summary.errors
    print(string.format("RESULT %d %d %d %d %d %d %d %d %d %d %d", summary.requests,
        summary.duration, latency:percentile(95), latency:percentile(99), checked, bad, e.connect, e.read,
        e.write, e.status, e.timeout))
end
