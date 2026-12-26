-- Deterministic output, including embedded zeroes, through independent Lua runtimes.
local function squares(n)
    for i = 1, n do coroutine.yield(i * i) end
end
local values = {}
for value in coroutine.wrap(function() squares(4096) end) do
    values[#values + 1] = value
end
table.sort(values, function(a, b) return a > b end)
assert(#values == 4096 and values[1] == 16777216 and values[4096] == 1)
local bytecode = string.dump(function(x) return ((x << 7) ~ x) & 0xffffffff end, true)
local mix = assert(load(bytecode, "mix", "b"))
local ok, err = pcall(function() error("expected", 0) end)
assert(not ok and err == "expected")
local file = assert(io.open(arg[1], "wb"))
local sum = 0
for i, v in ipairs(values) do
    local x = mix(v)
    sum = sum + x
    assert(file:write(string.pack("<I4I4", i, x)))
end
assert(file:close())
collectgarbage("collect")
print(_VERSION, #values, sum, string.format("%.6f", math.sqrt(2)))
