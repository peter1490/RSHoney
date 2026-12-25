#!/usr/bin/env python3
"""S22: scripts: what does not compile, what a running script returns and raises, the
libraries, functions and the scripts that lock and attack tools send.
Usage: surveys_s22.py PORT OUTDIR."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1])
OUT = sys.argv[2]
with open(os.path.join(HERE, "scenes.py")) as f:
    exec(f.read())

s = Scenes()
t = s.step


def ev(script, *args, keys=0, on="a"):
    return t("EVAL", script, str(keys), *args, on=on)


s.scene("compile")
for src in [
    "return 1 +", "return )", "x ==", "local = 1", "local a a", "if true then",
    "if true return 1 end", "for i=1 do end", "for i do end", "while true end",
    "return 1 return 2", "return 1; x=1", '"abc"', 'return "abc', "return [[abc",
    "--[[ abc", "return 1..", "return 3abc", "return 0x", "return @", "return $", "a.b.c",
    "a:b", "f() = 1", "(a) = 1", "x.y z", "local function() end", "function f( end",
    "t = {", "t = {1,2", "t = {[1] 2}", "break", "goto x", "local ... = 1",
    'return "\\300"', "x = = 1", "end", "else", "do end end", "repeat x()",
    "f\n(1)", "local a <const> = 1", "return 1 // 2", "return a ~= b,", "return not",
    "return {[}", "return function(a,) end", "\x01", "x=1 y=2 z=",
    "local x = 5 return x++", "return x != 1", "return }", "return a..b..",
    'return "a" "b"', "print(1)x", "local 1", "function 1() end", "for 1 do end",
    "return ;;", ";", "return 1;;", "return 1\x00garbage((", "return [=x",
    "return [==[a]=] ]==] + ", "return 1e", "return 1e+", "return 1.2.3",
    'return "abc\ndef"', 'return "abc\\', "return 3_", "return 5..5", "--[==[ x ]=]\n+",
    "\n\nreturn +", "\r\n\r\nreturn +", "\n\rreturn +", "if 1 then\n\nreturn 2\n",
    "while 1 do\nif 2 then end\n", "function f()\n  local x = 1\n", "t = {\n1,\n2\n",
    "f(\n1,\n", "a = (\n1\n", "for i = 1, 2 do\n\n", "repeat\n\n", "local function f()\n",
    "do\n", "return function()\n", "x = y z", "break x", "for i=1,2 do break x end",
    "function f() return ... end", "return 1 <=> 2", "return a.2", "return a:1()",
    "local a, b, = 1", "x, 1 = 2", "x, f() = 2", "a b c", "local a = 1;;", "::label::",
    "return 1 ~ 2", "return a & b", "return [[a[[b]]", "a = {} a[ = 1", "#!lua\nreturn 1 +",
    "/* c */", "local t = {} t.1 = 2", "return #!",
]:
    t("SCRIPT", "LOAD", src)
for src in [
    "return", "return 0x1p3", "return .5 .. 5.", 'return "abc\\\ndef"', "return ...",
    'return "\\q"', 'return "\\1234"', 'return "\\x41"', "return f{1}{2}\"x\"[3].y:z()",
    "return (\"x\"):len()", "local t = {a=1, [2]=3; 4,}", "return -not#-x", "return 2^-2",
    "a.b(\n)", "return;", "a = function(a, ...) return ... end",
]:
    t("SCRIPT", "LOAD", src)
for n in (198, 199):
    t("SCRIPT", "LOAD", "return " + "(" * n + "1" + ")" * n)
for n in (199, 200):
    t("SCRIPT", "LOAD", "return " + "{" * n + "}" * n)
    t("SCRIPT", "LOAD", "if 1 then " * n + "end " * n)
for n in (200, 201):
    t("SCRIPT", "LOAD", "local " + ",".join("a%d" % i for i in range(n)))
ev("return 1 +")
ev("return +", keys=5)
ev("return +", keys=-1)
t("EVAL_RO", "return +", "0")
t("SCRIPT", "EXISTS", "d4c8cf9c1b0a8a9e3d0c0e0a4c1a0b0f0e0d0c0b")
import hashlib
sha = hashlib.sha1(b"return +").hexdigest()
ev("return +")
t("SCRIPT", "EXISTS", sha)
t("EVALSHA", sha, "0")

s.scene("values")
for src in [
    "return 1+1", "return 10/3", "return 2^10", "return 7%3", "return -7%3",
    "return 5 % -3", "return -5 % -3", 'return "a"..1', "return 1 .. 2",
    'return 1.5 .. ""', 'return 1e100 .. ""', 'return "10" + 1', 'return "0x10" + 1',
    'return "1e2" * 2', 'return "  5 " + 1', "return #{1,2,3}",
    'return {1,2,{3,"a"}}', 'return {ok="y"}', 'return {err="bad thing"}',
    'return {err="X y"}', "return true", "return false", "return nil", "return", "",
    "return 3.9", "return -3.9", 'return "3.9"', "return {false, true}",
    "return {nil, 1}", "return {a=1}", 'return {err="a\\r\\nb"}', 'return {ok="a\\nb"}',
    "return {ok=1}", "return {err=1}", "return {double=1.5}", "return {map={a=1}}",
    "return {set={a=true}}", "return 12345678901234567", "return 1e15",
    "return tostring(1e15)", "return tostring(1e14)", "return tostring(-0.0)",
    "return tostring(100 * 1.1)", 'return 1/3 .. ""', "return tostring(true)",
    "return tostring(nil)", "return tostring(1/0)", "return tostring(-1/0)",
    "return tostring(10/2)", "return tostring(0.1+0.2)", "return tostring(2^53)",
    "return tostring(100000000)", "return tostring(0.000001)",
    'return tonumber("0x10")', 'return tonumber("  10  ")', 'return tonumber("10e1")',
    'return tonumber("abc")', 'return tonumber("ff",16)', 'return tonumber("12abc")',
    'return tonumber("")', 'return tonumber(" 0x1A ")', 'return type(tonumber("inf"))',
    'return tonumber("1.5")', 'return select("#",1,nil,3)', 'return {select(2,"a","b","c")}',
    "return select(-1, 1, 2)", "return {unpack({1,2,3})}", "return unpack({1,2,3})",
    "return {unpack({1,2,3},2)}", "return {unpack({},1,3)}", 'return {1, tostring, 2}',
    "return tostring", "local a = {[1]=\"x\",[2]=\"y\", \"z\"} return a",
    "local a,b = 1 return {a,b}", "local t = {} t[1.0] = 5 return t[1]",
    "local t={1,2,nil,4} return #t", "local t={} t[1]=1 t[3]=3 return #t",
    'return #"h\\195\\169llo"', "return 2 > 1 and \"yes\" or \"no\"", "return nil or false",
    "return 1 ~= 1.0", 'return "abc" < "abd"', "return -(-5)", "return not 0",
    "return 7 / 0 > 1e308", "return _VERSION", "return redis.REDIS_VERSION",
    "return redis.REDIS_VERSION_NUM", "return redis.LOG_WARNING", "return math.pi > 3",
    "return type(redis)", "return type(print)", "return type(redis.call)",
    "return type(string)", "return type(coroutine)", "return type(redis.register_function)",
    "return redis.nosuch", "return string.nosuch", "return math.nosuch",
    "return table.nosuch", "return cjson.nosuch",
]:
    ev(src)

s.scene("control")
for src in [
    "local n=0 for k,v in pairs({x=1,y=2}) do n=n+v end return n",
    "local r={} for i,v in ipairs({1,2,nil,4}) do r[#r+1]=v end return r",
    "local i=10 while i>0 do i=i-3 end return i",
    "local i=0 repeat local j=i i=i+1 until j>3 return i",
    "for i=10,1,-3 do if i<5 then return i end end",
    "for i=1,3 do local x = i end return x",
    "local n=0 for i=1,100 do if i%2==0 then n=n+i elseif i%3==0 then n=n-1 else n=n end end return n",
    "for i=1,10 do if i>3 then break end end return 1",
    "local function f(a) if a<=1 then return 1 end return a*f(a-1) end return f(5)",
    "local a = {n=1} function a.f(self) return self.n end return a:f()",
    "local a = {} function a:g(x) return x + 1 end return a:g(2)",
    "local function v(...) local a, b = ... return {a, b, select('#', ...)} end return v(1,2,3)",
    "local function v(...) return {...} end return v('a', 'b')",
    "local x = 0 local function inc() x = x + 1 end inc() inc() return x",
    "local t = {} for i=1,5 do table.insert(t, function() return i end) end return {t[1](), t[5]()}",
    "do local x = 1 end return type(rawlen)",
    "local ok,e = pcall(function() error('x') end) return e",
    "local ok,e = pcall(function()\n\n local a; a() end) return e",
    "local ok,e = pcall(error, {foo=1}) return type(e)",
    "local ok,e = pcall(error) return type(e)",
    "local ok,e = pcall(error, 5) return type(e) .. e",
    "local ok,e = pcall(function() error({err='q'}) end) return e",
    "local ok,a,b = pcall(function() return 1,2 end) return {ok,a,b}",
    "return {pcall(redis.call,'nosuch')}",
    "local ok, e = pcall(error, 'x') return e",
    "local ok, e = pcall(error, {err='y'}) return e",
]:
    ev(src)

s.scene("errors")
for src in [
    'error("boom")', 'error("boom", 0)', 'error({err="custom"})', "error({1})", "error()",
    "error(5)", "assert(false)", 'assert(false, "msg")', 'assert(1==1, "x") return 1',
    "return foo", "foo = 1", "local x; return x.y", "local x = 1; return x.y",
    "local t = {}; return t.a.b", "return ({}).x()", "local f; f()", "return foo()",
    "local t={}; t.x()", "return 1 + nil", "local a = {}; return a + 1",
    'return nil .. "x"', "return {} < 1", 'return 1 < "2"', "return {} > 1",
    "return 1 <= nil", "return {} == {}", "return #5", "return -{}", 'return "a" + 1',
    "local x = 1\n\nlocal t = nil\nreturn t.x",
    "local function f(a)\n  return a.b\nend\nreturn f()",
    "local t = {}\nt.a.b = 1", 'error("x",1)', 'error("x",2)',
    'local function f() error("deep") end\nf()',
    'local function f() error("deep",2) end\n\nf()', "local x = nil x.y = 1",
    "local y local function f() return y.z end return f()",
    "local t = {} t.u.v.w = 1", "local t = {} return t[nil]", "local t = {} t[nil] = 1",
    "return ('x')()", "local s = 'abc' s.x = 1", "return true .. ''",
    "local n = 5 return n:len()", "local t = {} t:m()", "return redis()",
    "redis.x = 1", "string.x = 1", "KEYS = 1", "_G.y = 1", "return _G.nothing",
    "return unpack({}, 0, 1e8)", "return unpack({}, -2147483648, 2147483646)",
    "return string.len(nil)", "return string.len()", 'return string.format("%s", nil)',
    'return string.format("%s", {})', 'return string.format("%d", "a")',
    "return string.char(256)", "return table.concat({1,{},3})", "for i='a', 2 do end",
    "return os.execute('id')", "return os.getenv('PATH')", "return os.time()",
    "return io.open('/etc/passwd')", "return io.popen('id')",
    "local io_l = package.loadlib('x','luaopen_io') return 1", "dofile('/etc/passwd')",
    "return loadfile('/etc/passwd')", "return require('os')", "return redis.nosuch()",
    "return string.nosuch()",
]:
    ev(src)

s.scene("library")
for src in [
    "local s='abc' return s:upper()", "return ('abc'):len()", "return string.sub('hello',2,-2)",
    "return string.sub('hello',-3)", "return string.sub('hello', 10)",
    "return string.rep('ab',3)", "return ('x'):rep(3)", "return ('AbC'):lower()",
    "return string.reverse('abc')",
    "return string.format('%d %s %5.2f|%x %X %q %i %%', 3.7, 'x', 3.14159, 255, 255, 'a\\n\"b', 7)",
    "return string.format('%d', '5')", "return string.format('%.3f', 1/3)",
    "return string.format('%5s|%-5s|%05d', 'ab', 'cd', 42)",
    "return string.format('%.2s|%g|%c', 'abcdef', 0.5, 65)",
    "return {string.byte('ABC',1,-1)}", "return string.char(65,66)",
    "return {string.find('hello world','o w')}", "return {string.find('hello','l+')}",
    "return {string.find('hello','(l)(l)')}", "return {string.find('a.b', '.', 1, true)}",
    "return {string.find('abc', 'z')}", "return {string.match('key:123','(%a+):(%d+)')}",
    "return string.match('hello 42 world', '%d+')", "return string.match('  x  ', '^%s*(.-)%s*$')",
    "return {string.match('abc', '()b()')}", "return {string.gsub('hello world','o','0')}",
    "return (string.gsub('abc','%w','%0%0'))", "return {string.gsub('abc', '', '-')}",
    "return {string.gsub('a1b2', '%d', {['1']='one'})}",
    "return {string.gsub('ab', '.', function(c) return c:upper() end)}",
    "return {string.gsub('f(a(b)c)d', '%b()', '')}",
    "local r={} for k in string.gmatch('a,b,c','[^,]+') do r[#r+1]=k end return r",
    "local r={} for k,v in string.gmatch('a=1 b=2', '(%w+)=(%w+)') do r[#r+1]=k..v end return r",
    "return table.concat({1,2,3}, ',')", "return table.concat({}, ',')",
    "return table.concat({'a','b','c'}, '-', 2, 3)",
    "local t={3,1,2} table.sort(t) return t",
    "local t={3,1,2} table.sort(t, function(a,b) return a>b end) return t",
    "local t={'b','c','a'} table.sort(t) return t",
    "local t={} table.insert(t,'a') table.insert(t,1,'b') return t",
    "local t={1,2,3} return {table.remove(t), table.remove(t,1), t[1]}",
    "return table.getn({1,2})",
    "return {math.floor(-1.5), math.ceil(-1.5), math.abs(-3), math.max(1,9,3), math.min(4,2), math.fmod(-7,3)}",
    "return math.floor(3.7) .. ''", "return math.huge > 1e300", "return math.sqrt(16)",
    "return next({})", "return type(next)",
    "return redis.sha1hex('')", "return redis.sha1hex(1)", "return redis.sha1hex()",
    "redis.log(redis.LOG_WARNING, 'x') return 1", "redis.log(99, 'x')", "redis.log(1)",
    "return redis.error_reply('My error')", "return redis.error_reply('-CUSTOM thing')",
    "return redis.error_reply('single')", "return redis.error_reply('')",
    "return redis.error_reply('a\\r\\nb c')", "return redis.error_reply(1)",
    "return redis.status_reply('good')", "return redis.status_reply()",
    "return redis.status_reply('a\\r\\nb')", "return redis.setresp(3)",
    "return redis.setresp(4)", "return redis.replicate_commands()",
    "return bit.tohex(65535, -2147483648)", "return bit.tohex(1)", "return bit.tohex(-1, 4)",
    "return bit.band(3,5)", "return bit.bor(1,2,4)", "return bit.bxor(5,1)",
    "return bit.lshift(1,31)", "return bit.arshift(-8,1)", "return bit.bnot(0)",
    "return cjson.decode('[1,2,\"a\",true,null,{\"k\":1}]')", "return cjson.encode({1,2,'a',true})",
    "return cjson.encode({})", "return cjson.encode({a=1})", "return cjson.encode('a/b\\n')",
    "return cjson.encode(1.5)", "return cjson.encode(cjson.null)",
    "return type(cjson.decode('null'))", "return cjson.decode('\"\\\\u0041\"')",
    "return cjson.decode('{\"user\":\"bob\",\"n\":3}').user",
    "return cjson.decode(ARGV[1]).n + 1",
    "local x = os.clock() return type(x)",
]:
    ev(src, *(['{"n":2}'] if "ARGV" in src else []))

s.scene("commands")
for src in [
    'redis.call()', 'return redis.call("nosuch")', 'return redis.pcall("nosuch")',
    'return redis.call("get")', 'return redis.pcall("get")', "return redis.call({})",
    'return redis.call("get", true)', 'return redis.pcall("get", nil)',
    'return redis.call("set","k","v")', 'return redis.call("incr","k")',
    'return redis.pcall("incr","k")', 'local r = redis.pcall("incr","k") return r.err',
    'return redis.pcall("incr","k")["err"]',
    'local ok, e = pcall(redis.call, "incr", "k") return {tostring(ok), e}',
    'local ok, e = pcall(redis.call, "incr", "k") return type(e)',
    'return redis.call("lpush","k","x")', 'return type(redis.call("ping"))',
    'return redis.call("ping")', 'return redis.call("ping")["ok"]',
    'return redis.call("set","a","1")', 'return redis.call("get","missing")',
    'return type(redis.call("get","missing"))', 'return redis.call("mget","a","missing")',
    'return redis.call("lrange","nolist",0,-1)', "return tostring(redis.call('get','nokey'))",
    'return "v" .. redis.call("incr","counter")', 'return redis.call("get", 1.5)',
    'return redis.call("set","n",1.5) and redis.call("get","n")',
    'redis.call("set","n",10/2) return redis.call("get","n")',
    'redis.call("set","n",1e20) return redis.call("get","n")',
    'redis.call("set","n",0.1) return redis.call("get","n")',
    'redis.call("set","n",100000000) return redis.call("get","n")',
    'redis.call("set","n",0.0000001) return redis.call("get","n")',
    'redis.call("set","n",100/3) return redis.call("get","n")',
    'redis.call("set","n",2^53) return redis.call("get","n")',
    'redis.call("set","n",1234567.5) return redis.call("get","n")',
    'redis.call("flushall") return redis.call("dbsize")',
    'redis.call("select","1") redis.call("set","in1","v") return 1',
    "local v = redis.call('config','get','dir') return v",
    "return redis.call('eval','return 1','0')", "return redis.call('multi')",
    "return redis.call('subscribe','x')", "return redis.call('script','load','x')",
    "return redis.call('publish','x','y')",
    "return redis.call('info','server'):match('redis_version:([%d%.]+)')",
    "for i=1,3 do redis.call('set','k'..i,i) end return #redis.call('keys','k*')",
    "local n=0 for _,k in ipairs(redis.call('keys','k*')) do redis.call('del',k) n=n+1 end return n",
    "redis.call('hset','h','f','v') return redis.call('hgetall','h')",
    "redis.call('zadd','z',1,'a',2.5,'b') return redis.call('zrange','z',0,-1,'withscores')",
    "redis.call('xadd','st','1-1','f','v') return redis.call('xrange','st','-','+')",
    "return redis.call('exists','nokey')", "return redis.call('type','h')",
]:
    ev(src)
t("GET", "in1")
t("SELECT", "1")
t("GET", "in1")
t("SELECT", "0")

s.scene("tools")
release = 'if redis.call("get",KEYS[1]) == ARGV[1] then return redis.call("del",KEYS[1]) else return 0 end'
ev(release, "lock", "owner", keys=1)
t("SET", "lock", "owner")
ev(release, "lock", "other", keys=1)
ev(release, "lock", "owner", keys=1)
limiter = """local c = redis.call("incr", KEYS[1])
if c == 1 then
  redis.call("expire", KEYS[1], ARGV[1])
end
return {c, redis.call("ttl", KEYS[1])}"""
ev(limiter, "rl", "60", keys=1)
ev(limiter, "rl", "60", keys=1)
sliding = """local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
redis.call('zremrangebyscore', key, '-inf', now - window)
local count = redis.call('zcard', key)
if count < tonumber(ARGV[3]) then
  redis.call('zadd', key, now, now)
  redis.call('pexpire', key, window)
  return {1, count + 1}
end
return {0, count}"""
for now in ("1000", "1001", "1002", "1003"):
    ev(sliding, "sw", now, "100000", "3", keys=1)
extend = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('pexpire', KEYS[1], ARGV[2]) else return 0 end"
t("SET", "lock", "owner")
ev(extend, "lock", "owner", "5000", keys=1)
seed = "for i=1,#KEYS do redis.call('set', KEYS[i], ARGV[i]) end return #KEYS"
ev(seed, "a", "b", "1", "2", keys=2)
t("MGET", "a", "b")
ev("return {KEYS, ARGV}", "k1", "k2", "v1", keys=2)
ev("return tonumber(ARGV[1]) + tonumber(ARGV[2])", "1", "2")
ev('KEYS[1] = "z" return KEYS')
ev('ARGV[#ARGV+1] = "z" return ARGV', "1", "2")
ev('return ARGV[1] == "1"', "1")
sha = t("SCRIPT", "LOAD", release)
t("SET", "lock", "owner")
t("EVALSHA", "%s" % hashlib.sha1(release.encode()).hexdigest(), "1", "lock", "owner")
ev("#!lua flags=no-writes\nreturn redis.call('get','a')")
ev("#!lua flags=no-writes\nreturn redis.call('set','a','1')")
ev("#!lua flags=no-writes\nreturn redis.pcall('set','a','1')")
ev("#!lua\nreturn redis.call('set','a','1')")
for src in [
    "#!lua\nreturn 1", "#!js\nreturn 1", "#!lua flags=no-writes\nreturn 1",
    "#!lua flags=bogus\nreturn 1", "#!lua foo=1\nreturn 1", "#!lua name=x\nreturn 1",
    "#!lua", "#!lua\n", "#!\nreturn 1", "#! lua\nreturn 1", "# x\nreturn 1",
    "#!LUA\nreturn 1", "#!lua flags=\nreturn 1", "#!lua flags=no-writes,allow-oom\nreturn 1",
    "#!lua flags=no-writes flags=allow-oom\nreturn 1",
]:
    t("SCRIPT", "LOAD", src)
    ev(src)
t("EVAL_RO", "#!lua\nreturn 1", "0")
t("EVAL_RO", "#!lua flags=no-writes\nreturn 1", "0")
t("EVAL_RO", "return redis.call('set','a','1')", "0")
t("EVAL_RO", "return redis.call('get','a')", "0")

s.scene("resp3")
for src in [
    "return true", "return false", "return nil", "return 1.5", "return {double=1.5}",
    "return {map={a=1}}", "return {set={a=true}}", 'return {ok="y"}', 'return {err="x y"}',
    'return "s"', 'return redis.call("get","nokey")',
    'return type(redis.call("hgetall","nokey"))', 'return redis.call("zscore","nozset","a")',
    "return {1,{true,false}}", "return redis.call('mget','nokey')",
]:
    ev(src, on="a3")

s.scene("functions")


def load(body, *extra):
    return t("FUNCTION", "LOAD", *extra, "#!lua name=a\n" + body)


def calls():
    t("FCALL", "f", "1", "k1", "a1", "a2")
    t("FCALL_RO", "f", "0")
    t("FUNCTION", "FLUSH")


for body in [
    "return 1 +", "\n\nfoo(", 'redis.register_function("f", function() return 1 end)\nx =',
    'error("x")', 'redis.call("get","x")', "local x = 1", "x = 1",
    'redis.register_function("f", 1)', 'redis.register_function("f")',
    "redis.register_function()", 'redis.register_function{function_name="f"}',
    "redis.register_function{callback=function() end}",
    'redis.register_function{function_name="f", callback=function() end, bogus=1}',
    'redis.register_function("bad name", function() end)',
    "return redis.register_function", "local y = KEYS", "while true do end",
    'local x = string.len("a") redis.register_function("f", function() return x end)',
    "local y = redis.sha1hex", "local y = redis.status_reply", "local y = redis",
    "local y = _G", "local y = cjson",
    'redis.register_function{function_name="f", flags={"bogus"}, callback=function() end}',
    'redis.register_function{function_name="f", flags="no-writes", callback=function() end}',
    'redis.register_function{"f", function() end}',
]:
    load(body)
    t("FUNCTION", "FLUSH")
for body in [
    'local n = #"ab" + 1 redis.register_function("f", function() return n end)',
    'redis.log(redis.LOG_WARNING,"x") redis.register_function("f", function() return 1 end)',
    'local v = redis.REDIS_VERSION redis.register_function("f", function() return v end)',
    'if 1 then redis.register_function("f", function() return 1 end) end',
    'local function g() return 2 end redis.register_function("f", g)',
    'redis.register_function("f", function() x = 1 end)',
    'redis.register_function("f", function(keys, args) return {keys, args, #keys, #args} end)',
    'redis.register_function("f", function() return redis.call("incr","fc") end)',
    'redis.register_function("f", function() local a = nil return a.b end)',
    'redis.register_function("f", function() error("boom") end)',
    'redis.register_function("f", function() return redis.call("nosuch") end)',
    'redis.register_function("f", function() return nothing end)',
    'redis.register_function("f", function() return KEYS end)',
    'redis.register_function("f", function() return type(redis.register_function) end)',
    'redis.register_function("f", function() return type(pairs)..type(cjson)..type(string) end)',
    'redis.register_function{function_name="f", flags={"no-writes"}, callback=function() return redis.call("set","a","1") end}',
    'redis.register_function{function_name="f", description=1, callback=function() end}',
    'redis.register_function("f", function(keys) return redis.call("get", keys[1]) end)',
]:
    load(body)
    calls()
lib = 'redis.register_function("f", function(k, a) redis.call("set", k[1], a[1]) return redis.call("get", k[1]) end)'
load(lib)
load("return +")
load(lib, "REPLACE")
load("return +", "REPLACE")
t("FUNCTION", "LIST", "WITHCODE")
calls()

s.save(os.path.join(OUT, "scripts.json"))
