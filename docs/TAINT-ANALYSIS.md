# Data-flow (taint) analysis

RAT Flea DevSec follows untrusted input through your code to the places where it does damage: a database query, a
shell command, a file path, a web page, an outbound request, a deserialiser, or a write to an industrial controller.
The analysis runs inside the scan, on your runner or server, and needs no network access.

## Languages

| Language | Engine | Notes |
|---|---|---|
| Python | Built in (`taint_py`) | Follows values between functions and files; web frameworks, command line, message callbacks; industrial protocol libraries |
| Java | Built in (`taint_java`) | Servlet, Spring and JAX-RS sources; measured on the OWASP Benchmark (see [Accuracy](ACCURACY.md)) |
| JavaScript, TypeScript, TSX | Built in (`taint_gen`) | Express, Fastify, Koa, Next.js style handlers; browser sinks; MQTT and WebSocket callbacks |
| C# | Built in (`taint_gen`) | ASP.NET controller parameters and `[FromQuery]` style binding |
| Go | Built in (`taint_gen`) | `net/http`, Gin, Echo, Fiber; `database/sql`, `os/exec` |
| PHP | Built in (`taint_gen`) | Superglobals; variables shared through `include` and `require` |
| Ruby | Built in (`taint_gen`) | Rails parameters, implicit returns, hash-style conditions treated as safe |
| Kotlin, Scala | Built in (`taint_gen`) | Spring, Ktor, Play, Akka HTTP; JDBC and Slick |
| Swift | Built in (`taint_gen`) | Vapor, `Process`, `URLSession`, SQLite and GRDB, `WKWebView` |
| Dart | Built in (`taint_gen`) | `dart:io`, shelf, sqflite, WebView; member and call chains are rebuilt before analysis |
| C, C++ | Built in (`taint_gen`) | Buffer, format-string and allocation flaws; command line, sockets, standard input |
| Rust | Built in (`taint_gen`) | `std::process`, Actix and Axum extractors |

Other languages (Visual Basic, ColdFusion, COBOL, Delphi, RPG IV, shell, Lua, Perl and so on) use pattern rules, which
read the source text and do not follow a value between statements. See [What we scan](WHAT-WE-SCAN.md).

## Requirements

The analysis for every language except Python uses tree-sitter grammars. They are included in the platform images and in
`backend/requirements.txt` (hash-locked in `requirements.lock`). For the command-line tool install the extra:
`pip install "ratflea-devsec[taint]"` (or `pip install ".[taint]"` from a checkout). Without the grammars the scan still runs
and reports the other engines' findings, but those languages are not analysed for data flow.

## What it reports

Each finding names the source (file and line), the call path between functions, and the sink, and carries a rule id of
the form `nervve.taint.<language>.<kind>`:

| Kind | Meaning | CWE |
|---|---|---|
| `cmd` | OS command injection | 78 |
| `sql` | SQL injection | 89 |
| `path` | Path traversal | 22 |
| `html` | Cross-site scripting | 79 |
| `code`, `tmpl` | Code or template injection | 94, 1336 |
| `ssrf` | Server-side request forgery | 918 |
| `redirect` | Open redirect | 601 |
| `deser` | Unsafe deserialisation | 502 |
| `xml`, `xpath`, `ldap`, `nosql` | XXE and query-language injection | 611, 643, 90, 943 |
| `header`, `proto`, `trust` | Header injection, prototype pollution, trust-boundary violation | 113, 1321, 501 |
| `bof`, `fmt`, `alloc` | Buffer overflow, format string, uncontrolled allocation (C and C++) | 120, 134, 789 |
| `otw` | Untrusted data written to an industrial controller | 20 |

Findings from the data-flow engines are marked reachable with internet exposure unless a check or sanitiser clears the
value on the path.

## How values are cleared

A value stops being reported when it passes a sanitiser for that kind of sink (an HTML encoder for `html`, a
parameterised query for `sql`), when it is converted to a number or other fixed type, or when a validation check guards
the code that uses it: a type check, a match against an allow-list, a regular-expression test, or an early return on
failure. Comparing a value to a literal counts as a check. A branch that always returns, throws or exits does not carry
its values into the code after it.

## Industrial and IoT coverage

The C, C++, Python and JavaScript analysis includes the calls used to talk to controllers and field devices:

- **Modbus:** libmodbus and pymodbus reads and writes.
- **OPC UA:** open62541 client calls, asyncua and opcua nodes.
- **Siemens S7:** snap7 client calls.
- **IEC 60870-5-104:** lib60870 client calls.
- **DNP3, EtherNet/IP, CAN and serial:** by call name.
- **MQTT and WebSocket:** message callbacks are treated as sources (`on_message` and similar).

Data received from the network or a field device and then written to a controller without a check is reported as `otw`.
Separate pattern rules (`nervve.ot.*`) cover IEC 61131-3 Structured Text and OPC UA, MQTT and Modbus settings:
hard-coded credentials, safety-bypass flags, security mode `None`, anonymous access, plain MQTT, services bound to all
interfaces, and fixed controller addresses.

## Extending it

Sources, sanitisers and sinks are data, not code. Each language has a catalogue in
`engine/myelin_engine/data/taint/<language>.json`:

| Key | Purpose |
|---|---|
| `sources`, `source_calls` | Text or calls that produce untrusted data |
| `sources_out` | Calls that fill an argument with untrusted data (for example `fgets(buf)`) |
| `param_sources` | Parameter annotations or types that mark request data |
| `callback_sources` | Callbacks whose parameters carry received messages |
| `sanitisers` | Calls that clear a value, and for which sink kinds |
| `sinks` | Calls that are dangerous: kind, which arguments, optional condition |
| `propagate` | Calls that copy taint from some arguments into another |
| `assign_sinks` | Assignments that are dangerous (for example `el.innerHTML =`) |

Add an entry, run `pytest engine/tests/test_taint_gen.py`, and add a vulnerable and a safe case to
`engine/tests/taint_cases/cases.py`. A catalogue must be valid JSON with valid regular expressions; the test suite checks
both.

## Limits

- Methods are matched by name and argument count. There is no type inference, so two unrelated methods with the same
  name can be confused, and a wrapper with an unusual name may not be recognised.
- Framework routing is recognised by naming patterns, not by reading framework configuration.
- Shared global variables are followed across PHP includes only.
- The new languages have been checked on our own labelled cases and a few training applications. Treat their results as
  a review list and read [Accuracy](ACCURACY.md) for what has and has not been measured.
