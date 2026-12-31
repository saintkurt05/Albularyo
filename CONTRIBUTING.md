# Contributing

Bug reports, new log samples, folklore corrections and code are all welcome.

## Before you open a pull request

1. Run `make check` and `make sanitize`. Both should pass.
2. Add a test for any behavior you change.
3. If detection results change, run `make bench` and `make readme` so the published numbers match the
   code. Do not edit the benchmark figures by hand.
4. If you change `src/` or `wasm/`, run `make wasm` so the browser scanner matches the command line.
   This is the only step that needs [Emscripten](https://emscripten.org/).

## Code

- C11 and the standard library only. No third-party dependencies.
- Compile without warnings under the flags in the `Makefile`.
- Treat every byte of a log line as attacker-controlled. Bound every copy, and never print log text
  without going through the existing escaping code.
- Do not move a default limit to improve the benchmark score, and keep test addresses, names and files
  out of the rules.
- The public API is `src/albularyo.h`. The JSON format is documented in
  [docs/json-schema.md](docs/json-schema.md). A breaking change to it needs a new `schema_version`.

## Samples

Never commit real logs. Usernames, hostnames and IP addresses are personal data. Use synthetic lines
and the documentation address ranges: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and
`2001:db8::/32`. Label by what the actor is doing, not by what the detector says, and keep the cases
it gets wrong.

## Folklore

The creatures come from living traditions that differ between regions and families. If a description
is wrong or flattens something you know well, please open an issue and say which region or source your
version comes from. Some of these names are used to accuse real people. Use them for traffic and
account behavior, never for a person. To propose a new creature, follow the steps in
[docs/bestiary.md](docs/bestiary.md#adding-a-creature).
