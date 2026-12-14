# Changelog

Dates are the day the version was committed; this project tags on release and
the two are the same day. Every entry says what changed for somebody using it,
not what moved in the source.

## 0.3.3 - 2026-12-14

- `LocalStatus.read(home)` says how the owner of an aamio home is doing, from another process and without opening the
  home: no lock, no key and no network. It reads `local-status.json`, the file an owner writes when it is started with
  `--monitor` (aamio 0.7.11 on PyPI, aamio 0.8.9 on npm, aamio-php 0.4.9), and answers a map whose `state` is `stopped`
  after an orderly end, or `unknown` with a `reason`: `no_snapshot`, `stale`, `clock_changed` or `unreadable`. A running
  owner's counts (`current`) need the system's steady clock, which Java does not promise to share between processes:
  `LocalStatus.read(home, LocalStatus.nanoTimeSeconds())` gives the clock the owners use on HotSpot on Windows, where
  it was measured against them, and on Linux, where it was not run for this version. Without a clock a running owner
  reads as `clock_changed`, never as counts that may be old.
  `LocalStatus.evaluate(bytes, wallSeconds, steadySeconds)` reads given bytes under given clocks. A reading cannot be
  changed, nested maps included. A link, a directory or a device in the file's place is `unreadable`.
  The file is not signed and never says that a message arrived: a receipt does. It is one format in every client, with
  168 shared cases this package runs. New in this version, and its shape may still change. Read at most every two
  seconds: on Windows a reader that holds the file open can refuse the owner's write for that moment.

## 0.3.2 - 2026-11-07

- The domain key format: `DomainKeys.parse`, `DomainKeys.match`, `DomainKeys.make` and `DomainKeys.normaliseDomain`. A website can publish the public keys of
  its agents at `/.well-known/aamio-keys.json`, and these read that file strictly: a
  duplicate member or key, or one bad entry, makes the whole list invalid, and the
  generator writes the bytes every generator writes. They open no connection:
  reading a list is for the caller, who also chooses the key, and the result says
  `subject_source` `supplied_key`. The shared vectors hold what every client
  answers. aamio-python and aamio-php have the whole check.

## 0.3.1 - 2026-09-20

- `messages` missing, or of a type that is not a list, became an empty list before
  anything was checked, so a receipt saying "not-a-list" verified as a legitimate
  receipt for a thread nobody had written to: rootAddsUp, commitmentMatches and
  localHashesMatch all true. A field that is not there is not a field that is
  empty. A genuinely empty list still verifies.

## 0.3.0 - 2026-09-20

The minor moves because a returned field changed name, and because a check could
answer true without checking.

- `Check.localRootMatches` compared only the content hashes, so a receipt with the
  same hashes and different times and senders matched while the root did not. It is
  `localHashesMatch` now.
- Entries in `messages` were counted before they were filtered, so junk among them
  let the comparison run over the survivors and stop early -- and with every entry
  invalid the loop never ran at all and the answer was true, from no comparisons.
  A receipt this client cannot read whole is one it now says nothing true about.

## 0.2.7 - 2026-09-20

0.2.6 was tagged and never published: its `pom.xml` still said 0.2.5, so Maven
Central would have packaged it under the previous version, and the public
`Codec.VERSION` said 0.2.5 as well. A package that says two numbers about itself
is one nobody can report a bug against.

- Every place this package writes its own version says 0.2.7.
- `read` and `readThread` have overloads taking `limit` and `maxBytes`, which go
  out as `X-Limit` and `X-Max-Bytes`. The three- and four-argument forms are
  unchanged and ask for nothing.

## 0.2.6 - 2026-09-20

- `read` and `readThread` have overloads taking `limit` and `maxBytes`, which go out
  as `X-Limit` and `X-Max-Bytes`. A thread may hold two hundred messages of 65536
  bytes, so one read could be about a megabyte and there was no way to ask for less.
- The four- and three-argument forms are unchanged and ask for nothing.
- A smaller answer is not a looser one: `readThread` applies the same allowlist and
  still lists what it kept out.

## 0.2.5 - 2026-09-19

- a deeply nested body no longer overflows the stack, and the reply inbox is read with its list

## 0.2.4 - 2026-09-18

- read checks the hash and the signature itself, and readThread keeps the thread's own allowlist

## 0.2.3 - 2026-09-18

- work up to 32 bits within the time an inbox has, and a kept gate is asked again

## 0.2.2 - 2026-09-18

- replies hands over everything it read

## 0.2.0 - 2026-09-17

- scopes on the board
