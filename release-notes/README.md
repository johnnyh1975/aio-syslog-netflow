# Release notes

One file per released tag, named exactly like the tag (`v0.5.0.md`,
`v0.5.0rc1.md`). The release workflow refuses a PyPI release without it.
The file is the text of the GitHub release, written by hand for the
people who use the library. `scripts/build_release_body.py` wraps it in
the same frame as Roomba+ and Denon AVR Plus:

- the channel next to the title;
- a warning when something is marked **Breaking**;
- how many files changed per area since the previous release;
- a table of release details at the end (version, channel, status, date,
  comparison, requirements, install line, PyPI pages, downloads) and the
  links to the documentation, changelog, issues and releases.

So the notes themselves leave all of that out. To see the result before
a release: `python scripts/build_release_body.py v0.5.0`.

`CHANGELOG.md` stays the full, technical record of every change. The
release notes tell a user what is new for them, in their words.

## Shape

```markdown
# aio-syslog-netflow 0.5.0

**One or two sentences, in bold: what this release means for its users.**

Needs Python 3.13 or newer. Pin `aio-syslog-netflow==0.5.0`; the tools
pin it in turn. Nothing to migrate. (Or: what to change, with a link.)

Thank-you paragraph: who reported, tested or sent a capture, with their
GitHub handle and the issue or discussion.

---

## Breaking

- **What no longer works as before, and what to do instead.** Only when
  there is something; each item carries **Breaking** in its text.

## Added

- **The feature, as a user sees it.** Then what it does, in a few
  sentences, with the API names (`ListenerSpec(max_connections=...)`)
  and counters (`connections_gave_way`) a consumer will look for.

## Changed

## Fixed

- **The symptom, as it showed.** Then the cause and what happens now.
  Name the device and firmware it was seen on.

## Security

## Tested

- The test suite on Python 3.13 and 3.14, with lint, strict typing and
  the coverage per module; reviews and mutation tests of this release.
- Which real devices it ran against (model, firmware, transport), and
  what is not confirmed on a real device.

## Testing wanted

- What a tester should try, on which devices, and what they should see.
  Link the [call for device reports](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85).
```

## Rules

- Leave out a section that has nothing in it. Sections come in the order
  above.
- Every bullet starts with a bold sentence that stands on its own; a
  reader who skims only the bold text knows what changed.
- Write for the reader of the release page: what they will notice and
  what to do, not how the code is organised. No internal pull request
  numbers in place of an explanation; issue links for reported problems
  are welcome.
- Pre-releases (`rc`, `b`, `a`) say in the summary what they are for,
  and always have *Testing wanted*.
- Name devices and firmware exactly as tested. Do not claim support for a
  device nobody ran.
- Use the documentation address ranges and the placeholder MACs of the
  rest of the repository in examples.
