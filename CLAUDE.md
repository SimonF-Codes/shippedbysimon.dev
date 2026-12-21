# Notes for agents working in this repo

This repo is public and every push to main goes live. Read docs/private-content.md before adding anything private.

## License notices on all code (Simon's standing rule, Dec 21 2026)

Everything Simon has built here, and every new piece of code, sample or demo, is Simon
Fridlyand's proprietary work. Whenever you create or change code in this repository:

- Keep `LICENSE` at the root as it is: proprietary, all rights reserved, copyright Simon
  Fridlyand. Never add an open-source license. Any `package.json` keeps `"private": true` and
  `"license": "UNLICENSED"`.
- Start every new source file (after a shebang, `<!DOCTYPE html>` or an Astro `---` fence) with
  these two lines in the file's comment syntax:
  `Copyright (c) <year> Simon Fridlyand. All rights reserved. Proprietary; see LICENSE.`
  `SPDX-License-Identifier: LicenseRef-Proprietary`
- Every page, demo or sample that people can see shows a visible line such as
  `© <year> Simon Fridlyand. All rights reserved.` (a footer is fine). A demo shown to a client
  adds: "This prototype is shown for review only. Its code may not be copied, reused or
  redistributed without written permission."
- Never put a client's name in a notice that sits outside encrypted or private parts.
- Third-party material keeps its owner's notice: don't stamp Simon's header on vendored
  libraries, screenshots, fonts or client assets, and don't remove their licenses.
