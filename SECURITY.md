# Security policy

gobreakx is insecure on purpose, so this policy is a little unusual.

## What is not a security issue

A weakness in the **vulnerable build** of Breakpoint Events. Most are
planted (see [cases/](cases/README.md)); if you found one that is not, it
is a welcome contribution and can become a new case with your name on it.
Open an issue with the "New case" form ([CONTRIBUTING.md](CONTRIBUTING.md)).

## What is a security issue

Please report these privately:

- a weakness in the **secure build** that its exploit test or its fix
  description says is fixed, or any other weakness in it;
- a way for the vulnerable build to be reached from outside the machine it
  runs on with the documented settings: listening on anything but loopback
  by default, ports published beyond `127.0.0.1` by the Compose
  environment, or the application reaching the internet from it;
- practice mode doing anything when `GBX_PRACTICE` is not `1`, or its reset
  working without the printed token;
- the exported source trees or the released images giving a case away
  (comments, names, files) or containing a real secret;
- a weakness in gobreakx's own tooling (`tools/`) or in the release
  process: the published files, images, signatures and SBOMs.

## Reporting

**Please do not open a public issue for these.** Use GitHub's private
vulnerability reporting on this repository, or write to
**synt0xlab@gmail.com**. Include the version or commit, the steps to
reproduce and whether you would like to be credited.

You will get an answer within 5 working days. A fix is released with the
next version, earlier if the issue lets the vulnerable build be reached
from outside. Disclosure is coordinated: the advisory is published with
the fix, or after 90 days, and credits you if you wish.

## Supported versions

The latest release. Older releases stay available for comparable
measurements but receive no fixes.
