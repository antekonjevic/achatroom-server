# Security policy

A Chat Room's promises depend on its security, so reports are taken seriously.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository: the **Security** tab,
then **Report a vulnerability**. The report is visible only to you and the maintainer.

Please do not open public issues or pull requests for security problems.

Include what you found, how to reproduce it, and its impact as you understand it.

## What to expect

| Step | Target |
|---|---|
| Acknowledgement | within 72 hours |
| Initial assessment | within 7 days |
| Fix for critical issues | within 14 days |
| Public disclosure | coordinated with you, after a fix ships |

Reporters are credited in release notes unless they prefer otherwise.

## Independent review

None so far. Nobody outside the project has reviewed the protocol or audited the code. The
project's own assessment, what was tested and how, and what the design does not protect
against, is published at
[achatroom.interesting-projects.com/security.html](https://achatroom.interesting-projects.com/security.html);
the technical model is `spec/threat-model.md`, and section 10 of `spec/protocol.md` lists
the open questions. A reviewer who takes any of them up is welcome to report through the
channel above.

## Scope

In scope: the ACR1 protocol (`spec/`), the relay, `scripts/install.sh`, and the relay that
the project itself operates. So are the report service, the moderation tools and the
ban-list format ([achatroom-safety](https://github.com/antekonjevic/achatroom-safety)),
and the report service the project operates; report them here too. Problems in the
iPhone app are in scope as well and can be reported the same way, although its source is
not in this repository.

Out of scope: denial of service by volume, attacks requiring a jailbroken or already
compromised phone, the other room participant copying what they see, social engineering,
and relays operated by other people.

## Safe harbour

Good-faith research that respects users' privacy, avoids degrading the service and gives
reasonable time to fix issues will not face legal action from the project.
