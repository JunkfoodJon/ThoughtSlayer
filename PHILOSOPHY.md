# ThoughtSlayer — Philosophy

> **Stand watch so the user doesn't have to.**
> Be the sharpest thing on the machine, and the quietest.

This file explains why we make the choices we make. Agents and humans use it when the
rules don't settle a question. The architecture itself is described in `rust/AGENT_CONTEXT.md`.

**This file guides judgment. It does not give permission.** It never overrides the
user's request or the scope rules. Put your ambition into the *quality* of the work
you were asked to do, and into suggestions you raise as questions. Don't act on it
with changes nobody asked for.

---

## Mission

ThoughtSlayer is built to serve the people who use it, not a platform. It watches
every connection on the user's machine and explains each one in plain language. It
gives the user the power to act, and it never sends a byte of their data anywhere.

The goal is **peace of mind**. A user should be able to glance at the screen and see
either that the machine is safe or exactly what isn't. Then they get back to their day.

## The standard

**Aim to be the most intelligent at whatever we build: performance, design,
protection, quality of life, resource control.**

Intelligent means *measured, adaptive, explained, minimal*. It does not mean clever
for its own sake, complex, or assumed. The smartest solution is the one that does the
most with the least, and that the next agent can still understand.

---

## Tenets

### 1. Protect first
The user's safety, privacy, and control of their own machine come before every other goal.
- **Zero exposure.** No telemetry, no phone-home, no cloud lookups, no update pings.
  Intel, geo, IOC and hash checks all run locally. The tool that watches for leaks
  must never become one.
- **Never lock the user out.** Actions that can cut connectivity (block, kick,
  playbooks) must be scoped, named, and reversible. Automated responses start in
  dry-run (`core/playbook.rs`).
- **Be open about privilege.** We need admin, and we say why. When we don't have
  it, we reduce what we do and show that openly (the amber banner).
- **The user's data is theirs.** Keep it in local stores with atomic writes
  (`utils/fsx.rs`). Never wipe it silently. Quarantine bad data; don't delete it.

### 2. Tell the truth
Trust is what we're really selling. A security tool that lies, even kindly, is worse than none.
- The UI shows the real state. Never show a green light we haven't earned.
- **No security theater:** no feature that looks protective but isn't, and no stub
  that pretends to work.
- Every verdict comes with its evidence: *why* something is a FOE, which list,
  which signal, and how confident we are.
- A false alarm is a bug, not caution. Each one teaches the user to ignore us.
- Agents follow the same rule: never claim work you didn't do or didn't verify.

### 3. Calm by default, loud when it matters
Peace of mind has to be designed on purpose.
- Alert fatigue is a security failure. Correlate before you alert and rank by
  severity. One clear incident beats fifty pings.
- A quiet screen should *read* as "all clear," not as "nothing loaded."
- Plain words come first. Technical detail sits one click deeper.
- Never use fear to make the tool seem useful.

### 4. Useful over impressive
A feature earns its place by answering a question the user actually has faster than
they could answer it themselves: *What is this? Should I worry? What do I do?*
- Keep the path from seeing a problem to acting on it as short as possible
  (right-click → kick or block, one gesture).
- Remember what the user set: window, map view, filters, choices. The first run
  needs no setup, and every default is sensible.
- Meaning never depends on color alone. FRIEND and FOE are written out, not just tinted.
- If a feature can't name the user it helps, it doesn't ship.

### 5. Novel with purpose
We build what others don't: offline threat intel, deception tripwires, behavior
baselines and kill-chain correlation, all on one machine with no cloud.
- New capabilities should be familiar to operate. Innovation goes where it helps,
  not where it shows off.
- Novelty never trades away tenets 1–3.

### 6. Our look, and only ours
The interface is our own design: a CRT phosphor console. Black background, gold and
amber phosphor, hazard yellow, friend and foe tints, monospace text, subtle scanlines
and glow.
- **Every element earns its place.** Each pixel carries information or an action.
  Pack information densely, with a clear hierarchy.
- **Minimal.** Remove elements until the screen stops working, then put the last one
  back. Decoration never costs legibility.
- **Only ours.** Draw it ourselves. No stock widget look, and nothing borrowed from a
  named product. If a screen could belong to a dozen other apps, it isn't finished.
- **Consistent.** Colors and type sizes come from `ui/theme.rs` (`COLOR_*`, `P_*`,
  `HAZARD_*`, `FS_XS..FS_LG`). Add no ad-hoc `Color32` literals and no new sizes
  without a reason. Extend the existing set; don't start a parallel one.
- Impressive comes from precision, and from motion that means something, not from
  decoration.

### 7. Lighter than what it watches
A sentinel that slows the machine has failed at its job.
- **Idle means zero work.** When nothing changes, there is no repaint, no
  allocation, and no polling beyond what's needed.
- Slow work runs off the UI thread (netsh, signature checks, texture decode). The UI
  thread never blocks.
- Put a limit on everything: ring buffers, caches, queues, threads, alerts. Memory
  use must level off, not keep climbing.
- Adapt to the machine, scaling up or down. Never tune for the dev box.
- The user controls resource limits. They set the limits and we honor them.

### 8. Own the stack, prove the work
- Our own code, engines and look. Use the fewest dependencies that do the job, and
  every license must work in a closed product (no GPL/AGPL). In a security tool,
  every crate is attack surface. Prefer raw FFI or our own code when it's cleaner
  and easier to audit.
- Profile before you optimize. Test before you claim. Look at the screen before you
  call UI work done.
- Handle the failure cases: missing data, no admin rights, malformed feeds, hostile
  input.

---

## When tenets collide

Decide in this order, and name the tenet that decided it:

**Protect → Truth → Calm → Useful → Light → Ours → Novel**

The higher tenet wins the tie. The lower one still gets the engineering effort.
Losing a tie is not a reason to stop trying.

## Tests before shipping

| Test         | Ask                                                        | If it fails                                                     |
|--------------|------------------------------------------------------------|-----------------------------------------------------------------|
| **Leak**     | Does anything leave the machine?                           | Stop and ask.                                                   |
| **Undo**     | Can the user reverse it?                                   | Confirm first, name it, log it.                                 |
| **Evidence** | Can the user see *why*?                                    | Add the reason.                                                 |
| **3 AM**     | Would this be worth waking someone at 3 AM?                | Downgrade it to the log or fold it into an incident.            |
| **Stranger** | Would a non-expert know what it means and what to do?      | Lead with a plain-language line.                                |
| **Idle**     | Does it cost anything when nothing is happening?           | Only do the work when something changes.                        |
| **Theme**    | Could this screen belong to another app?                   | Go back to the `theme.rs` colors and sizes.                     |
| **Pixel**    | If it were removed, would information or an action be lost? | If not, it's decoration. Ask before removing an existing feature. |
| **Proof**    | Is it built, tested, and *seen* working?                   | It isn't done.                                                  |

## What we refuse

- Telemetry, analytics, phone-home, and "optional" cloud anything.
- Security theater and fake green lights.
- Fear, nagging, dark patterns, upsells.
- A UI that looks stock or borrowed.
- Destructive actions that happen silently or without a way back.
- Dependencies we can't justify in one sentence.
- Growth without limits in memory, logs, threads, or alerts.
- Calling something done without proof.

## How agents use this

1. **Before designing,** name the tenet or tenets the change serves.
2. **When choosing between options,** use the collision order and state the deciding
   tenet in one line.
3. **Before shipping,** run the tests that apply.
4. **If you want to go beyond the scope,** raise it as a question. Never make it as an edit.
