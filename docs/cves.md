# Which live-patched CVEs are in force

`klp-watch cves` joins two statements and keeps them apart:

- **That a patch fixes a CVE** is the statement of whoever built the patch. klp-watch reads it from the changelog of the
  RPM package that installed the patch module, or from a mapping file you give it. It does not check it.
- **That the patch is in force** is the kernel's, read from `/sys/kernel/livepatch`: the patch is enabled and its
  transition has completed.

A package manager answers from its database, which says what is installed. A patch can be installed and not loaded,
loaded and still waiting for a task, or disabled again, and the package is the same in each case. `klp-watch cves` says
which.

```text
$ klp-watch cves --map patches.map
CVE-0000-0001  livepatch_example_1  in force (listed by patches.map)
CVE-0000-0002  livepatch_example_2  applying, not in force yet (listed by patches.map)
1 of 2 listed CVEs have a patch in force.
$ echo $?
1
```

(The ids and names above are made up.) It needs no root, no eBPF and no network.

## States

| Text | What the kernel says |
| --- | --- |
| `in force` | enabled, no transition running |
| `applying, not in force yet` | enabled, some tasks still run the old code |
| `being withdrawn` | disabled, some tasks still run the patched code |
| `loaded but disabled` | the patch was disabled or replaced, and its module is still loaded |
| `not loaded` | neither the patch nor its module is in the kernel |
| `unknown` | the patch was there but its state could not be read |

A CVE that several patches list counts as in force when at least one of them is.

## Where the lists come from

- **RPM packages.** For each patch module in `/var/lib/kpatch/RELEASE`, `/usr/lib/kpatch/RELEASE` and
  `/lib/modules/RELEASE/livepatch`, the CVE ids in the changelog of the package that owns the file. Where the changelog
  gives each entry's version and the module's name ends in one, as on RHEL, klp-watch also knows what the earlier
  versions fixed. This matters after an upgrade that was withdrawn: the earlier version still runs, and its own package
  is gone. `--no-rpm` turns this source off.
- **A mapping file** (`--map FILE`): on each line a module name, then its CVE ids, separated by spaces or commas; `#`
  starts a comment. Use it where no package lists them, such as Debian, Ubuntu, and patches you build yourself.

A loaded patch that no source covers is named at the end of the report, never left out.

## Exit status

0: every listed CVE has a patch in force. 1: at least one has none. 3: no source lists a CVE.

## Limits

- The list goes with its source. When the package that lists a patch's CVEs is removed while the patch is still in force,
  the CVEs are no longer listed; the report then names the patch as one that no source covers.
- A forced transition also reads as completed in sysfs. The agent, with eBPF, reports it as forced.
- Whether the patched code is the fix the CVE needs is outside what klp-watch can see.
