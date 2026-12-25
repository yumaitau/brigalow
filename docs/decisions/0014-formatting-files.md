# 0014: Signing PowerShell formatting files

Status: accepted. Date: 26 December 2026.

## The problem

Many PowerShell modules have `.ps1xml` files, which say how results look and add properties to them. With `AllSigned` on, Windows won't load a module until those are signed too. We proved it on Windows Server 2025: with the module's scripts signed and its `.ps1xml` files not, neither Windows PowerShell 5.1 nor PowerShell 7 loaded the module at all. Brigalow couldn't sign them, so nobody who used it could run a module like that.

## Decision

1. **Brigalow signs `.ps1xml` files,** with the same key and the same kind of signature as a script. The signature goes at the end, in XML comments, which is where PowerShell looks for it.
2. **A person always approves one.** These files can have code in them. PowerShell runs it whenever it shows a result or someone reads a property, even though nobody started a script.
3. **The same rules read that code.** Brigalow takes each piece out, keeps its line number, and checks it as if it were a script. Anything that blocks a script blocks it here. A comment, an empty tag or an escaped letter in the middle of a command doesn't hide it, because Brigalow joins the pieces the way PowerShell does.
4. **It has to be one whole XML document,** and can't define entities of its own. What a reviewer reads has to be what PowerShell sees.
5. **It's never run in the sandbox.** There's nothing to start.

## Limits

- A file can name compiled code to use. Brigalow says so, and can't read it.
- `.cdxml`, `.psc1`, `.pssc` and `.psrc` files aren't covered. Windows can sign the first two. Ask if you need them.
