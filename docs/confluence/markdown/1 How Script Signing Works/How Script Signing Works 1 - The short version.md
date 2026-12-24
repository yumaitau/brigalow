# How Script Signing Works 1 - The short version

Think of a wax seal on a letter. The seal doesn’t change what the letter says. It shows who sent it, and it breaks if anyone opens the letter on the way.

A signature on a script does the same two jobs:

- **It shows who approved the script.** For Brigalow, that’s your organisation.
- **It shows whether anything has changed since.** One extra space is enough to break it.

Your Windows computers can be set to run only scripts with your organisation’s seal. Anything else is refused.

Brigalow is the office that holds the seal. It won’t use it until a script has been checked, and nobody can take the seal home.

It can seal Office macros, programs and installers too, if you turn those on. This document starts with scripts, then says what’s different about the others.

> **Say:** “We put a digital seal on every script we’ve checked. Our computers only run scripts with the seal. If anyone changes a script afterwards, the seal breaks and it won’t run.”

## 1.1 Three things a signature doesn’t do

These are the most common misunderstandings. Being clear about them early will save you trouble later.

| People often think | What’s true |
|----|----|
| “Signed means it’s safe” | It means your organisation accepted this exact file. A person or a check can still miss something |
| “Signed means it’s secret” | Anyone who has a signed file can still open it. Signing isn’t encryption |
| “Signing stops bad files” | Signing only marks the good ones. **Windows** stops the others, once you turn that on. Part 7 covers how |
