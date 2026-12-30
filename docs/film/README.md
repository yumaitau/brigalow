# The film

[![What script signing should have been: play the film](cover.png)](https://films.middler.io/brigalow)

**[Play the film in your browser](https://films.middler.io/brigalow).** It's 50 seconds long, with music and no speech. It shows a harmless script being signed, a dangerous one blocked, a risky one read and approved by a person, invisible characters being pointed out, the audit log, what Windows does with a signed and a changed script, and how to find other files with a harmful script's code. The same film is here as a file, [brigalow.mp4](brigalow.mp4). Code hosts offer that as a download and don't play it.

## What's real in it

| Part | Where it comes from |
| --- | --- |
| Brigalow's pages | Pictures of the real program, version 1.90, running on our own computer. The film adds the pointer, the camera and the cuts between pictures, so it isn't a recording of a screen. 1.91 has the same pages, with one more search box on the last one |
| Windows | Pictures of Windows 11 from [our own test](../proof/group-policy). Windows was set to run only signed scripts. Without that setting, it runs changed ones too |
| The macro and the installer | Brigalow's own sample pages, which its automated tests use |
| People, files and the department | Made up |

## What to know before you rely on it

- **"Harmless? Signed in seconds."** The one in the film took 20 seconds, on a site that signs the simplest scripts without a person. **A site set up with our guide sends every script to a person first,** and we recommend keeping it that way until someone outside your team has tested Brigalow. The [Azure guide](../guides/azure-setup.md) explains the setting, `--without-review`.
- **"Dangerous? Nobody can override it."** That's true for what the checks recognise. Clean means that nothing bad was seen, not that a file is safe.
- **"Trace its code."** Brigalow finds the same code under other names. It can't find a script that was rewritten, is bigger than 256 KB, or has been deleted.
- **"Office macros and installers, too."** Both are off until you turn them on, and a person approves every one.
- **No outside company has tested Brigalow's security yet,** and it isn't certified under any scheme.

## Music

"[The Eye Trap - Rap-Trap Instrumental Beat](https://archive.org/details/THEEYETRAPRAPTRAPINSTRUMENTALBEAT)" by Sebastián Lorca Díez (BASE RAP), under the [Creative Commons Attribution 3.0 licence](https://creativecommons.org/licenses/by/3.0/). We shortened it, joined two parts and faded the ends. The artist doesn't endorse Brigalow.

**This repository's Apache licence doesn't cover the music.** If you show the film, give this credit with it, for example in the video's description:

```text
Music: "The Eye Trap - Rap-Trap Instrumental Beat" by Sebastián Lorca Díez (BASE RAP)
https://archive.org/details/THEEYETRAPRAPTRAPINSTRUMENTALBEAT
Licensed under CC BY 3.0, https://creativecommons.org/licenses/by/3.0/
Shortened and edited
```

The film was made with [Bloodshot](https://github.com/anomalyco/bloodshot).

Brigalow isn't affiliated with Microsoft. PowerShell, Office and Windows are trademarks of Microsoft.
