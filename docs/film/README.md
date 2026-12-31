# Would it pass today?

[![A train carries Get-LargeFiles.ps1 past a green signal. Watch the film.](cover.png)](https://films.middler.io/brigalow)

[Watch in your browser](https://films.middler.io/brigalow) · [Download the MP4](brigalow.mp4) · [Rebuild the film](source/README.md)

In 50 seconds, follow one PowerShell script through signing and a later review. The film has music and no speech.

| Time | What happens |
| --- | --- |
| 0:00 | The script passed once. Would it pass today? |
| 0:10 | Sam chooses a script. The checks flag nothing, so this site signs it automatically. |
| 0:19 | A rule changes. Brigalow checks the signed script again. |
| 0:27 | Line 3 now needs a second look. A command could get a file path from another command. |
| 0:30 | A reviewer can clear the finding or stop the file. People can still download it during review. |
| 0:34 | Stopping it prevents further downloads. Copies already on computers stay there. |

## What the film shows

The close-ups come from the user guide of version 1.104, and show how Brigalow looked then. **Since 1.105 its pages look different, and do the same.** The train, signals, pointer and highlights are illustrations. Sam and the file are fictional. The edit skips waiting time and shows the choice to stop a file. It leaves out the separate step of giving a reason.

- **Automatic signing is a choice.** The [Azure setup guide](../guides/azure-setup.md) sends every script to a reviewer unless you opt in to signing some without review. Passing the checks means they found nothing risky. They can miss things.
- **The daily check looks for changes to the rules and malware list.** When either changes, Brigalow [checks the signed files it still holds](../decisions/0011-checking-again.md). It reads them without running them. See [what happened on the test site](../proof/checking-again/README.md).
- **A stop is permanent.** An authorised reviewer must give a reason. Brigalow refuses future downloads and won't sign the same file again. Copies already downloaded can still run. On managed Windows computers, [App Control can restrict a stopped script](../decisions/0012-stopping-one-file.md).

## Music

"[The Eye Trap - Rap-Trap Instrumental Beat](https://archive.org/details/THEEYETRAPRAPTRAPINSTRUMENTALBEAT)" by Sebastián Lorca Díez (BASE RAP), under the [Creative Commons Attribution 3.0 licence](https://creativecommons.org/licenses/by/3.0/). We shortened it, joined two parts and faded the ends. The artist doesn't endorse Brigalow.

**This repository's Apache licence doesn't cover the music.** If you show the film, give this credit with it, for example in the video's description:

```text
Music: "The Eye Trap - Rap-Trap Instrumental Beat" by Sebastián Lorca Díez (BASE RAP)
https://archive.org/details/THEEYETRAPRAPTRAPINSTRUMENTALBEAT
Licensed under CC BY 3.0, https://creativecommons.org/licenses/by/3.0/
Shortened and edited
```

This cut uses Remotion and keeps the original film’s edited soundtrack.

Brigalow isn't affiliated with Microsoft. PowerShell, Office and Windows are trademarks of Microsoft.
