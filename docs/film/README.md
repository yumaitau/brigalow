# Who approved it?

[![A train carries the signed Clear-PrintQueue.ps1 past a green signal. Watch the film.](cover.png)](https://films.middler.io/brigalow)

[Watch in your browser](https://films.middler.io/brigalow) · [Download the MP4](brigalow.mp4) · [Rebuild the film](source/README.md)

One script can change every computer you run. In 50 seconds, follow one from the person who wrote it to the person who approved it, and find out a year later who that was. The film has music and no speech.

| Time | What happens |
| --- | --- |
| 0:00 | One script, every computer. Who approved it? |
| 0:10 | Sam sends a script. Someone else has to approve it. |
| 0:13 | Brigalow checks it before anything is signed. Line 4 deletes files. |
| 0:19 | It waits for a person. Sam wrote it, so Sam can’t approve it. |
| 0:25 | Alex reads it and approves it. |
| 0:29 | It’s signed. If anyone edits it, the signature breaks. |
| 0:36 | January 2028: who approved it? |
| 0:40 | Alex did, and it’s on the record. |

## What the film shows

The pages are real. They were recorded in version 1.105, in a copy of Brigalow on our own computer. The organisation, the people and the script are made up. The train, signals, pointer and highlights are illustrations.

- **The year is skipped.** The record was recorded on the day of the approval, 1 January 2027. Brigalow keeps the record of a file and its audit log for good. It deletes the file itself when it’s [older than your organisation keeps files](../decisions/0008-retention.md).
- **Nobody can approve their own upload.** That’s always on. Brigalow goes by the account that sent the file. It can’t know who wrote a script that somebody else sent, or one that came from a build.
- **Not every script waits for a person.** The checks found commands in this one that could change something. The [Azure setup guide](../guides/azure-setup.md) sends every script to a reviewer, unless you choose to have some signed without one.
- **The checks help a reviewer, and don’t replace one.** They can miss things. An approval shows who decided and when, not that a script is safe.
- **The signature stops a changed script only where Windows checks signatures.** Your own settings decide that.

## Music

"[The Eye Trap - Rap-Trap Instrumental Beat](https://archive.org/details/THEEYETRAPRAPTRAPINSTRUMENTALBEAT)" by Sebastián Lorca Díez (BASE RAP), under the [Creative Commons Attribution 3.0 licence](https://creativecommons.org/licenses/by/3.0/). We shortened it, joined two parts, faded the ends and made it quieter. The artist doesn't endorse Brigalow.

**This repository's Apache licence doesn't cover the music.** If you show the film, give this credit with it, for example in the video's description:

```text
Music: "The Eye Trap - Rap-Trap Instrumental Beat" by Sebastián Lorca Díez (BASE RAP)
https://archive.org/details/THEEYETRAPRAPTRAPINSTRUMENTALBEAT
Licensed under CC BY 3.0, https://creativecommons.org/licenses/by/3.0/
Shortened and edited
```

Brigalow isn't affiliated with Microsoft. PowerShell, Office and Windows are trademarks of Microsoft.
