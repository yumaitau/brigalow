# Rebuild the Brigalow film

Run these commands here with Node.js, npm and FFmpeg installed. The film builds separately from the signing service.

```sh
npm ci
npm run check
npm run render
```

Review `out/brigalow.mp4` and `out/cover.png` before copying them up one directory. Leave the existing [film](../brigalow.mp4) in place during the render. It supplies the edited soundtrack. If the track is missing, restore that file from Git. Include the [music credit](../README.md#music) wherever you share the film.

- [index.tsx](index.tsx) sets the cuts, words, camera positions and pointer. The 2,976 frames run at 60 fps. Cut positions follow the track at 121 beats per minute, and the music drops on beats 16 and 80.
- [Railway.tsx](Railway.tsx) draws the train, signals and landscape. [motion.ts](motion.ts) holds colours and easing functions.
- [public](public) holds the recorded pages and the [Brigalow mark](../../../crates/brigalow-server/static/favicon.svg). The pages come from a local copy of version 1.105 with made-up people, at three times the normal size. To change one, run that version with made-up data, and photograph the page in a window as wide as `width` says for that cut. Then check the boxes. They use the page's own pixels, measured from its top left. Keep real names, addresses and files out of the pictures.
- [render.sh](render.sh) renders the cover and picture, copies the existing AAC audio without re-encoding it and decodes the finished film to catch errors. Remotion chooses the browser by default. Set `BROWSER_BIN` to a local Chrome Headless Shell path to use that instead. If memory runs low, try `JOBS=2 npm run render`. The default is six concurrent frames.
