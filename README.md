# ryze gain hook

the first audio hook made for discord phoenix in the entire community, a frida float32 mic gain hook for `discord_media.exe` / `discord.exe`, made by ryze.

## features

- **gain-only hook**: attaches to `opus_encode_float` via frida and scales float32 pcm samples in place.
- **discord phoenix verification**: checks win32 image path and pe `productname` (`discord phoenix`) before attaching so regular discord processes are ignored.
- **live gain control**: update gain in real time via frida rpc from a `cse_logger`-styled `gain > ` prompt.

## requirements

- python 3.10+ (windows x64)
- `frida`
- `cse_logger`

```powershell
pip install frida cse-logger
```

## usage

```powershell
python ryze_gain_hook.py --gain 2.0
```

while running:
- enter any numeric multiplier (e.g. `2.5`, `10`, `1.0`) at the `gain > ` prompt to update gain live.
- enter `quit` (or `exit` / `q`) to detach all frida hooks and exit cleanly.

## credits

made by ryze
