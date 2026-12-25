# Sandbox launcher

Starts obscura with only the files and environment it needs. See the comment at the top of `launcher.c`.

## Install

The launcher takes the browser's name, so callers need no change:

```
gcc -O2 -Wall -Wextra -Werror -o launcher launcher.c
mv obscura obscura-browser
mv launcher obscura
```

## Update the browser

Unpack a new release somewhere else and replace **`obscura-browser`** with its `obscura` file.
Unpacking over the install folder would replace the launcher and remove the sandbox.

## Test

```
python3 -I launcher_test.py <path to obscura> <tenant workspace>/browsing
```

`OBSCURA_*` settings are not passed on. Add a name to `keep_env` if one is needed.
