# Windows long path setup

This project vendors a Semgrep Community Edition rules snapshot. The rule tree contains deeply nested directories, and Windows systems with the default `MAX_PATH` behavior may fail to clone, extract, install, or scan the repository.

Enable long paths before cloning or extracting the release zip.

## PowerShell method

Run PowerShell as Administrator:

```powershell
reg add "HKLM\SYSTEM\CurrentControlSet\Control\FileSystem" /v LongPathsEnabled /t REG_DWORD /d 1 /f
```

Then enable long paths for Git:

```powershell
git config --global core.longpaths true
```

Close and reopen your terminal. A reboot is recommended if tools still behave as if long paths are disabled.

## Group Policy method

1. Press `Win + R`
2. Run `gpedit.msc`
3. Go to **Computer Configuration** → **Administrative Templates** → **System** → **Filesystem**
4. Open **Enable Win32 long paths**
5. Set it to **Enabled**
6. Restart your terminal or reboot Windows

## Recommended clone path

Use a short parent directory to reduce path length even further:

```powershell
mkdir C:\src
cd C:\src
git clone https://github.com/<your-name>/forge-sentinel-community.git
cd forge-sentinel-community
```

Avoid deeply nested paths such as:

```text
C:\Users\<you>\Downloads\some very long folder name\another long folder name\forge-sentinel-community\...
```

## Common error messages

You may need this setup if you see errors similar to:

```text
Filename too long
The filename or extension is too long
PathTooLongException
[WinError 206] The filename or extension is too long
```

## CI note

GitHub-hosted Windows runners generally support long paths better than older local Windows installs, but if you run self-hosted Windows runners, enable both:

```powershell
reg add "HKLM\SYSTEM\CurrentControlSet\Control\FileSystem" /v LongPathsEnabled /t REG_DWORD /d 1 /f
git config --global core.longpaths true
```
