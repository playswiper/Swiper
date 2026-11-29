# Swiper Desktop for Windows

A desktop edition of Swiper with two connection-aware experiences:

- **Online Swiper:** opens the live game at https://playswiper.com and uses its existing account, multiplayer, shop, and cloud services.
- **Offline Practice:** if the computer has no connection or the live service cannot load, the app opens a self-contained practice game. It saves a local personal best on that computer. It does not fake matchmaking, cloud saves, coins, or leaderboard submissions.

## Download and run

1. Download **Swiper-Windows.zip** from the [latest desktop release](https://github.com/playswiper/Swiper/releases/latest/download/Swiper-Windows.zip).
2. Extract the entire ZIP folder (do not run the EXE from inside the ZIP preview).
3. Open the extracted folder.
4. Double-click **Swiper.exe**.

Windows may show its first-run SmartScreen warning because this early build is not code-signed. Only run builds downloaded from the official playswiper/Swiper repository.

## Desktop controls

- Up Arrow / W: upper lane
- Down Arrow / S: lower lane
- Space: pause or resume

## Build it yourself

Requires Node.js 22 or newer and Windows x64:

```powershell
cd Download
npm install
npm start
npm run build:win
```

The packaged application folder is created at `Download/dist/win-unpacked`. The release workflow compresses its contents so that `Swiper.exe` is directly inside the downloaded ZIP's extracted folder.

## Important limitations

Offline Practice is a standalone local practice experience, not a mirror of the online service. Online-only features need a working internet connection. Local offline scores are not uploaded or merged with the account leaderboard.

The desktop app is an early Windows build. It is not an Apple App Store build.

## Apple App Store release preparation

The current project funding target is **$1,100 before the planned Apple App Store release**. This is Swiper's estimated project budget for release preparation, testing, compliance work, and supporting development—not a fee charged by Apple, and not a guarantee of App Store approval. Apple's developer-program enrollment and any applicable fees are separate and must be checked with Apple at release time.
